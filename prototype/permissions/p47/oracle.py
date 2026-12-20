"""P47 oracle: what a grant gives, guardrails, and the scope of a set (docs/grant-scope.md).

Forked from the P44 oracle (prototype/permissions/oracle.py, removed when P47 was implemented: its
P44 rules are this file's P47_NO_RULE mode) and written from the P47 memo alone,
before any implementation: no solver, no shared code with the binary. It generates random small
models, computes every set block and `cannot` verdict by an explicit fixpoint, and compares them with
`infracle compromise`.

Two modes:

- `P47_NO_RULE=1`: models in P44's syntax only, read by P44's rules (a grant lifts the granted set's
  denies; a trust needs both sides). This must give `diffs 0` against today's binary: it checks that
  the fork reads P44 as the binary does.
- default: (A) models in P44's syntax read by P47's rules, which must differ from today's binary on
  some models (Decision 1: grant adds only; Decision 6: a same-account trust is enough); (B) models
  that use the new syntax (Account, Policy, Guardrail, revoke, grant on an account, anyone and created
  sets, accounts in trusts), which today's binary rejects. For (B) it also counts, per mutant of the
  memo's rules, the models whose answer the mutant would change, and coverage counters.

Run: [P47_NO_RULE=1] python3 prototype/permissions/p47/oracle.py BINARY [count] [seed]
Exit 0 when every model agrees with the binary.
"""

import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter

NO_RULE = os.environ.get("P47_NO_RULE") == "1"

DATA = ("read", "write", "delete")
LEGACY_ACTIONS = DATA + ("assume", "pass", "grant", "any")
NEW_ACTIONS = DATA + ("assume", "pass", "grant", "revoke", "any")
ELSEWHERE = "elsewhere"

COMPONENT_NAMES = ["DbA", "DbB", "DbC", "AppA", "AppB", "FnA", "FnB", "LogA", "Bucket", "Jobs"]
SET_NAMES = ["Admin", "AdminRo", "App", "AppDeploy", "Ci", "CiRunner", "Deployer", "Ops",
             "Reader", "Writer"]
ROLE_NAMES = ["Orders", "Logs"]
NETWORK_NAMES = ["Internet", "Corp", "Vpc", "Private", "Office"]
ACCOUNT_NAMES = ["AcctOrg", "AcctProd", "AcctDev", "AcctPartner"]
POLICY_NAMES = ["PolGuard", "PolOps", "PolApp"]
GUARDRAIL_NAMES = ["GrScp", "GrBoundary"]
PATTERNS = ["*", "Db*", "App*", "Fn?", "*A", "?dmin*", "App?", "*Ro", "Ci*", "Zz*", "D*B",
            "*e*", "Log?", "Pol*", "Gr*", "Acct*"]


def glob(pattern, value):
    rx = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(rx, value) is not None


# ---------------------------------------------------------------------------------------------
# The model

class Model:
    def __init__(self):
        self.networks = {}      # name -> parent or None
        self.accounts = {}      # name -> parent or None
        self.components = {}    # name -> dict(type, compromisable, runs_as, roles, account)
        self.roles = {}         # name -> [component names]
        self.sets = {}          # name -> dict(allow, deny, trusts, account, policies, anyone, created_by)
        self.policies = {}      # name -> dict(allow, deny, account)
        self.guardrails = {}    # name -> dict(deny, ceiling, bounds, over, account)
        self.checks = []

    def _below(self, table, n):
        out = set()
        for m in table:
            at, hops = m, 0
            while at is not None and hops <= len(table):
                if at == n:
                    out.add(m)
                    break
                at, hops = table[at], hops + 1
        return out

    def descendants(self, n):
        return self._below(self.networks, n)

    def within(self, a):
        """`a` and every account below it."""
        return self._below(self.accounts, a)

    def positions(self, origin):
        if origin is None:
            return sorted(self.networks) + [ELSEWHERE]
        return sorted(self.descendants(origin))

    def compute(self, c):
        comp = self.components[c]
        if comp["compromisable"] is not None:
            return comp["compromisable"]
        return comp["type"] in ("vm", "container", "function")

    def kind(self, name):
        for k, table in (("component", self.components), ("set", self.sets),
                         ("policy", self.policies), ("guardrail", self.guardrails),
                         ("account", self.accounts), ("role", self.roles)):
            if name in table:
                return k
        raise KeyError(name)

    def account_of(self, name):
        k = self.kind(name)
        table = {"component": self.components, "set": self.sets, "policy": self.policies,
                 "guardrail": self.guardrails}.get(k)
        return table[name]["account"] if table else None


def applies(action):
    if action in DATA:
        return {"component"}
    if action in ("assume", "pass"):
        return {"set"}
    if action == "grant":
        return {"set", "account"}
    if action == "revoke":
        return {"set", "policy", "guardrail"}
    return {"component", "set", "policy", "guardrail", "account"}


def deeds_on(kind):
    """The deeds `any` stands for on a target of this kind."""
    return {"component": DATA, "set": ("assume", "pass", "grant", "revoke"),
            "policy": ("revoke",), "guardrail": ("revoke",), "account": ("grant",)}[kind]


# ---------------------------------------------------------------------------------------------
# The rules

MUTANTS = ["guardrail-ignored", "revoke-as-grant", "scope-ignored", "created-bound-by-creator",
           "grant-lifts-deny", "lift-keeps-allows", "anyone-not-held", "trust-both-sides", "over-ignored", "hold-counts-start"]


class Semantics:
    """P47's rules (docs/grant-scope.md, Semantics), or P44's when `legacy`; a mutant breaks one."""

    def __init__(self, m, legacy=False, mutant=None):
        self.m = m
        self.legacy = legacy
        self.mutant = mutant

    def mut(self, name):
        """Whether mutant `name` is on (`mutant` may be one name or a tuple of names)."""
        return name in self.mutant if isinstance(self.mutant, tuple) else self.mutant == name

    # -- coverage ------------------------------------------------------------------------------
    def in_scope(self, scope, x):
        """A pattern of a holder whose scope is `scope` (an account or None) matches `x`."""
        m = self.m
        k = m.kind(x)
        if k == "set" and (m.sets[x]["anyone"] or m.sets[x]["created_by"]):
            return False
        # an account is matched where it lies: within the holder's account
        xa = x if k == "account" else m.account_of(x)
        # A guardrail with `managedFrom` (docs/guardrail-import.md, Decision 4) is reached by the
        # patterns of the sets whose scope holds one of those accounts; P47 models never write it.
        mf = m.guardrails[x].get("managed_from") if k == "guardrail" else None
        if mf:
            if self.mut("scope-ignored") or scope is None:
                return True
            return any(a in m.within(scope) for a in mf)
        if k == "guardrail" and xa is None:
            return False
        if self.mut("scope-ignored"):
            return True
        if xa is None or scope is None:
            return True
        return xa in m.within(scope)

    def admitted(self, holder, action, x):
        """The target's own policy admits `holder` across scope: only a trust, only for assume."""
        if action != "assume" or self.m.kind(x) != "set" or holder not in self.m.sets:
            return False
        return self.trust_names(holder, x)

    def trust_names(self, s, t):
        trusts = self.m.sets[t]["trusts"]
        if trusts is None:
            return False
        if s in trusts:
            return True
        sa = self.m.sets[s]["account"]
        return sa is not None and any(a in self.m.accounts and sa in self.m.within(a)
                                      for a in trusts)

    def expand(self, targets, action, holder, scope):
        kinds = applies(action)
        out = set()
        for t, is_pattern in targets:
            if is_pattern:
                for k, table in (("component", self.m.components), ("set", self.m.sets),
                                 ("policy", self.m.policies), ("guardrail", self.m.guardrails),
                                 ("account", self.m.accounts)):
                    if k in kinds:
                        out |= {x for x in table if glob(t, x) and
                                (self.legacy or self.in_scope(scope, x) or
                                 self.admitted(holder, action, x))}
            elif t in self.m.roles:
                out |= set(self.m.roles[t])
            else:
                out.add(t)
        return out

    def covers(self, stmt, action, x, holder, scope):
        k = self.m.kind(x)
        if stmt["action"] == "any":
            if action not in deeds_on(k):
                return False
        elif stmt["action"] != action:
            return False
        return x in self.expand(stmt["targets"], stmt["action"], holder, scope)

    def cond_true(self, stmt, p):
        for word, nets in stmt["conds"]:
            inside = p != ELSEWHERE and any(p in self.m.descendants(n) for n in nets)
            if word == "from" and not inside:
                return False
            if word == "notFrom" and inside:
                return False
        return True

    def hit(self, stmts, action, x, p, holder, scope):
        return any(self.covers(st, action, x, holder, scope) and self.cond_true(st, p) for st in stmts)

    # -- one request ---------------------------------------------------------------------------
    def bounding(self, s):
        out = []
        st = self.m.sets[s]
        for g, gr in self.m.guardrails.items():
            for t, is_pattern in gr["bounds"]:
                if (is_pattern and glob(t, s)) or t == s or (
                        t in self.m.accounts and st["account"] is not None and
                        st["account"] in self.m.within(t)):
                    out.append(g)
                    break
        return out

    def allowed_blocked(self, s, action, x, p, state):
        """(some document allows it, some layer that still holds blocks it)."""
        m, st = self.m, self.m.sets[s]
        granted, revoked = state
        scope = st["account"]
        if self.legacy:
            allowed = self.hit(st["allow"], action, x, p, s, scope)
            if granted.get(s):
                return True, False
            return allowed, self.hit(st["deny"], action, x, p, s, scope)
        allowed = self.hit(st["allow"], action, x, p, s, scope)
        for gs in granted.get(s, ()):
            # the granted document: any("*") read with the grant's scope
            any_stmt = {"action": "any", "targets": [("*", True)], "conds": []}
            if self.covers(any_stmt, action, x, s, gs[1]) or self.admitted(s, action, x):
                allowed = True
        for pol in st["policies"]:
            pd = m.policies[pol]
            a = self.hit(pd["allow"], action, x, p, s, pd["account"])
            d = self.hit(pd["deny"], action, x, p, s, pd["account"])
            # A revoked Policy may still be attached for this request: each request picks which
            # revokable documents are gone (grant-scope.md, Adds and removes). Kept, it allows
            # what it allows and does not deny; gone, its deny no longer blocks (below).
            if a and not d:
                allowed = True
            elif pol in revoked and self.mut("lift-keeps-allows") and a:
                allowed = True
        blocked = False
        own_lifted = s in revoked or (self.mut("grant-lifts-deny") and granted.get(s))
        if not own_lifted and self.hit(st["deny"], action, x, p, s, scope):
            blocked = True
        for pol in st["policies"]:
            pd = m.policies[pol]
            lifted = pol in revoked or (self.mut("grant-lifts-deny") and granted.get(s))
            if not lifted and self.hit(pd["deny"], action, x, p, s, pd["account"]):
                blocked = True
        if not self.mut("guardrail-ignored"):
            for g in self.bounding(s):
                if g in revoked:
                    continue
                gr = m.guardrails[g]
                if gr["over"] is not None and not self.mut("over-ignored"):
                    xa = x if m.kind(x) == "account" else m.account_of(x)
                    if xa is None or not any(xa in m.within(o) for o in gr["over"]):
                        continue
                if self.hit(gr["deny"], action, x, p, g, gr["account"]):
                    blocked = True
                if gr["ceiling"] is not None and not self.hit(gr["ceiling"], action, x, p, g,
                                                              gr["account"]):
                    blocked = True
        if self.mut("created-bound-by-creator"):
            for c in st["created_by"]:
                if self.hit(m.sets[c]["deny"], action, x, p, c, m.sets[c]["account"]):
                    blocked = True
        return allowed, blocked

    def perm_at(self, s, action, x, p, state):
        a, b = self.allowed_blocked(s, action, x, p, state)
        return a and not b

    def permits(self, s, action, x, positions, state):
        return any(self.perm_at(s, action, x, p, state) for p in positions)

    def unblocked(self, s, action, x, positions, state):
        return any(not self.allowed_blocked(s, action, x, p, state)[1] for p in positions)

    # -- trust ---------------------------------------------------------------------------------
    def assumes(self, s, t, positions, state):
        m = self.m
        trusts = m.sets[t]["trusts"]
        if self.legacy:
            trusted = trusts is None or s in trusts
            return trusted and self.permits(s, "assume", t, positions, state)
        sa, ta = m.sets[s]["account"], m.sets[t]["account"]
        same = sa is None or ta is None or sa == ta or self.mut("scope-ignored")
        allow = self.permits(s, "assume", t, positions, state)
        if same:
            if trusts is None and allow:
                return True
            if trusts is not None and s in trusts:
                if self.mut("trust-both-sides"):
                    return allow
                return self.unblocked(s, "assume", t, positions, state)
            return allow and trusts is not None and self.trust_names(s, t)
        # Across accounts: the allow (a name, or a pattern the trust admits) and a trust that names
        # `s` or its account, or no trust policy at all (GCP: the grant on the account decides).
        return allow and (trusts is None or self.trust_names(s, t))

    # -- the fixpoint --------------------------------------------------------------------------
    def start(self, subject):
        base = {subject} if subject in self.m.sets else set(self.m.components[subject]["runs_as"])
        if not self.legacy and not self.mut("anyone-not-held"):
            base |= {s for s, st in self.m.sets.items() if st["anyone"]}
        return base

    def closure(self, start, positions):
        m = self.m
        held, granted, revoked = set(start), {}, set()
        rounds = 0
        while True:
            state = (granted, revoked)
            new_held, new_granted, new_revoked = set(held), {k: set(v) for k, v in granted.items()}, set(revoked)
            for s in sorted(held):
                for t in m.sets:
                    if self.assumes(s, t, positions, state):
                        new_held.add(t)
                    if self.permits(s, "pass", t, positions, state):
                        new_held.add(t)
                    if self.permits(s, "grant", t, positions, state):
                        new_granted.setdefault(t, set()).add(("set", m.sets[t]["account"]))
                    if not self.legacy and self.permits(s, "revoke", t, positions, state):
                        new_revoked.add(t)
                        if self.mut("revoke-as-grant"):
                            new_granted.setdefault(t, set()).add(("set", m.sets[t]["account"]))
                if not self.legacy:
                    for a in m.accounts:
                        if self.permits(s, "grant", a, positions, state):
                            new_granted.setdefault(s, set()).add(("account", a))
                    for x in list(m.policies) + list(m.guardrails):
                        if self.permits(s, "revoke", x, positions, state):
                            new_revoked.add(x)
                for c, comp in m.components.items():
                    if comp["runs_as"] and m.compute(c) and self.permits(s, "write", c, positions, state):
                        new_held |= set(comp["runs_as"])
            if new_held == held and new_granted == granted and new_revoked == revoked:
                return held, granted, revoked, rounds
            held, granted, revoked = new_held, new_granted, new_revoked
            rounds += 1

    def damage(self, start, positions):
        held, granted, revoked, rounds = self.closure(start, positions)
        state = (granted, revoked)
        dmg = {a: sorted(c for c in self.m.components
                         if any(self.permits(s, a, c, positions, state) for s in held))
               for a in DATA}
        return sorted(held), dmg, (granted, revoked, rounds)

    def goal_targets(self, check):
        t, pattern = check["target"], check["target_is_pattern"]
        if check["action"] == "hold":
            return {s for s in self.m.sets if glob(t, s)} if pattern else {t}
        if pattern:
            return {c for c in self.m.components if glob(t, c)}
        if t in self.m.roles:
            return set(self.m.roles[t])
        return {t}

    def verdict(self, check):
        positions = self.m.positions(check["origin"])
        start = self.start(check["subject"])
        held, dmg, _ = self.damage(start, positions)
        targets = self.goal_targets(check)
        if check["action"] == "hold":
            # Decision 14: a pattern asks about sets the subject comes to hold, not those it holds
            # from the start (its own, those it runs as, and the anyone sets); a name still counts.
            if check["target_is_pattern"] and not self.legacy and not self.mut("hold-counts-start"):
                targets = targets - start - ({check["subject"]} if check["subject"] in self.m.sets else set())
            reached = bool(targets & set(held))
        else:
            acts = DATA if check["action"] == "any" else (check["action"],)
            reached = any(c in dmg[a] for a in acts for c in targets)
        return "unmet" if reached else "met"


# ---------------------------------------------------------------------------------------------
# Random models

def random_model(rng, legacy):
    m = Model()
    for name in rng.sample(NETWORK_NAMES, rng.randint(1, 4)):
        parent = rng.choice([None] + list(m.networks)) if m.networks and rng.random() < 0.6 else None
        m.networks[name] = parent
    if not legacy:
        for name in rng.sample(ACCOUNT_NAMES, rng.randint(0, 3)):
            parent = rng.choice([None] + list(m.accounts)) if m.accounts and rng.random() < 0.5 else None
            m.accounts[name] = parent
    accts = sorted(m.accounts)

    def some_account():
        return rng.choice(accts) if accts and rng.random() < 0.7 else None

    for name in rng.sample(COMPONENT_NAMES, rng.randint(2, 6)):
        m.components[name] = {
            "type": rng.choice(["vm", "function", "container", "rdbms", "s3", "queue", None]),
            "compromisable": rng.choice([None, None, None, True, False]),
            "runs_as": [], "roles": [], "account": None if legacy else some_account()}
    for name in rng.sample(ROLE_NAMES, rng.randint(0, 2)):
        members = rng.sample(sorted(m.components), rng.randint(1, min(3, len(m.components))))
        m.roles[name] = members
        for c in members:
            m.components[c]["roles"].append(name)
    set_names = rng.sample(SET_NAMES, rng.randint(2, 6))
    for name in set_names:
        m.sets[name] = {"allow": [], "deny": [], "trusts": None, "account": None, "policies": [],
                        "anyone": False, "created_by": []}
    if not legacy:
        for name in set_names:
            m.sets[name]["account"] = some_account()
        for name in rng.sample(POLICY_NAMES, rng.randint(0, 2)):
            m.policies[name] = {"allow": [], "deny": [], "account": some_account()}
        for name in rng.sample(GUARDRAIL_NAMES, rng.randint(0, 2)):
            m.guardrails[name] = {"deny": [], "ceiling": None, "bounds": [], "over": None,
                                  "account": rng.choice([None, None, some_account()])}
        # one anyone set, one created set, sometimes
        if rng.random() < 0.3 and len(set_names) >= 3:
            m.sets[set_names[-1]]["anyone"] = True
        if rng.random() < 0.3 and len(set_names) >= 3:
            c = set_names[-2]
            creators = [s for s in set_names if s != c and not m.sets[s]["anyone"]]
            if creators:
                m.sets[c]["created_by"] = rng.sample(creators, 1)
    nets = sorted(m.networks)
    actions = LEGACY_ACTIONS if legacy else NEW_ACTIONS

    def statement(deny):
        action = rng.choice(actions if not deny else actions + ("any", "delete"))
        kinds = applies(action)
        pool = []
        if "component" in kinds:
            pool += [(c, False) for c in m.components] + [(r, False) for r in m.roles]
        if "set" in kinds:
            pool += [(s, False) for s in m.sets]
        if "policy" in kinds:
            pool += [(p, False) for p in m.policies]
        if "guardrail" in kinds:
            pool += [(g, False) for g in m.guardrails]
        if "account" in kinds:
            pool += [(a, False) for a in m.accounts]
        targets = []
        for _ in range(rng.choice([1, 1, 1, 2])):
            t = (rng.choice(PATTERNS[:13] if legacy else PATTERNS), True) \
                if rng.random() < 0.35 or not pool else rng.choice(pool)
            if t not in targets:
                targets.append(t)
        conds = []
        for _ in range(rng.choice([0, 0, 0, 1, 1, 2])):
            word = rng.choice(["from", "notFrom"])
            conds.append((word, rng.sample(nets, rng.randint(1, min(2, len(nets))))))
        return {"action": action, "targets": targets, "conds": conds}

    for name in set_names:
        st = m.sets[name]
        st["allow"] = [statement(False) for _ in range(rng.randint(0, 4))]
        st["deny"] = [statement(True) for _ in range(rng.choice([0, 0, 1, 1, 2]))]
        r = rng.random()
        if st["created_by"]:
            st["allow"], st["deny"], st["trusts"] = [], [], list(st["created_by"])
        elif r < 0.15:
            st["trusts"] = []
        elif r < 0.55:
            pool = set_names + (accts if not legacy else [])
            st["trusts"] = rng.sample(pool, rng.randint(1, min(3, len(pool))))
    free = [s for s in set_names if not m.sets[s]["anyone"] and not m.sets[s]["created_by"]]
    if not legacy:
        # Scenarios the random statements rarely build: a creator that grants its created set
        # and is denied a deed; a set that grants itself and keeps a deny.
        for c in [x for x in set_names if m.sets[x]["created_by"]]:
            creator = m.sets[c]["created_by"][0]
            m.sets[creator]["allow"].append({"action": "grant", "targets": [(c, False)], "conds": []})
            m.sets[creator]["deny"].append(statement(True))
        if free and rng.random() < 0.4:
            s0 = rng.choice(free)
            m.sets[s0]["allow"].append({"action": "grant", "targets": [(s0, False)], "conds": []})
            m.sets[s0]["deny"].append({"action": rng.choice(DATA), "targets": [(rng.choice(sorted(m.components)), False)], "conds": []})
    for p in m.policies:
        m.policies[p]["allow"] = [statement(False) for _ in range(rng.randint(0, 2))]
        m.policies[p]["deny"] = [statement(True) for _ in range(rng.randint(1, 2))]
        if free:
            owner = rng.choice(free)
            m.sets[owner]["policies"].append(p)
            # A Policy lives in its set's account (grant-scope.md, Scope: `PolicyAccount`)
            m.policies[p]["account"] = m.sets[owner]["account"]
    for g in m.guardrails:
        gr = m.guardrails[g]
        gr["deny"] = [statement(True) for _ in range(rng.randint(0, 2))]
        if rng.random() < 0.3:
            gr["ceiling"] = [statement(False) for _ in range(rng.randint(1, 2))]
        bounds = []
        for _ in range(rng.randint(1, 2)):
            pick = rng.random()
            if pick < 0.3:
                b = ("*", True)
            elif pick < 0.6 and accts:
                b = (rng.choice(accts), False)
            else:
                b = (rng.choice(set_names), False)
            if b not in bounds:
                bounds.append(b)
        gr["bounds"] = bounds
        # GCP deny policies: the targets under an attachment point (Decision 12)
        if accts and rng.random() < 0.3:
            gr["over"] = rng.sample(accts, 1)
    for c, comp in m.components.items():
        if rng.random() < 0.6:
            comp["runs_as"] = rng.sample(set_names, rng.randint(1, min(2, len(set_names))))
    for _ in range(rng.randint(1, 4)):
        subject = rng.choice(set_names + sorted(m.components))
        action = rng.choice(["read", "write", "delete", "any", "hold", "hold"])
        if action == "hold":
            if rng.random() < 0.3:
                target, pattern = rng.choice(PATTERNS[:13]), True
            else:
                target, pattern = rng.choice(set_names), False
        elif rng.random() < 0.3:
            target, pattern = rng.choice(PATTERNS[:13]), True
        else:
            target, pattern = rng.choice(sorted(m.components) + sorted(m.roles)), False
        origin = rng.choice(nets) if rng.random() < 0.4 else None
        m.checks.append({"subject": subject, "action": action, "target": target,
                         "target_is_pattern": pattern, "origin": origin})
    return m


def uses_new_syntax(m):
    return bool(m.accounts or m.policies or m.guardrails or
                any(st["anyone"] or st["created_by"] or st["account"] for st in m.sets.values()) or
                any(s["action"] == "revoke" for st in m.sets.values() for s in st["allow"] + st["deny"]))


# ---------------------------------------------------------------------------------------------
# Text: the syntax docs/grant-scope.md proposes

def stmt_text(s):
    args = ", ".join(f'"{t}"' if p else t for t, p in s["targets"])
    conds = "".join(f".{w}({', '.join(ns)})" for w, ns in s["conds"])
    return f"{s['action']}({args}){conds}"


def stmts(xs):
    return ", ".join(stmt_text(s) for s in xs)


def text(m):
    lines = []
    for n, parent in m.networks.items():
        part = f", partOf: {parent}" if parent else ""
        lines.append(f'const {n}: Network = {{ label: "{n.lower()}"{part} }}')
    for a, parent in m.accounts.items():
        part = f", partOf: {parent}" if parent else ""
        lines.append(f'const {a}: Account = {{ label: "{a.lower()}"{part} }}')
    for r in m.roles:
        lines.append(f'const {r}: Role = {{ label: "{r.lower()}" }}')
    for name, pd in m.policies.items():
        fields = [f'label: "{name.lower()}"', f"allow: [{stmts(pd['allow'])}]", f"deny: [{stmts(pd['deny'])}]"]
        if pd["account"]:
            fields.append(f"account: {pd['account']}")
        lines.append(f"const {name}: Policy = {{ {', '.join(fields)} }}")
    for name, gr in m.guardrails.items():
        fields = [f'label: "{name.lower()}"', f"deny: [{stmts(gr['deny'])}]"]
        if gr["ceiling"] is not None:
            fields.append(f"allow: [{stmts(gr['ceiling'])}]")
        fields.append("bounds: [" + ", ".join(f'"{t}"' if p else t for t, p in gr["bounds"]) + "]")
        if gr["over"]:
            fields.append(f"over: [{', '.join(gr['over'])}]")
        if gr["account"]:
            fields.append(f"account: {gr['account']}")
        lines.append(f"const {name}: Guardrail = {{ {', '.join(fields)} }}")
    for name, st in m.sets.items():
        fields = [f'label: "{name.lower()}"']
        if st["allow"]:
            fields.append(f"allow: [{stmts(st['allow'])}]")
        if st["deny"]:
            fields.append(f"deny: [{stmts(st['deny'])}]")
        if st["trusts"] is not None:
            fields.append(f"trusts: [{', '.join(st['trusts'])}]")
        if st["account"]:
            fields.append(f"account: {st['account']}")
        if st["policies"]:
            fields.append(f"policies: [{', '.join(st['policies'])}]")
        if st["anyone"]:
            fields.append("anyone: true")
        if st["created_by"]:
            fields.append(f"createdBy: [{', '.join(st['created_by'])}]")
        lines.append(f"const {name}: PermissionSet = {{ {', '.join(fields)} }}")
    for c, comp in m.components.items():
        fields = [f'label: "{c.lower()}"', 'scope: "global"']
        if comp["type"]:
            fields.append(f'type: "{comp["type"]}"')
        if comp["compromisable"] is not None:
            fields.append(f"compromisable: {str(comp['compromisable']).lower()}")
        if comp["runs_as"]:
            fields.append(f"runsAs: [{', '.join(comp['runs_as'])}]")
        if comp["roles"]:
            fields.append(f"fulfils: [{', '.join(comp['roles'])}]")
        if comp["account"]:
            fields.append(f"account: {comp['account']}")
        lines.append(f"const {c}: Component = {{ {', '.join(fields)} }}")
    for ch in m.checks:
        target = f'"{ch["target"]}"' if ch["target_is_pattern"] else ch["target"]
        origin = f".from({ch['origin']})" if ch["origin"] else ""
        lines.append(f'cannot({ch["subject"]}, "{ch["action"]}", {target}){origin}')
    return "\n".join(lines) + "\n"


def check_line(ch):
    target = f'"{ch["target"]}"' if ch["target_is_pattern"] else ch["target"]
    origin = f" from {ch['origin']}" if ch["origin"] else ""
    return f'cannot({ch["subject"]}, "{ch["action"]}", {target}){origin}'


def parse(out):
    sets, checks = {}, []
    lines = out.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        mset = re.match(r'^permission set (\w+) "', line)
        if mset:
            block = {}
            i += 1
            while i < len(lines) and lines[i].startswith("  "):
                key, _, rest = lines[i].strip().partition(": ")
                block[key] = [] if rest == "none" else rest.split(", ")
                i += 1
            sets[mset.group(1)] = block
            continue
        mcheck = re.match(r"^(cannot\(.*\)(?: from \w+)?): (met|unmet)$", line)
        if mcheck:
            checks.append((mcheck.group(1), mcheck.group(2)))
        i += 1
    return sets, checks


def expected(m, legacy, mutant=None):
    sem = Semantics(m, legacy=legacy, mutant=mutant)
    blocks = {}
    for s in m.sets:
        held, dmg, _ = sem.damage(sem.start(s) | {s}, m.positions(None))
        blocks[s] = {"holds": held, **dmg}
    verdicts = [(check_line(ch), sem.verdict(ch)) for ch in m.checks]
    return blocks, verdicts


def coverage(m, counts):
    sem = Semantics(m)
    for s in m.sets:
        _, _, (granted, revoked, rounds) = sem.damage(sem.start(s) | {s}, m.positions(None))
        if any(x in m.policies for x in revoked):
            counts["a Policy is revoked"] += 1
            break
    for s in m.sets:
        _, _, (granted, revoked, _) = sem.damage(sem.start(s) | {s}, m.positions(None))
        if any(x in m.guardrails for x in revoked):
            counts["a Guardrail is revoked"] += 1
            break
    for s in m.sets:
        _, _, (granted, _, _) = sem.damage(sem.start(s) | {s}, m.positions(None))
        if any(k == "account" for v in granted.values() for k, _ in v):
            counts["a grant on an account"] += 1
            break


def compare(binary, m, path, legacy_rules):
    with open(path, "w") as f:
        f.write(text(m))
    r = subprocess.run([binary, "compromise", path], capture_output=True, text=True)
    want_blocks, want_verdicts = expected(m, legacy_rules)
    got_blocks, got_verdicts = parse(r.stdout)
    problems = []
    errors = [l for l in (r.stdout + r.stderr).splitlines() if "error[" in l]
    if errors:
        problems.append("rejected: " + errors[0][-160:])
        return problems, True
    for s in sorted(set(want_blocks) | set(got_blocks)):
        if want_blocks.get(s) != got_blocks.get(s):
            problems.append(f"set {s}: want {want_blocks.get(s)}, got {got_blocks.get(s)}")
    if got_verdicts != want_verdicts:
        problems.append(f"verdicts: want {want_verdicts}, got {got_verdicts}")
    want_code = 1 if any(v == "unmet" for _, v in want_verdicts) else 0
    if r.returncode != want_code:
        problems.append(f"exit {r.returncode}, want {want_code}")
    return problems, False


def run(binary, count, seed):
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory() as tmp:
        if NO_RULE:
            diffs = 0
            for i in range(count):
                m = random_model(rng, legacy=True)
                problems, _ = compare(binary, m, os.path.join(tmp, f"m{i}.infra"), True)
                if problems:
                    diffs += 1
                    if diffs <= 3:
                        print(f"--- model {i}\n{text(m)}" + "\n".join("  " + p for p in problems))
            print(f"P47_NO_RULE: models {count} in P44 syntax, P44 rules, seed {seed}: diffs {diffs}")
            return diffs
        # (A) P44 syntax, P47 rules
        diffs_a = 0
        by_rule = Counter()
        for i in range(count):
            m = random_model(rng, legacy=True)
            problems, _ = compare(binary, m, os.path.join(tmp, f"a{i}.infra"), False)
            new = expected(m, False)
            if expected(m, False, ("trust-both-sides", "hold-counts-start")) != expected(m, True):
                by_rule["Decision 1 (grant adds only, revoke lifts)"] += 1
            if expected(m, True) != new and expected(m, False, "trust-both-sides") == expected(m, True):
                by_rule["Decision 6 alone"] += 1
            if expected(m, False, "hold-counts-start") != new:
                by_rule["Decision 14 (hold by pattern)"] += 1
            if problems:
                diffs_a += 1
                if diffs_a <= 2:
                    print(f"--- (A) model {i}\n{text(m)}" + "\n".join("  " + p for p in problems))
        # (B) the new syntax
        rejected = diffs_b = new_syntax = 0
        decides = Counter()
        counts = Counter()
        for i in range(count):
            m = random_model(rng, legacy=False)
            if uses_new_syntax(m):
                new_syntax += 1
            problems, rej = compare(binary, m, os.path.join(tmp, f"b{i}.infra"), False)
            rejected += rej
            diffs_b += bool(problems)
            base = expected(m, False)
            for mutant in MUTANTS:
                if expected(m, False, mutant) != base:
                    decides[mutant] += 1
            if expected(m, True) != base:
                decides["P44 rules (legacy)"] += 1
            coverage(m, counts)
        print(f"(A) models {count} in P44 syntax, P47 rules, seed {seed}: diffs {diffs_a}")
        for k in ("Decision 1 (grant adds only, revoke lifts)", "Decision 6 alone",
                  "Decision 14 (hold by pattern)"):
            print(f"  (A) models whose answer {k} changes: {by_rule[k]}")
        print(f"(B) models {count} using the new syntax ({new_syntax} do), seed {seed}: "
              f"diffs {diffs_b}, of which rejected by the binary {rejected}")
        for k, v in sorted(counts.items()):
            print(f"  coverage (B): {k}: {v}")
        for k in MUTANTS + ["P44 rules (legacy)"]:
            print(f"  a mutant ({k}) would change the answer of {decides[k]} models (B)")
        return diffs_a + diffs_b


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    sys.exit(1 if run(binary, count, seed) else 0)


if __name__ == "__main__":
    main()
