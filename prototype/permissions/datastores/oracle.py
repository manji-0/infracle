"""P50 oracle: the evaluator rules docs/data-policies.md proposes, by an explicit fixpoint.

Built on the P47 oracle (../p47/oracle.py), whose rules are unchanged for a model without the new
fields, and written from the memo alone, before any implementation. The additions, all monotone:

- `unlocks: [Set]` on a component: who reads the component holds the sets (Decision 9).
- `encryptedWith: [K, caller(K)]` on a component: deleting K deletes the component's data; when
  every key is written `caller(K)`, a read also needs the reader's own `read` on one of them
  (Decision 7).
- `admits: [deed(Set or Account, ...).from(N)]` on a component: its own policy is required, as a
  role's `trusts` (Decision 6). Left out: a statement of the caller decides, as in P47.
- `shareable: true` on a component: it has a resource policy, which `grant(C)` rewrites; from then on
  the attacker acts on C through any set it holds in C's account and through a principal of its own
  outside (Decision 5).

Run: python3 prototype/permissions/datastores/oracle.py BINARY [count] [seed] [--today | --p50b | --p50c | --p50d]
  default  every model (old syntax and new) must agree with the binary: for the implementation
  --today  old-syntax models must agree with the binary (the fork still reads P47) and every model
           with a new field must be rejected by it; then the mutants are counted
  --p50b   the only new field a model carries is `shareable`, with its `grant`: for a binary that has
           P50b and not yet P50c and P50d; the mutants are those of these rules
  --p50c   every new field but `unlocks`, whose stage is P50d; the mutants are all but its own
  --p50d   every new field, all mutants, and a planted corner of `unlocks` in most models: a secret
           that leads to another, one under a key, one whose policy is rewritten on the way
Exit 0 when that holds, and when every mutant changes the answer of some model.
"""
import os
import random
import re
import sys
import tempfile
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "p47"))
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("p47_oracle", os.path.join(HERE, "..", "p47", "oracle.py"))
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)

DATA = P.DATA
OUTSIDER = "<outsider>"  # a principal of the attacker's own, named by a policy it rewrote
NEW_FIELDS = ("unlocks", "encrypted_with", "admits", "shareable")
MUTANTS = ["unlocks-ignored", "key-not-required", "key-by-any-set", "shred-ignored", "admits-ignored",
           "admits-account-enough", "admits-name-needs-allow", "grant-ignored", "outsider-ignored",
           "outsider-unbound", "any-misses-grant"]
P50B_MUTANTS = ["grant-ignored", "outsider-ignored", "outsider-unbound", "any-misses-grant"]
P50C_MUTANTS = [m for m in MUTANTS if m != "unlocks-ignored"]


def new(comp, field):
    return comp.get(field)


class Semantics(P.Semantics):
    def __init__(self, m, mutant=None):
        super().__init__(m, legacy=False, mutant=None)
        self.x = mutant

    # -- coverage: `grant` applies to a shareable component -------------------------------------------
    def expand(self, targets, action, holder, scope):
        out = super().expand(targets, action, holder, scope)
        if action == "grant":
            for t, is_pattern in targets:
                for c, comp in self.m.components.items():
                    if new(comp, "shareable") and (
                            (is_pattern and P.glob(t, c) and self.in_scope(scope, c)) or
                            (not is_pattern and (t == c or c in self.m.roles.get(t, ())))):
                        out.add(c)
        return out

    def covers(self, stmt, action, x, holder, scope):
        if action == "grant" and x in self.m.components:
            if not new(self.m.components[x], "shareable"):
                return False
            if stmt["action"] == "any":
                return self.x != "any-misses-grant" and x in super().expand(
                    stmt["targets"], "any", holder, scope)
            return stmt["action"] == "grant" and x in self.expand(stmt["targets"], "grant", holder, scope)
        return super().covers(stmt, action, x, holder, scope)

    # -- the component's own policy -------------------------------------------------------------------
    def admission(self, s, action, x, p):
        """(names s, names an account that holds s)"""
        named = acct = False
        sa = self.m.sets[s]["account"]
        for st in self.m.components[x]["admits"]:
            if st["action"] not in (action, "any") or not self.cond_true(st, p):
                continue
            for t, _ in st["targets"]:
                if t == s:
                    named = True
                elif t in self.m.accounts and sa is not None and sa in self.m.within(t):
                    acct = True
        return named, acct

    def allowed_blocked(self, s, action, x, p, state):
        granted, revoked, opened = state
        a, b = super().allowed_blocked(s, action, x, p, (granted, revoked))
        if x not in self.m.components:
            return a, b
        sa, xa = self.m.sets[s]["account"], self.m.account_of(x)
        same = sa is None or xa is None or sa == xa
        if x in opened and same:
            return True, b
        if new(self.m.components[x], "admits") is not None and self.x != "admits-ignored":
            named, acct = self.admission(s, action, x, p)
            named = named or x in opened
            if self.x == "admits-account-enough" and acct:
                a = True
            elif same and self.x != "admits-name-needs-allow":
                a = named or (a and acct)
            else:
                a = a and (named or acct)
        return a, b

    def outsider(self, action, c, positions, state):
        """The attacker's own principal acts on an opened component. The guardrails that bind every
        set, or an `anyone` set, bind it."""
        granted, revoked, opened = state
        if c not in opened or self.x == "outsider-ignored":
            return False
        if self.x == "outsider-unbound":
            return True
        binding = []
        for g, gr in self.m.guardrails.items():
            if g in revoked:
                continue
            anyone = any(g in self.bounding(s) for s, st in self.m.sets.items() if st["anyone"])
            if anyone or ("*", True) in gr["bounds"]:
                if gr["over"] is not None:
                    xa = self.m.account_of(c)
                    if xa is None or not any(xa in self.m.within(o) for o in gr["over"]):
                        continue
                binding.append((g, gr))
        for p in positions:
            if not any(self.hit(gr["deny"], action, c, p, g, gr["account"]) or
                       (gr["ceiling"] is not None and
                        not self.hit(gr["ceiling"], action, c, p, g, gr["account"]))
                       for g, gr in binding):
                return True
        return False

    def does(self, who, action, c, positions, state):
        if who == OUTSIDER:
            return self.outsider(action, c, positions, state)
        return self.permits(who, action, c, positions, state)

    def can(self, held, action, c, positions, state, seen=()):
        """Whether the attacker reaches the damage `action` on component `c`."""
        keys = new(self.m.components[c], "encrypted_with") or []
        actors = sorted(held) + [OUTSIDER]
        for who in actors:
            if not self.does(who, action, c, positions, state):
                continue
            if action != "read" or not keys or not all(caller for _, caller in keys) \
                    or self.x == "key-not-required":
                return True
            readers = actors if self.x == "key-by-any-set" else [who]
            if any(self.does(w, "read", k, positions, state)
                   for k, _ in keys for w in readers):
                return True
        if action == "delete" and self.x != "shred-ignored":
            return any(self.can(held, "delete", k, positions, state, seen + (c,))
                       for k, _ in keys if k not in seen)
        return False

    # -- the fixpoint -----------------------------------------------------------------------------------
    def closure(self, start, positions):
        m = self.m
        held, granted, revoked, opened, rounds = set(start), {}, set(), set(), 0
        while True:
            state = (granted, revoked, opened)
            h, g, r, o = set(held), {k: set(v) for k, v in granted.items()}, set(revoked), set(opened)
            for s in sorted(held):
                for t in m.sets:
                    if self.assumes(s, t, positions, state) or self.permits(s, "pass", t, positions, state):
                        h.add(t)
                    if self.permits(s, "grant", t, positions, state):
                        g.setdefault(t, set()).add(("set", m.sets[t]["account"]))
                    if self.permits(s, "revoke", t, positions, state):
                        r.add(t)
                for a in m.accounts:
                    if self.permits(s, "grant", a, positions, state):
                        g.setdefault(s, set()).add(("account", a))
                for x in list(m.policies) + list(m.guardrails):
                    if self.permits(s, "revoke", x, positions, state):
                        r.add(x)
            for c, comp in m.components.items():
                if comp["runs_as"] and m.compute(c) and self.can(held, "write", c, positions, state):
                    h |= set(comp["runs_as"])
                if new(comp, "unlocks") and self.x != "unlocks-ignored" and \
                        self.can(held, "read", c, positions, state):
                    h |= set(comp["unlocks"])
                if new(comp, "shareable") and self.x != "grant-ignored" and any(
                        self.does(w, "grant", c, positions, state) for w in sorted(held) + [OUTSIDER]):
                    o.add(c)
            if (h, g, r, o) == (held, granted, revoked, opened):
                return held, state, rounds
            held, granted, revoked, opened, rounds = h, g, r, o, rounds + 1

    def damage(self, start, positions):
        held, state, rounds = self.closure(start, positions)
        dmg = {a: sorted(c for c in self.m.components if self.can(held, a, c, positions, state)) for a in DATA}
        return sorted(held), dmg, (state, rounds)


# ---------------------------------------------------------------------------------------------------------
# Random models: P47's, with the new fields on some components

def decorate(rng, m):
    comps, sets, accts = sorted(m.components), sorted(m.sets), sorted(m.accounts)
    nets = sorted(m.networks)

    def conds():
        return [("from", [rng.choice(nets)])] if rng.random() < 0.2 else []

    def named(action, t):
        return {"action": action, "targets": [(t, False)], "conds": conds()}

    for c in comps:
        comp = m.components[c]
        if rng.random() < 0.3:
            comp["shareable"] = True
        if rng.random() < 0.3:
            comp["unlocks"] = rng.sample(sets, 1)
        if rng.random() < 0.25:
            pool = sets + accts
            comp["admits"] = [{"action": rng.choice(DATA + ("any",)),
                               "targets": [(t, False) for t in rng.sample(pool, rng.randint(1, min(2, len(pool))))],
                               "conds": conds()} for _ in range(rng.randint(0, 2))]
    # keys: components that encrypt a component declared before them, so there is no cycle
    for i, k in enumerate(comps):
        for c in comps[:i]:
            if rng.random() < 0.2:
                m.components[c].setdefault("encrypted_with", []).append((k, rng.random() < 0.7))
    for s in sets:
        st = m.sets[s]
        if st["created_by"]:
            continue
        for c in comps:
            if m.components[c].get("shareable") and rng.random() < 0.25:
                st["allow"].append(named("grant", c))
                if rng.random() < 0.5:
                    st["deny"].append(named(rng.choice(DATA), c))
            if m.components[c].get("unlocks") and rng.random() < 0.3:
                st["allow"].append(named("read", c))
    # planted corners that the draws above rarely reach
    plain = [s for s in sets if not m.sets[s]["created_by"]]
    if len(plain) >= 2 and len(comps) >= 2:
        s, t = rng.sample(plain, 2)
        i = rng.randrange(1, len(comps))
        c, k = comps[rng.randrange(i)], comps[i]
        r = rng.random()
        if r < 0.2:  # `any` on a shareable component, with its own deny of one deed
            m.components[c]["shareable"] = True
            m.sets[s]["allow"].append(named("any", c))
            m.sets[s]["deny"].append({"action": "read", "targets": [(c, False)], "conds": []})
        elif r < 0.4:  # the data and its key in two hands of one attacker
            m.components[c]["encrypted_with"] = [(k, True)]
            m.sets[s]["allow"] += [named("read", c), named("pass", t)]
            m.sets[t]["allow"].append(named("read", k))
        elif r < 0.6:  # a guardrail on everyone, which binds the outsider too
            m.components[c]["shareable"] = True
            m.sets[s]["allow"].append(named("grant", c))
            m.guardrails["Fence"] = {"deny": [{"action": "read", "targets": [(c, False)], "conds": []}],
                                     "ceiling": None, "bounds": [("*", True)], "over": None, "account": None,
                                     "managed_from": None}
    return m


def plant_unlocks(rng, m):
    """The corners of `unlocks` that the draws of `decorate` rarely reach."""
    comps = sorted(m.components)
    plain = [s for s in sorted(m.sets) if not m.sets[s]["created_by"]]
    if len(plain) < 3 or len(comps) < 2:
        return m

    def allow(s, action, c):
        m.sets[s]["allow"].append({"action": action, "targets": [(c, False)], "conds": []})

    s, t, u = rng.sample(plain, 3)
    i = rng.randrange(1, len(comps))
    c, k = comps[rng.randrange(i)], comps[i]
    r = rng.random()
    if r < 0.25:  # one secret leads to the next
        m.components[c]["unlocks"], m.components[k]["unlocks"] = [t], [u]
        allow(s, "read", c)
        allow(t, "read", k)
    elif r < 0.5:  # under a key, in one hand or in two
        m.components[c]["unlocks"], m.components[c]["encrypted_with"] = [u], [(k, True)]
        allow(s, "read", c)
        allow(rng.choice([s, t]), "read", k)
        allow(s, "pass", t)
    elif r < 0.75:  # its policy, or the key's, is rewritten by a set reached on the way
        m.components[c]["unlocks"] = [u]
        if rng.random() < 0.5:
            m.components[c]["encrypted_with"] = [(k, True)]
            m.components[k]["shareable"] = True
            allow(t, "grant", k)
        m.components[c]["shareable"] = True
        allow(s, "pass", t)
        allow(t, "grant", c)
    return m


def only(m, fields):
    """Drops the new fields a later stage implements."""
    for comp in m.components.values():
        for f in NEW_FIELDS:
            if f not in fields:
                comp.pop(f, None)
    return m


def uses_p50(m):
    return any(comp.get(f) is not None for comp in m.components.values() for f in NEW_FIELDS)


def text(m):
    lines = []
    for line in P.text(m).splitlines():
        mm = re.match(r"^const (\w+): Component = ", line)
        if mm:
            comp, extra = m.components[mm.group(1)], []
            if comp.get("shareable"):
                extra.append("shareable: true")
            if comp.get("unlocks"):
                extra.append(f"unlocks: [{', '.join(comp['unlocks'])}]")
            if comp.get("admits") is not None:
                extra.append(f"admits: [{P.stmts(comp['admits'])}]")
            if comp.get("encrypted_with"):
                keys = ", ".join(f"caller({k})" if c else k for k, c in comp["encrypted_with"])
                extra.append(f"encryptedWith: [{keys}]")
            if extra:
                line = line[:-2] + ", " + ", ".join(extra) + " }"
        lines.append(line)
    return "\n".join(lines) + "\n"


def expected(m, mutant=None):
    sem = Semantics(m, mutant)
    blocks = {}
    for s in m.sets:
        held, dmg, _ = sem.damage(sem.start(s) | {s}, m.positions(None))
        blocks[s] = {"holds": held, **dmg}
    return blocks, [(P.check_line(ch), sem.verdict(ch)) for ch in m.checks]


def compare(binary, m, path):
    open(path, "w").write(text(m))
    r = P.subprocess.run([binary, "compromise", path], capture_output=True, text=True)
    if any("error[" in line for line in (r.stdout + r.stderr).splitlines()):
        return "rejected"
    want, got = expected(m), P.parse(r.stdout)
    code = 1 if any(v == "unmet" for _, v in want[1]) else 0
    return "agrees" if (want[0], want[1], code) == (got[0], got[1], r.returncode) else "differs"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    today, p50b, p50c = ("--today" in sys.argv, "--p50b" in sys.argv, "--p50c" in sys.argv)
    p50d = "--p50d" in sys.argv
    mutants = P50B_MUTANTS if p50b else P50C_MUTANTS if p50c else MUTANTS
    binary = os.path.abspath(args[0])
    count = int(args[1]) if len(args) > 1 else 100
    seed = int(args[2]) if len(args) > 2 else 4242
    rng = random.Random(seed)
    old, fresh, decides, shown = Counter(), Counter(), Counter(), 0
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(count):
            m = P.random_model(rng, legacy=False)
            # the fork reads a model without the new fields as P47 does
            if expected(m) != P.expected(m, False):
                old["fork differs from p47/oracle.py"] += 1
            old[compare(binary, m, os.path.join(tmp, f"a{i}.infra"))] += 1
            decorate(rng, m)
            if p50d:
                plant_unlocks(rng, m)
            if p50b:
                only(m, ("shareable",))
            if p50c:
                only(m, ("shareable", "admits", "encrypted_with"))
            if not uses_p50(m):
                continue
            verdict = compare(binary, m, os.path.join(tmp, f"b{i}.infra"))
            fresh[verdict] += 1
            if verdict == "differs" and shown < 2:
                shown += 1
                print(f"--- model {i}\n{text(m)}want {expected(m)}")
            base = expected(m)
            for mutant in mutants:
                decides[mutant] += expected(m, mutant) != base
    n = sum(fresh.values())
    print(f"P47 syntax: {count} models, {dict(old)}")
    print(f"P50 syntax: {n} models, {dict(fresh)}")
    print("models a mutant changes: " + ", ".join(f"{k} {decides[k]}" for k in mutants))
    want = "rejected" if today else "agrees"
    ok = old["agrees"] == count and not old["fork differs from p47/oracle.py"] and fresh[want] == n \
        and all(decides[k] for k in mutants)
    print(f"oracle.py ({'today' if today else 'P50b' if p50b else 'P50c' if p50c else 'P50d' if p50d else 'after'}): {'ok' if ok else 'FAIL'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
