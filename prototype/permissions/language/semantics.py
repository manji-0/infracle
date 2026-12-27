"""The rules docs/permission-questions.md proposes (P52), by explicit fixpoints and no solver.

Built on the P51 oracle (../compute/oracle.py), whose rules decide every sentence that exists today.
Written from the memo alone, before any implementation. What it adds:

- marks: `uncertain` on what may be there and may not. An entry of an allow, a ceiling, `admits`,
  `trusts`, `runsAs` or `unlocks` that is marked may be missing; a marked deny, or a marked
  `caller(K)`, may hold. A WORLD says which marked things are real. `cannot` reads the widest one.
- `can`: three-valued. `met` when every world lets the subject do it, `unmet` when none does.
- `cannot("Pattern", ...).except(...)`, `both(...)`, `.besides(...)`.
- the join: `resistsCompromise(T, n).withPermissions()` and `cannot(...).withFootholds(n)`.

A network has no route table here: two networks reach each other when they share an ancestor, which
is the local route of docs/network.md. The real check would ask the routes.

`mutant` is a rejected reading of a Decision; see MUTANTS.
"""
import copy
import importlib.util
import os
from itertools import combinations, product

HERE = os.path.dirname(os.path.abspath(__file__))


def module(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, *path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


C = module("p51_oracle_for_p52", "..", "compute", "oracle.py")
P = C.D.P
glob, DATA, ELSEWHERE = P.glob, P.DATA, P.ELSEWHERE
NOTHING = ({}, set(), set())  # nothing granted, revoked or opened
STORES = ("s3", "dynamodb", "secret", "key", "gcs", "registry")  # reached by permission alone

MUTANTS = {
    # Decision 1: what `can` claims
    "can-is-cannot-unmet": "`can` is met when `cannot` is unmet",
    "marks-ignored": "the wide reading alone decides `can`",
    "undecided-is-unmet": "what rests on a mark is unmet",
    # Decision 2: a file generated before there were marks (imports.py has the cases)
    "old-imports-trusted": "a generated declaration without `marked: true` is read as proven",
    "no-account-is-proven": "a generated component without `account` is in no account",
    "own-allow-is-enough-abroad": "an allow that names a component without `account` works wherever it lies",
    "no-account-is-widest": "for `unmet`, a generated component without `account` is in no account",
    "override-says-who-lets-in": "an `override` that gives the account says that its owner lets the others in",
    "own-allow-by-role-is-enough-abroad": "an allow that names a role works on each member wherever it lies",
    "unplaced-set-is-anywhere": "a generated set without `account` is of the account of whatever it acts on",
    "unmarked-component-trusted": "a generated component without `marked: true` hides nothing",
    # Decision 3: for whom, and from where
    "any-position": "one position that works is enough",
    "moves-between-requests": "each request picks its own position",
    "any-member": "one member of the target is enough",
    "no-target-is-met": "a target that names nothing is met",
    # Decision 4: which steps
    "counts-escalation": "every escalation counts as access",
    "direct-only": "an assumed set does not count",
    "login-needs-no-route": "a login works whatever the network says",
    "one-network-is-enough": "a login works when a route leads to one of the networks of its target",
    "imported-firewall-proves": "a firewall that the import wrote says that the port of the database is open",
    "imported-network-proves": "a network that the import wrote carries every packet that its routes do",
    "unattached-is-open": "a generated database that names no network is entered from everywhere",
    "any-key-is-enough": "of several `caller(K)`, one is enough",
    "plain-key-frees-the-reader": "beside a key without `caller`, no reader needs one",
    "policy-is-detached": "a `Policy` that the set may revoke denies nothing",
    "source-is-the-code": "who writes a source of `codeFrom` writes what runs it",
    "anyone-not-held": "a set that everybody holds gives the subject nothing",
    "shredding-counts": "deleting the key is a way to delete the data",
    # Decision 5: failures
    "requires-ignored": "a set is usable whatever is down",
    "target-must-be-up": "a stopped target cannot be acted on",
    # Decision 6: the pattern and its exceptions
    "except-cuts-paths": "a way through an excepted set is allowed as well",
    "components-left-out": "a component that holds two sets is no subject",
    "created-takes-component-out": "a component that runs as a created set is no subject",
    "subjects-together": "the subjects are one attacker",
    # Decision 7: separation of duties
    "both-is-either": "`both` is met only when neither is reached",
    "both-direct": "`both` reads what the set may do itself",
    # Decision 8: `.besides`
    "besides-cuts-paths": "what a set of `.besides` leads to is allowed as well",
    # Decision 9 and 10: the join
    "position-not-gained": "code that runs in a network gives no position there",
    "sends-from-anywhere": "a joined attacker sends from anywhere, as `cannot` does",
    "takeover-by-permission-counts": "a takeover by `write` counts against n",
    "connect-needs-credential": "to connect is not enough: a set must permit the deed as well",
    "writes-do-not-send": "a set's `write` on a channel makes no sender",
}


def generated(d):
    """Whether the import wrote a declaration: it names a resource, or says that its marks are written."""
    return bool(d.get("terraform")) or d.get("marked") == "true"


def deed_text(d):
    t = f'"{d["target"]}"' if d["target_is_pattern"] else d["target"]
    return f'{d["action"]}({t})'


class Language:
    def __init__(self, m, mutant=None):
        assert mutant is None or mutant in MUTANTS, mutant
        self.m, self.x = m, mutant

    # -- marks and worlds ---------------------------------------------------------------------------------
    def marks(self):
        """Every mark as (id, side): side "may" for what gives and "deny" for what takes away."""
        m, out = self.m, []

        def statements(owner, field, xs, side):
            out.extend(((owner, field, i), side) for i, s in enumerate(xs or ()) if s.get("uncertain"))
        for table, fields in ((m.sets, (("allow", "may"), ("deny", "deny"))),
                              (m.policies, (("allow", "may"), ("deny", "deny"))),
                              (m.guardrails, (("ceiling", "may"), ("deny", "deny"))),
                              (m.components, (("admits", "may"),))):
            for name, d in table.items():
                for f, side in fields:
                    statements(name, f, d.get(f), side)
        for table, fields in ((m.sets, ("trusts",)), (m.components, ("runs_as", "unlocks"))):
            for name, d in table.items():
                for f in fields:
                    out.extend(((name, f, x), "may") for x in sorted(d.get(f + "?", ())))
        for name, d in m.components.items():
            out.extend(((name, "encrypted_with", k), "deny") for k in sorted(d.get("caller?", ())))
        return out

    def world(self, real):
        """The model in which exactly the marked things of `real` exist, without marks."""
        m = copy.deepcopy(self.m)

        def keep(owner, field, xs):
            return [{k: v for k, v in s.items() if k != "uncertain"} for i, s in enumerate(xs)
                    if not s.get("uncertain") or (owner, field, i) in real]
        for table, fields in ((m.sets, ("allow", "deny")), (m.policies, ("allow", "deny")),
                              (m.guardrails, ("ceiling", "deny")), (m.components, ("admits",))):
            for name, d in table.items():
                for f in fields:
                    if d.get(f) is not None:
                        d[f] = keep(name, f, d[f])
        for table, fields in ((m.sets, ("trusts",)), (m.components, ("runs_as", "unlocks"))):
            for name, d in table.items():
                for f in fields:
                    may = d.pop(f + "?", set())
                    if may:
                        d[f] = [x for x in d[f] if x not in may or (name, f, x) in real]
        for name, d in m.components.items():
            may = d.pop("caller?", set())
            if may:
                d["encrypted_with"] = [(k, (name, "encrypted_with", k) in real if k in may else caller)
                                       for k, caller in d["encrypted_with"]]
        for s in m.sets.values():  # a `Policy` lives in the account of its set (docs/grant-scope.md, Scope)
            for p in s["policies"]:
                m.policies[p]["account"] = m.policies[p].get("account") or s["account"]
        return m

    def wide(self):
        return self.world({i for i, side in self.marks() if side == "may"})

    def unmarked(self):
        """The generated declarations that an import without marks wrote. An identity of such a file has
        no `terraform` to be known by, so one of these is enough to doubt the whole model."""
        lacks = lambda d: d.get("terraform") and d.get("marked") != "true"
        out = [n for t in (self.m.sets, self.m.policies, self.m.guardrails) for n, d in t.items() if lacks(d)]
        if self.x != "unmarked-component-trusted":
            out += [c for c, d in self.m.components.items() if lacks(d)]
        return sorted(out)

    def acted(self, w, check):
        """The components that a step of `check` acts on: its targets, the secrets that unlock a set and the keys."""
        targets = set() if check["action"] == "hold" else self.targets(check)
        return targets | {k for d in w.components.values() for k, _ in d.get("encrypted_with") or []} | {
            c for c, d in w.components.items() if d.get("unlocks")}

    def unplaced(self, s):
        """A set that the import wrote and could not place. `anyone` sets have no account by nature."""
        d = self.m.sets[s]
        return self.x != "unplaced-set-is-anywhere" and generated(d) and d["account"] is None and not d["anyone"]

    def homes(self, w, check, strict=True):
        """The worlds that differ in where the generated components without `account` lie. The state does
        not say, so each may be in any account of the model, or in one that the model does not name. Only the
        components that a step of `check` acts on count: its targets, the secrets that unlock a set and the keys.
        `strict`: only what is sure to be there gives something."""
        acted = self.acted(w, check)
        lost = [c for c, d in w.components.items() if generated(d) and d["account"] is None and c in acted]
        # One whose account an `override` gives: the import did not know which sets are of another account.
        placed = [c for c, d in w.components.items() if d.get("placed")] if strict and self.x not in ("own-allow-is-enough-abroad", "override-says-who-lets-in") else []
        w = copy.deepcopy(w)
        for c in placed:
            self.abroad(w, c, w.components[c]["account"])
        if not strict:
            # A pattern of a deny stops at the account of its set, and nobody knows that one.
            for s in filter(self.unplaced, w.sets):
                for d in [w.sets[s]] + [w.policies[p] for p in w.sets[s]["policies"]]:
                    d["deny"] = [dict(x, targets=[t for t in x["targets"] if not t[1]]) for x in d["deny"]]
        if not lost or self.x == "no-account-is-proven":
            return [w]
        out = []
        # For `unmet`, a deed that `cannot` reads as reached, with the component in no account, counts too.
        none = [] if strict else [None]
        for where in product(sorted(w.accounts) + ["an account outside the model"] + none, repeat=len(lost)):
            v = copy.deepcopy(w)
            v.accounts.setdefault("an account outside the model", None)
            for c, a in zip(lost, where):
                v.components[c]["account"] = a
                if strict and self.x != "own-allow-is-enough-abroad":
                    self.abroad(v, c, a)
            out.append(v)
        return out

    def abroad(self, v, c, account):
        """A set of another account needs the owner of `c` too, and the state that shows no `account` for `c` does not
        show that the owner lets it in: its own statement on `c` gives nothing there, by its name or by a role."""
        def rest(xs):
            out = []
            for s in xs:
                targets = []
                for t, pattern in s["targets"]:
                    if not pattern and t in v.roles and self.x != "own-allow-by-role-is-enough-abroad":
                        targets += [(x, False) for x in v.roles[t] if x != c]
                    elif (t, pattern) != (c, False):
                        targets.append((t, pattern))
                out.append(dict(s, targets=targets))
            return [s for s in out if s["targets"]]
        for name, st in v.sets.items():
            if st["account"] == account or not (st["account"] or generated(st)):
                continue
            st["allow"] = rest(st["allow"])
            own = [(f"{p} of {name}", v.policies[p]) for p in st["policies"]]
            v.policies.update((p, dict(d, allow=rest(d["allow"]))) for p, d in own)
            st["policies"] = [p for p, _ in own]

    # -- networks -----------------------------------------------------------------------------------------
    def above(self, n):
        out = []
        while n is not None and n not in out:
            out.append(n)
            n = self.m.networks.get(n)
        return out

    def carried(self, a, b):
        return self.above(a)[-1] == self.above(b)[-1]

    def nets(self, who):
        return [who] if who in self.m.networks else self.m.components[who].get("attaches") or []

    def admits(self, c, who):
        """A firewall of `c` admits `who`, a network or a component; None when it has none."""
        guards = self.m.components[c].get("guarded_by") or []
        if not guards:
            return None
        for g in guards:
            all_, allows = self.m.firewalls[g]
            if all_:
                return True
            for a in allows:
                if a in self.m.networks:
                    if any(a in self.above(n) for n in self.nets(who)):
                        return True
                elif a == who or (who in self.m.components and a in (self.m.components[who].get("guarded_by") or [])):
                    return True
        return False

    def connects(self, who, c):
        return c != who and self.admits(c, who) is not False and any(
            self.carried(a, b) for a in self.nets(who) for b in self.nets(c))

    def proven_route(self, p, c):
        """The model says, and does not assume, that `p` connects to `c`: to each of its networks, through a
        firewall. What the import wrote proves nothing here: it reads no port and no network ACL."""
        if p == ELSEWHERE:
            return False
        comp, wrote = self.m.components[c], getattr(self.m, "imported", set())
        many = any if self.x == "one-network-is-enough" else all
        if self.x != "imported-network-proves" and {n for x in (p, *self.nets(c)) for n in self.above(x)} & wrote:
            return False
        guards = [g for g in comp.get("guarded_by") or [] if g not in wrote or self.x == "imported-firewall-proves"]
        opens = any(self.m.firewalls[g][0] or any(a in self.above(p) for a in self.m.firewalls[g][1] if a in self.m.networks)
                    for g in guards)
        return opens and many(self.carried(p, b) for b in self.nets(c))

    def entered(self, p, c):
        """Whether who holds a login at `p` surely gets to `c`."""
        comp = self.m.components[c]
        if self.x == "login-needs-no-route":
            return True
        if not self.nets(c):
            return not generated(comp) or comp["type"] in STORES or self.x == "unattached-is-open"
        return self.proven_route(p, c)

    # -- `can`: what an operator may do in one world, from one place ---------------------------------------
    def up(self, x, failed):
        """A component is up when it has not failed; a role when `needs` of its members are."""
        if x in self.m.roles:
            return sum(self.up(c, failed) for c in self.m.roles[x]) >= self.m.needs.get(x, 1)
        return x not in failed

    def usable(self, s, failed):
        return self.x == "requires-ignored" or all(self.up(r, failed) for r in self.m.sets[s].get("requires", ()))

    def does(self, w, sem, s, login, deed, c, p, strict, failed):
        if not sem.permits(s, deed, c, [p], NOTHING):
            return False
        if strict and (self.unplaced(s)):
            return False
        if deed == "read":
            keys = [k for k, caller in w.components[c].get("encrypted_with") or [] if caller]
            # Beside a key that asks nothing of the reader, `caller(K)` says that some of the data may be under `K`.
            if len(keys) < len(w.components[c].get("encrypted_with") or []) and not (
                    strict and self.x != "plain-key-frees-the-reader"):
                keys = []
            ok = [sem.permits(s, "read", k, [p], NOTHING) and self.up(k, failed) for k in keys]
            if keys and not (any(ok) if self.x == "any-key-is-enough" else all(ok)):
                return False
        return not (strict and login) or self.entered(p, c)

    def access(self, w, start, p, strict, failed):
        """The sets an operator at `p` uses, by assuming and by reading a login: {set: by login alone}."""
        sem = C.Semantics(w)
        if self.x == "policy-is-detached":
            w = copy.deepcopy(w)
            for s in start:
                for x in w.sets[s]["policies"]:
                    if sem.permits(s, "revoke", x, [p], NOTHING):
                        w.policies[x]["deny"] = []
            sem = C.Semantics(w)
        held = {s: False for s in start if self.usable(s, failed)}
        while True:
            new = dict(held)

            def gain(t, login):
                if self.usable(t, failed) and not (strict and self.unplaced(t)):
                    new[t] = new.get(t, True) and login
            if self.x != "direct-only":
                for s, login in held.items():
                    for t in w.sets if not (strict and self.unplaced(s)) else ():
                        if not w.sets[t]["created_by"] and sem.assumes(s, t, [p], NOTHING):
                            gain(t, login)
                for c, comp in w.components.items():
                    if comp.get("unlocks") and self.up(c, failed) and any(
                            self.does(w, sem, s, login, "read", c, p, strict, failed) for s, login in held.items()):
                        for t in comp["unlocks"]:
                            gain(t, True)
            if new == held:
                return sem, held
            held = new

    def start(self, w, subject):
        base = {subject} if subject in w.sets else set(w.components[subject]["runs_as"])
        return base | {s for s, st in w.sets.items() if st["anyone"] and self.x != "anyone-not-held"}

    def able(self, w, check, strict, failed):
        """In one world: whether the subject can do it, from every position, on every target."""
        targets = sorted(self.targets(check))
        positions = w.positions(check["origin"])
        every_p = any if self.x == "any-position" else all
        every_t = any if self.x == "any-member" else all
        if self.x == "counts-escalation":
            sem = C.Semantics(w)
            at = [[p] for p in positions]

            def reached(ps):
                held, state, _ = sem.closure(self.start(w, check["subject"]), ps)
                return every_t(t in held if check["action"] == "hold" else
                               sem.can(held, check["action"], t, ps, state) for t in targets)
            return every_p(reached(ps) for ps in at)
        if self.x == "moves-between-requests":
            held = {}
            while True:  # a set held from one place is used from another
                new = dict(held)
                for p in positions:
                    new.update({s: False for s in self.access(w, set(held) or self.start(w, check["subject"]),
                                                              p, strict, failed)[1]})
                if new == held:
                    break
                held = new
            sem = C.Semantics(w)
            return every_t(t in held if check["action"] == "hold" else
                           any(self.does(w, sem, s, l, check["action"], t, p, strict, failed)
                               for s, l in held.items() for p in positions) for t in targets)

        def one(p):
            sem, held = self.access(w, self.start(w, check["subject"]), p, strict, failed)

            def on(t):
                if check["action"] == "hold":
                    return t in held
                if self.x == "target-must-be-up" and not self.up(t, failed):
                    return False
                if any(self.does(w, sem, s, login, check["action"], t, p, strict, failed) for s, login in held.items()):
                    return True
                if self.x == "source-is-the-code" and check["action"] == "write" and any(
                        self.does(w, sem, s, login, "write", c, p, strict, failed)
                        for c in w.components[t].get("code_from", ()) for s, login in held.items()):
                    return True
                return self.x == "shredding-counts" and check["action"] == "delete" and any(
                    self.does(w, sem, s, login, "delete", k, p, strict, failed)
                    for k, _ in w.components[t].get("encrypted_with") or [] for s, login in held.items())
            return every_t(on(t) for t in targets)
        return every_p(one(p) for p in positions)

    def can(self, check, brute=False):
        """`met`, `unmet` or `not decided`. `brute` asks every world; otherwise the two extreme ones do."""
        if not self.targets(check):
            return "met" if self.x == "no-target-is-met" else "not decided"
        failed = self.failed(check.get("during"))
        if self.x == "can-is-cannot-unmet":
            return "met" if self.cannot(dict(check, kind="cannot")) == "unmet" else "unmet"
        marks = self.marks()
        may = {i for i, side in marks if side == "may"}
        if brute:
            worlds = [set(s) for k in range(len(marks) + 1) for s in combinations([i for i, _ in marks], k)]
        else:
            worlds = [may, {i for i, side in marks if side == "deny"}]
        if self.x == "marks-ignored":
            worlds = [may]
        worlds = [self.world(r) for r in worlds]
        if all(self.able(v, check, True, failed) for w in worlds for v in self.homes(w, check)):
            return "not decided" if self.unmarked() and self.x != "old-imports-trusted" else "met"
        # No account is the widest for all: a pattern of an `allow` covers a component in none, and so does
        # one of a `deny`, which does not cover a component in another account.
        wider = [v for w in worlds for v in ([w] if self.x == "no-account-is-widest" else self.homes(w, check, False))]
        if self.x == "undecided-is-unmet" or not any(self.able(w, check, False, failed) for w in wider):
            return "unmet"
        return "not decided"

    def rests_on(self, check):
        """For `not decided`: marks that, settled in the subject's favour, are enough for `met`, none of
        which can be left out; a text when an unknown account decides; None when no mark is enough (a
        login's route is not proven)."""
        failed, marks = self.failed(check.get("during")), self.marks()
        may = {i for i, side in marks if side == "may"}
        deny = {i for i, side in marks if side == "deny"}

        def met(good):
            return all(self.able(v, check, True, failed)
                       for v in (self.homes if homes else lambda w, _: [w])(self.world((may & good) | (deny - good)), check))
        homes = False
        good = may | deny
        if met(good):
            homes = True
            if not met(good):
                return "the account of a component, which the state does not give"
        if not met(good):
            return None
        for i, _ in marks:
            if met(good - {i}):
                good = good - {i}
        return good

    def failed(self, scenario):
        return set(self.m.scenarios[scenario]) if scenario else set()

    # -- `cannot` and its new forms ---------------------------------------------------------------------------
    def targets(self, d):
        t = d["target"]
        if d["action"] == "hold":
            return {s for s in self.m.sets if glob(t, s)} if d["target_is_pattern"] else {t}
        if d["target_is_pattern"]:
            return {c for c in self.m.components if glob(t, c)}
        return set(self.m.roles[t]) if t in self.m.roles else {t}

    def subjects(self, check):
        """The holders a pattern asks about, each on its own: the sets it matches, and each component
        that no such set stands for: it runs as two or more, which reach more together, or as a created
        set, which is no subject itself. An excepted set, and a component that runs as one, is left out."""
        out = lambda s: any(glob(t, s) if pat else t == s for t, pat in check.get("except") or ())
        if not check.get("subject_is_pattern"):
            return [check["subject"]]
        created = {s for s in self.m.sets if self.m.sets[s]["created_by"]}
        sets = {s for s in self.m.sets if glob(check["subject"], s) and not out(s)}
        found = sorted(sets - created)
        if self.x != "components-left-out":
            for c, comp in sorted(self.m.components.items()):
                runs = set(comp["runs_as"])
                if self.x == "created-takes-component-out" and runs & created:
                    continue
                if (len(runs) > 1 or runs & created) and runs <= sets:
                    found.append(c)
        return found

    def deeds(self, check):
        return check["both"] if check.get("both") else [check]

    def reaches(self, sem, d, held, start, state, positions, besides=()):
        targets = self.targets(d)
        if d["action"] == "hold":
            if d["target_is_pattern"]:
                targets = targets - start - {t for t, _ in besides}
            return bool(targets & held)
        acts = DATA if d["action"] == "any" else (d["action"],)
        return any(sem.can(held, a, c, positions, state) for a in acts for c in targets)

    def reached_by(self, check):
        """The subjects that reach what the check says they do not."""
        w = self.wide()
        blunt = set()
        if self.x == "except-cuts-paths":
            blunt = {s for s in w.sets if any(glob(t, s) if pat else t == s for t, pat in check.get("except") or ())}
        if self.x == "besides-cuts-paths":
            blunt = {t for t, _ in check.get("besides", ())}
        for s in blunt:
            w.sets[s].update(allow=[], policies=[])
        sem = C.Semantics(w)
        positions = w.positions(check["origin"])
        found, subjects = [], self.subjects(check)
        if self.x == "subjects-together" and check.get("subject_is_pattern"):
            subjects = [subjects]
        for who in subjects:
            start = set().union(*(self.start(w, x) for x in (who if isinstance(who, list) else [who])))
            if "footholds" in check:
                hit = self.joined(w, check, who, start)
            else:
                held, state, _ = sem.closure(start, positions)
                if self.x == "both-direct" and check.get("both"):
                    held, state = start, NOTHING
                got = [self.reaches(sem, d, held, start, state, positions, check.get("besides", ()))
                       for d in self.deeds(check)]
                hit = any(got) if self.x == "both-is-either" else all(got)
            if hit:
                found.append(who)
        return found

    def cannot(self, check):
        return "unmet" if self.reached_by(check) else "met"

    # -- the join ---------------------------------------------------------------------------------------------
    def spread(self, w, origin, start, exploited, first=()):
        """Everything an attacker reaches who may exploit the components of `exploited`: what it holds,
        the components whose code is its own, the relays and channels it uses, and where it sends from."""
        sem = C.Semantics(w)
        owned, held = set(first), set(start)
        while True:
            positions = set(w.positions(origin))
            for c in owned:
                if self.x != "position-not-gained":
                    # a component on no network that the model names may be anywhere
                    positions |= set(self.nets(c)) or set(w.positions(None))
            if self.x == "sends-from-anywhere":
                positions |= set(w.positions(None))
            positions = sorted(positions)
            now, state, _ = sem.closure(held | {s for c in owned for s in w.components[c]["runs_as"]}, positions)
            written = {c for c in w.components if sem.can(now, "write", c, positions, state)}
            mine = owned | {c for c in written if w.compute(c)
                            and (self.x != "takeover-by-permission-counts" or c in exploited)}
            # the network and the channels, as docs/compromise.md has them
            actors = (w.positions(origin) if origin else []) + sorted(mine)
            relays, channels = set(), set()
            while True:
                near = {c for c in w.components for a in actors
                        if not w.components[c].get("delivers_to") and self.connects(a, c)}
                near |= {c for r in relays for role in w.components[r]["forwards_to"] for c in w.roles[role]
                         if not w.components[c].get("delivers_to") and self.connects(r, c)}
                r2 = {c for c in near if w.components[c].get("forwards_to")}
                c2 = {c for c, comp in w.components.items() if comp.get("delivers_to") and (
                    comp["senders"] is None or
                    any(a in x for a in mine for x in [w.roles.get(s, [s]) for s in comp["senders"]]) or
                    (c in written and self.x != "writes-do-not-send"))}
                c2 |= {c for ch in channels for role in w.components[ch]["delivers_to"] for c in w.roles[role]
                       if w.components[c].get("delivers_to")}
                if (r2 <= relays) and (c2 <= channels):
                    break
                relays |= r2
                channels |= c2
            told = {c for ch in channels for role in w.components[ch]["delivers_to"] for c in w.roles[role]}
            mine |= {c for c in near | told if w.compute(c) and c in exploited}
            if mine == owned and now == held:
                return dict(sem=sem, held=held, state=state, positions=positions, owned=owned,
                            near=near | told | channels)
            owned, held = mine, now

    def compute(self, w):
        return sorted(c for c in w.components if w.compute(c))

    def joined(self, w, check, who, start):
        """`cannot(X, ...).from(N).withFootholds(n)`: X is the credential, or the component itself."""
        first = [who] if who in w.components and w.compute(who) else []
        for k in range(check["footholds"] + 1):
            for s in combinations(self.compute(w), k):
                r = self.spread(w, check["origin"], start, set(s), first)
                if all(self.reaches(r["sem"], d, r["held"], start, r["state"], r["positions"], check.get("besides", ()))
                       for d in self.deeds(check)):
                    return True
        return False

    def minimal_sets(self, check, limit=3):
        """The minimal compromise sets of `resistsCompromise`, with `.withPermissions()` or without."""
        w = self.wide()
        start = {s for s, st in w.sets.items() if st["anyone"]}
        if not check.get("permissions"):
            for comp in w.components.values():
                comp["runs_as"], comp["unlocks"] = [], []
            for st in w.sets.values():
                st.update(allow=[], policies=[])
            start = set()
        targets, found = self.targets(check), []
        for k in range(max(limit, check["n"]) + 1):
            for s in combinations(self.compute(w), k):
                if any(set(f) <= set(s) for f in found):
                    continue
                r = self.spread(w, check["origin"], start, set(s))
                by_net = bool(targets & r["near"])
                by_right = any(r["sem"].can(r["held"], a, c, r["positions"], r["state"]) for a in DATA for c in targets)
                hit = by_net or by_right
                if self.x == "connect-needs-credential" and check.get("permissions"):
                    hit = by_right and (by_net or not any(self.nets(c) for c in targets))
                if hit:
                    found.append(s)
        return found

    def resists(self, check):
        w, targets = self.wide(), self.targets(check)
        fed = {c for ch in w.components.values() for r in ch.get("delivers_to") or [] for c in w.roles[r]}
        silent = all(not self.nets(c) and not w.components[c].get("delivers_to") and c not in fed for c in targets)
        starts = w.positions(check["origin"])
        lost = not any(self.carried(n, x) for n in starts for c in w.components for x in self.nets(c)) and not any(
            comp.get("delivers_to") and comp["senders"] is None for comp in w.components.values())
        joined = check.get("permissions")
        if not joined and (silent or lost):
            return "not decided"
        if any(len(s) <= check["n"] for s in self.minimal_sets(check)):
            return "unmet"
        # A target on no network is not called safe, but for a store when permissions are read: no
        # network leads into it, so the permissions are all there is.
        if lost or silent and not all(w.components[c]["type"] in STORES for c in targets):
            return "not decided"
        return "met"

    # -- any check -----------------------------------------------------------------------------------------------
    def verdict(self, check):
        return {"can": self.can, "cannot": self.cannot, "resistsCompromise": self.resists}[check["kind"]](check)
