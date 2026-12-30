"""The rules docs/permission-questions.md proposes (P52), by explicit fixpoints and no solver.

Built on the P51 oracle (../compute/oracle.py), whose rules decide every sentence that exists today.
Written from the memo alone, before any implementation. What it adds:

- marks: `uncertain` on what may be there and may not. An entry of an allow, a ceiling, `admits`,
  `trusts`, `runsAs` or `unlocks` that is marked may be missing; a marked deny, or a marked
  `caller(K)`, may hold. A WORLD says which marked things are real. `cannot` reads the widest one.
- `can`: three-valued. `met` when every world lets the subject do it, `unmet` when none does.
- `cannot("Pattern", ...).except(...)`, `both(...)`, `.besides(...)`.
- the join: `resistsCompromise(T, n).withPermissions()` and `cannot(...).withFootholds(n)`.

- `can(...).during(S)`: the same while a scenario lasts. What is up then is in outage.py.

The routes are read by `steps`, from the documents, where a model comes from a file. A model without one has no route table:
two networks reach each other when they share an ancestor, which is the local route of docs/network.md.

`mutant` is a rejected reading of a Decision; see MUTANTS.
"""
import copy
import importlib.util
import os
import re
from itertools import combinations, product

HERE = os.path.dirname(os.path.abspath(__file__))


def module(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, *path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


C = module("p51_oracle_for_p52", "..", "compute", "oracle.py")
P = C.D.P
O = module("outage_for_p52", "outage.py")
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
    # Decision 5: failures. What is down
    "only-what-is-named": "a failed zone, parent, role or flow takes nothing down",
    "one-member-is-enough": "a role is up while one member is",
    "corruption-stops-nobody": "the members of a role that is corrupted serve",
    "destroyed-is-not-down": "what is destroyed serves",
    "later-is-not-yet": "an event written with `after` has not happened",
    "degraded-is-down": "what has lost a soft dependency is down",
    "no-figure-no-failure": "a network without a figure that the scenario names is up",
    "no-figure-is-down": "a network without a figure that the scenario names is surely down",
    "imported-part-is-whole": "an imported component needs no more than its state shows",
    "repaired-part-is-whole": "an imported component that is repaired in time needs no more than its state shows",
    # The target
    "target-need-not-answer": "a target that is down is acted on as any other (the letter of the Decision)",
    "target-must-be-up": "a stopped target cannot be acted on",
    "stopped-target-is-unmet": "a read or a write of a stopped target is `unmet`",
    # The way of a login, and the places
    "route-is-always-up": "a login gets there whatever is down on the way",
    "cut-route-is-in-doubt": "a login whose every route is cut is not decided",
    "down-place-sends": "a network of `.from` that is down sends as before",
    "down-place-is-left-out": "a network that is down is no place to ask about",
    "down-place-asks-plainly": "without `.from`, a login at a network that is down is asked about as with nothing down",
    "own-place-cuts-the-route": "without `.from`, a network that is down cuts the routes from itself",
    "every-place-must-stand": "without `.from`, a network that is down fails the check",
    # The subject, the secrets and the keys
    "down-subject-acts": "a component that is down uses the sets it runs as",
    "cut-off-subject-acts": "a component whose every network is down uses the sets it runs as",
    "down-secret-is-read": "a secret that is down gives its login",
    "down-key-decrypts": "a key that is down is used",
    "only-a-callers-key": "a key that the reader need not hold may be down",
    "key-stands-alone": "a key whose own key is down is used",
    # `requires` of a set
    "requires-ignored": "a set is usable whatever is down",
    "a-flow-is-the-pipe-alone": "what requires a flow does not need its ends",
    "a-user-is-needed": "an external part that a flow starts from is needed as well",
    "subject-needs-nothing": "the set that the subject starts with is usable",
    "login-needs-nothing": "the set that a secret unlocks is usable",
    "held-is-enough": "for `hold`, the set itself need not be usable",
    "unwritten-is-nothing": "a set without `requires` needs nothing, an imported one too",
    "unwritten-is-in-doubt": "a set without `requires` leaves the check not decided, a hand-written one too",
    "outage-lifts-denials": "a guardrail does not hold while something is down",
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
    # The join: the places
    "attached-network-alone": "a component on a network is not on its parts",
    "only-its-own-networks": "a request comes from the networks its sender attaches to alone (the letter of the memo)",
    "nat-shows-the-sender": "what leaves by a NAT shows its sender, for connections too",
    "relay-forgets-the-source": "a relay that keeps the source sends in its own name alone",
    "peering-goes-on": "what came over a peering goes on by another hop",
    "nat-takes-an-edge": "a NAT takes what came over a VPN or a Direct Connect",
    "goes-on-from-the-internet": "what goes on from the internet into a network comes from there",
    "origin-sends-from-itself-alone": "the attacker's own packets show its network alone, whatever they cross",
    "without-from-connects-from-nowhere": "an attacker without `.from` sends from everywhere and connects to nothing",
    "login-needs-an-admitted-place": "a deed asks the firewall of its target for the place, and not for the component",
    # The join: what a takeover is, and what it gives
    "code-from-gives-no-place": "who writes the source of a component's code holds its sets, and not its place",
    "code-on-a-source-is-not-its-code": "code on a build server does not get into what is built there",
    "pass-starts-nowhere": "compute that a `pass` starts is on no network",
    "started-compute-has-no-firewall": "compute that a `pass` starts is behind no firewall that another one admits",
    "owned-gives-runs-as-alone": "a component gives the sets it runs as and not the login it holds",
    "owner-does-nothing-to-it": "code on a component does not read, change or destroy the component",
    "owned-key-is-closed": "code on a key does not decrypt with it",
    "only-compute-subjects-act": "a component that is the subject and no compute has no place and no connection",
    "component-behind-its-set": "a component with one set is no subject of a pattern, as without footholds",
    "both-with-holes-of-its-own": "each deed of a `both` may use n other holes",
    "gained-is-held-from-the-start": "a pattern of `hold` leaves out what a hole gives",
    # The join: what the model does not say
    "unattached-is-out-of-reach": "nobody connects to a component that names no network, and the check is met",
    "one-attached-member-answers-for-all": "a role is decided when one member is on a network",
    "fed-is-in-doubt": "somebody may connect to what a channel delivers to",
    "fed-behind-a-relay-is-safe": "nobody connects to what a channel delivers to, a relay or a firewall in front of it or not",
    "fed-in-an-import-is-safe": "nobody connects to what a channel delivers to, also where an import wrote it",
    "lost-origin-is-met": "an origin that gets to no component is safe",
    # P54a (docs/callers.md): between calls and connections, Decision 2
    "call-stops-at-a-relay": "a message for a relay goes no further",
    "called-relay-shows-nobody": "a relay that keeps the source shows no source of what a message brought",
    "called-relay-shows-itself": "what a message brought to a relay shows the address of the relay alone",
    "sent-to-a-function-runs-nothing": "a message that is put straight into a function that sends on runs none of its code",
    "relay-never-calls": "a relay puts nothing into a channel that it forwards to",
    "relay-sends-by-name": "a relay that `senders` names puts what it gets into the channel",
    "taken-relay-does-not-call": "code on a relay does not call what the relay forwards to",
    # Decision 3
    "unread-is-nobody": "senders that are not read are none",
    "unread-is-anybody": "a channel whose senders are not read is open",
    # Decision 4
    "callers-are-all-seen": "nobody calls a function but whom the model names",
    "callers-in-a-vpc-are-seen": "only a function on no network may have callers that no state shows",
    "written-function-is-in-doubt": "a function that somebody wrote may have callers that no state shows",
    "any-container-is-called": "somebody calls a container of any kind",
    "type-alone-says-what-is-called": "the word of `type` says what is called, and not the resource",
    "claim-of-the-account-is-none": "`noUnseenCallers` counts on the function alone",
    "claim-counts-where-it-is-taken-back": "`noUnseenCallers: false` on a function leaves the claim of its account",
    "claim-settles-the-unread": "`noUnseenCallers` settles `sendersUnread` as well",
    "claimed-function-is-connected-to": "somebody may connect to a function on no network, whatever is claimed",
    "relay-connects-to-a-function": "a relay in front of a function that the import wrote connects to it, and does not call it",
    "claim-says-where-it-connects": "a function on no network that is claimed connects to nothing",
    "each-doubt-alone": "a check is asked with one thing open at a time",
    "open-channel-finds-the-routes": "where the origin gets to no component, a channel that anybody may use says that none is missing",
    "message-says-where-the-relay-is": "a relay on no network that a message gets to connects to nothing",
}
UNSAID = "?"  # the source that a relay keeps of what a message brought
FUNCTIONS = ("aws_lambda_function", "google_cloud_run_service", "google_cloud_run_v2_service", "google_cloudfunctions_function",
             "google_cloudfunctions2_function")
CALLED = ("Lambda", "CloudRun", "CloudRunGpu", "CloudRunGpuZonalRedundancy", "CloudFunctions")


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
        self.settled, self.doubts = None, set()  # what an outage leaves unknown: see `known`
        self.loose, self.fed = set(), set()  # what is on no network: see `suppose`
        self.routes, self.outs = {}, {}
        self.near_alone, self.reached_ = False, {}
        self.only = None  # what is asked alone of it all, to test the names of a reason: (open, on any network)
        self.open, self.apart = set(), set()  # what is asked as open to anybody, and what nobody connects to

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

    def admits(self, c, who):
        """A firewall of `c` admits `who`, a network or a component; None when it has none."""
        guards = self.m.components[c].get("guarded_by") or []
        if not guards:
            return None
        if who == UNSAID:
            return any(all_ or allows for all_, allows in map(self.m.firewalls.get, guards))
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

    def ways(self, p, b):
        """The routes from one network to another, each as the names of what it crosses."""
        if hasattr(self.m, "facts"):
            return O.Outage.paths(self.map(), p, b)
        return [[p, b, self.above(p)[-1]]] if self.carried(p, b) else []

    def map(self):
        if not hasattr(self, "still"):
            self.still = object.__new__(O.Outage)
            self.still.facts, self.still.x = self.m.facts, None
        return self.still

    def proven_route(self, p, c):
        """The model says, and does not assume, that `p` connects to `c`: to each of its networks, through a
        firewall. What the import wrote proves nothing here: it reads no port and no network ACL."""
        if p == ELSEWHERE:
            return False
        comp, wrote = self.m.components[c], getattr(self.m, "imported", set())
        many = any if self.x == "one-network-is-enough" else all
        if self.x != "imported-network-proves":
            wrote = wrote | {x for x, d in self.m.components.items() if generated(d)}
            crossed = {p, *self.nets(c)} | {x for b in self.nets(c) for way in self.ways(p, b) for x in way}
            if {n for x in crossed for n in (self.above(x) if x in self.m.networks else [x])} & wrote:
                return False
        guards = [g for g in comp.get("guarded_by") or [] if g not in wrote or self.x == "imported-firewall-proves"]
        opens = any(self.m.firewalls[g][0] or any(a in self.above(p) for a in self.m.firewalls[g][1] if a in self.m.networks)
                    for g in guards)
        return opens and many(self.ways(p, b) for b in self.nets(c))

    def entered(self, p, c, out=None, strict=True):
        """Whether who holds a login at `p` gets to `c`: surely, or with every doubt in his favour."""
        comp = self.m.components[c]
        if self.x == "login-needs-no-route":
            return True
        doubt = lambda: self.known(("route", c), strict)
        if not self.nets(c):
            return not generated(comp) or comp["type"] in STORES or self.x == "unattached-is-open" or doubt()
        if out is None or self.x == "route-is-always-up":
            return self.proven_route(p, c) or doubt()
        ways = [self.ways(p, b) for b in self.nets(c)] if p != ELSEWHERE else []
        if not any(ways):  # the plain check does not know the way either: it may be the login of an API
            return doubt()
        stand = [any([out.path_up(way) for way in to]) for to in ways]
        if self.proven_route(p, c) and all(stand):
            return True
        return (any(stand) or self.x == "cut-route-is-in-doubt") and doubt()

    # -- `can`: what an operator may do in one world, from one place ---------------------------------------
    def known(self, doubt, strict):
        """Whether what nobody can tell is settled in the subject's favour. `settled` says so one by one, for
        `brute`; otherwise it all is against him when `strict`, and for him when not."""
        self.doubts.add(doubt)
        return doubt in self.settled if self.settled is not None else not strict

    def outage(self, scenario, strict):
        return O.Outage(self.m.facts, scenario, lambda d: self.known(d, strict), self.x) if scenario else None

    def usable(self, s, out, strict):
        """What has to be up to use the set is up."""
        if out is None or self.x == "requires-ignored":
            return True
        st = self.m.sets[s]
        if st.get("requires") is None:
            if self.x == "unwritten-is-nothing" or not generated(st) and self.x != "unwritten-is-in-doubt":
                return True
            return self.known(("requires", s), strict)
        return all([out.up(e) for r in st["requires"] for e in out.with_end(r)])

    def keys_up(self, c, out, strict):
        """The data of `c` can be decrypted, as far as its keys go, and the keys of these."""
        if out is None or self.x == "down-key-decrypts":
            return True
        keys = [(k, caller and k not in self.m.components[c].get("caller?", ()))
                for k, caller in self.m.components[c].get("encrypted_with") or []]
        if self.x == "only-a-callers-key":
            keys = [k for k in keys if k[1]]
        up = [out.up(k) and (self.x == "key-stands-alone" or self.keys_up(k, out, strict)) for k, _ in keys]
        # Beside a key that asks nothing of the reader, the data may be under one of them alone.
        mixed = len({caller for _, caller in keys}) > 1
        return all(up) or mixed and any(up) and self.known(("keys", c), strict)

    def does(self, w, sem, s, login, deed, c, p, strict, out, aim=False):
        """`aim`: `c` is what the check asks about, and not a secret on the way."""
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
            ok = [sem.permits(s, "read", k, [p], NOTHING) for k in keys]
            if keys and not (any(ok) if self.x == "any-key-is-enough" else all(ok)):
                return False
        if deed != "delete" and not self.keys_up(c, out, strict):
            return False
        if out is not None and not (self.answers(out, c, deed, login, strict) if aim else
                                    self.x == "down-secret-is-read" or out.up(c)):
            return False
        if not login:
            return True
        # Without `.from`, nobody asks whether the place itself stands: it is taken to, with what is under it.
        if out is not None and self.origin is None and p != ELSEWHERE and self.x != "own-place-cuts-the-route":
            if p in self.gone and self.x == "down-place-asks-plainly":
                out = None
            else:
                out = out.with_up(out.beneath(p))
        return self.entered(p, c, out, strict)

    def answers(self, out, c, deed, login, strict):
        """Whether the target takes the deed, up or down."""
        if self.x == "target-need-not-answer":
            return True
        if self.x == "target-must-be-up" or login:
            return out.up(c)
        if deed == "delete" or out.up(c):
            return True
        return self.x != "stopped-target-is-unmet" and self.known(("answers", c), strict)

    def access(self, w, start, p, strict, out):
        """The sets an operator at `p` uses, by assuming and by reading a login: {set: by login alone}."""
        sem = C.Semantics(w)
        if self.x == "policy-is-detached":
            w = copy.deepcopy(w)
            for s in start:
                for x in w.sets[s]["policies"]:
                    if sem.permits(s, "revoke", x, [p], NOTHING):
                        w.policies[x]["deny"] = []
            sem = C.Semantics(w)
        if self.x == "outage-lifts-denials" and out is not None:
            w = copy.deepcopy(w)
            w.guardrails.clear()
            sem = C.Semantics(w)
        held = {s: False for s in start if self.x == "subject-needs-nothing" or self.usable(s, out, strict)}
        while True:
            new = dict(held)

            def gain(t, login):
                if (login and self.x == "login-needs-nothing" or self.x == "held-is-enough" or self.usable(t, out, strict)) and not (
                        strict and self.unplaced(t)):
                    new[t] = new.get(t, True) and login
            if self.x != "direct-only":
                for s, login in held.items():
                    for t in w.sets if not (strict and self.unplaced(s)) else ():
                        if not w.sets[t]["created_by"] and sem.assumes(s, t, [p], NOTHING):
                            gain(t, login)
                for c, comp in w.components.items():
                    if comp.get("unlocks") and any(
                            self.does(w, sem, s, login, "read", c, p, strict, out) for s, login in held.items()):
                        for t in comp["unlocks"]:
                            gain(t, True)
            if new == held:
                return sem, held
            held = new

    def start(self, w, subject):
        base = {subject} if subject in w.sets else set(w.components[subject]["runs_as"])
        return base | {s for s, st in w.sets.items() if st["anyone"] and self.x != "anyone-not-held"}

    def stands(self, subject, out):
        """A component that is the subject runs, and has a network left to send from."""
        if subject not in self.m.components:
            return True
        nets = self.nets(subject)
        return (self.x == "down-subject-acts" or out.up(subject)) and (
            self.x == "cut-off-subject-acts" or not nets or any([out.up(n) for n in nets]))

    def able(self, w, check, strict, out):
        """In one world: whether the subject can do it, from every position, on every target."""
        targets = sorted(self.targets(check))
        positions = w.positions(check["origin"])
        # The places that are down whatever nobody can tell turns out to be.
        self.origin = check["origin"]
        sure = out and O.Outage(self.m.facts, check["during"], lambda d: True, self.x)
        self.gone = {p for p in positions if p != ELSEWHERE and not sure.up(p)} if out else set()
        if out is not None and not self.stands(check["subject"], out):
            return False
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
                                                              p, strict, out)[1]})
                if new == held:
                    break
                held = new
            sem = C.Semantics(w)
            return every_t(t in held if check["action"] == "hold" else
                           any(self.does(w, sem, s, l, check["action"], t, p, strict, out)
                               for s, l in held.items() for p in positions) for t in targets)

        def one(p):
            if out is not None and self.origin and self.x != "down-place-sends" and not out.up(p):
                return False
            sem, held = self.access(w, self.start(w, check["subject"]), p, strict, out)

            def on(t):
                if check["action"] == "hold":
                    return t in held
                if any(self.does(w, sem, s, login, check["action"], t, p, strict, out, aim=True) for s, login in held.items()):
                    return True
                if self.x == "source-is-the-code" and check["action"] == "write" and any(
                        self.does(w, sem, s, login, "write", c, p, strict, out)
                        for c in w.components[t].get("code_from", ()) for s, login in held.items()):
                    return True
                return self.x == "shredding-counts" and check["action"] == "delete" and any(
                    self.does(w, sem, s, login, "delete", k, p, strict, out)
                    for k, _ in w.components[t].get("encrypted_with") or [] for s, login in held.items())
            return every_t(on(t) for t in targets)
        if self.x == "every-place-must-stand" and out is not None and self.gone:
            return False
        if self.x == "down-place-is-left-out":
            positions = [p for p in positions if p not in self.gone]
        # An outage is asked from every place, so that `doubts` has all that is unknown.
        return every_p([one(p) for p in positions] if out else map(one, positions))

    def can(self, check, brute=False):
        """`met`, `unmet` or `not decided`. `brute` asks every world, and with `during` every way to settle what the
        outage leaves unknown in each; "outage" asks these ways in the two extreme worlds; otherwise the extremes do."""
        if not self.targets(check):
            return "met" if self.x == "no-target-is-met" else "not decided"
        during, self.settled, self.doubts = check.get("during"), None, set()
        if self.x == "can-is-cannot-unmet":
            return "met" if self.cannot(dict(check, kind="cannot")) == "unmet" else "unmet"
        marks = self.marks()
        may = {i for i, side in marks if side == "may"}
        if brute is True:
            worlds = [set(s) for k in range(len(marks) + 1) for s in combinations([i for i, _ in marks], k)]
        else:
            worlds = [may, {i for i, side in marks if side == "deny"}]
        if self.x == "marks-ignored":
            worlds = [may]
        worlds = [self.world(r) for r in worlds]
        ok = lambda v, strict: self.able(v, check, strict, self.outage(during, strict))
        homes = [v for w in worlds for v in self.homes(w, check)]
        # No account is the widest for all: a pattern of an `allow` covers a component in none, and so does
        # one of a `deny`, which does not cover a component in another account.
        wider = [v for w in worlds for v in ([w] if self.x == "no-account-is-widest" else self.homes(w, check, False))]
        if not during:
            met = all(ok(v, True) for v in homes)
            some = met or any(ok(v, False) for v in wider)
        else:
            met, some = all([ok(v, True) for v in homes]), any([ok(v, False) for v in wider])
        if brute and during:
            # Each way to settle what the outage leaves unknown, in each world of the marks and the accounts.
            for good in self.settlings():
                self.settled = good
                met = met and all(ok(v, True) for v in homes)
                some = some or any(ok(v, False) for v in wider)
            self.settled = None
        if met:
            return "not decided" if self.unmarked() and self.x != "old-imports-trusted" else "met"
        return "unmet" if self.x == "undecided-is-unmet" or not some else "not decided"

    def settlings(self, most=6):
        doubts = sorted(self.doubts)
        if len(doubts) > most:  # each alone, and each left out
            return [{d} for d in doubts] + [set(doubts) - {d} for d in doubts]
        return [set(s) for k in range(len(doubts) + 1) for s in combinations(doubts, k)]

    def rests_on(self, check):
        """For `not decided`: marks that, settled in the subject's favour, are enough for `met`, none of
        which can be left out; a text when an unknown account decides; None when no mark is enough (a
        login's route is not proven)."""
        marks, during = self.marks(), check.get("during")
        may = {i for i, side in marks if side == "may"}
        deny = {i for i, side in marks if side == "deny"}

        def met(good):
            return all(self.able(v, check, True, self.outage(during, True))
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
                # With footholds a component has its place, its connections and its own login beside its set.
                alone = "footholds" in check and self.x != "component-behind-its-set"
                if (len(runs) > 1 or runs & created or runs and alone) and runs <= sets:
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
        if "footholds" in check:
            return self.joined_verdict(check)
        return "unmet" if self.reached_by(check) else "met"

    # -- the join ---------------------------------------------------------------------------------------------
    def steps(self, b):
        """How a packet for the network `b` moves, by the documents (network.md, How routes are chosen; forwarding.md;
        edge-to-edge.md): a function from (network, over what it came) to a list of (network, over what, the NAT it
        went through, whether it took a hop)."""
        o = self.map()
        kind = lambda x: (o.get(x, "type") or "").strip('"')

        def entry(at):
            """What `at` does with it: "local", the hops of a route, or None."""
            shared = next((a for a in self.above(b) if a in self.above(at)), None)
            best = (len(self.above(shared)), "local") if shared else None
            for text in O.split((o.get(at, "routes") or "{}").strip()[1:-1]):
                key, hops = (x.strip() for x in text.split(":", 1))
                depth = 0 if key == "default" else len(self.above(key)) if key in self.above(b) else None
                if depth is not None and (best is None or depth > best[0]):
                    best = (depth, O.listed(hops))
            return best and best[1]

        def step(at, over):
            if at == b:
                return []
            found = entry(at)
            if found == "local":
                return [(b, over, None, False)]
            out = []
            for hop in found or []:
                if hop == "drop" or over == "peering" and self.x != "peering-goes-on":
                    continue
                edge = over in ("vpn", "directconnect")
                role = o.kind(hop) == "role"
                movers = o.members(hop) if role else [hop]
                through = [x for x in movers if not (edge and kind(x) == "nat" and self.x != "nat-takes-an-edge")]
                if len(through) < (int(o.get(hop, "needs") or 1) if role and len(through) < len(movers) else 1):
                    continue
                for to in o.beyond(hop, at):
                    if kind(hop) == "peering" and to != b and entry(to) != "local" and self.x != "peering-goes-on":
                        continue
                    out += [(to, kind(hop) if hop in self.links() else None, x if kind(x) == "nat" else None, True)
                            for x in through]
            return out
        return step

    def links(self):
        return {x for x, (kind, *_) in self.m.facts.items() if kind == "Link"}

    def shown(self, a, b):
        """The sources that a packet from the network `a` shows on `b`: the last NAT, or None for its sender. Empty when no
        route carries it."""
        if not hasattr(self.m, "facts"):
            return {None} if self.above(a)[-1] == self.above(b)[-1] else set()
        if (a, b) not in self.routes:
            step, seen, todo = self.steps(b), set(), [(a, None, None)]
            while todo:
                at, over, nat = state = todo.pop()
                if state not in seen:
                    seen.add(state)
                    todo += [(to, how, nat if n is None or self.x == "nat-shows-the-sender" else n) for to, how, n, _ in step(at, over)]
            self.routes[a, b] = {nat for at, _, nat in seen if at == b}
        return self.routes[a, b]

    def carried(self, a, b):
        return bool(self.shown(a, b))

    def out(self, n):
        """The networks that a request sent on `n` can come from: `n` and its parts, and each network that a hop puts
        its packets into, with the parts of that. What goes on from the internet shows an address of the internet."""
        if n in self.outs:
            return self.outs[n]
        parts = lambda x: {x} if self.x == "attached-network-alone" else {x, *self.m.descendants(x)}
        found = self.outs[n] = parts(n)
        if self.x == "only-its-own-networks" or not hasattr(self.m, "facts"):
            return found
        for b in self.m.networks:
            step, came, todo, ends = self.steps(b), {}, [(n, None)], set()
            while todo:
                state = todo.pop()
                if state[0] == b:
                    ends.add(state)
                for to, how, _, hop in step(*state):
                    new = (to, how) not in came
                    came.setdefault((to, how), set()).add((state, hop))
                    if new and (to, how) != (n, None):
                        todo.append((to, how))
            # Only what gets to `b`, and only what a hop put there before the packet was on the internet.
            back, good = list(ends), set(ends)
            while back:
                for state, _ in came.get(back.pop(), ()):
                    if state not in good:
                        good.add(state)
                        back.append(state)
            todo, seen = [(n, None)], set()
            while todo:
                state = todo.pop()
                if state in seen or state not in good or (
                        "Internet" in self.above(state[0]) and self.x != "goes-on-from-the-internet"):
                    continue
                seen.add(state)
                for to, how, _, hop in step(*state):
                    if hop and (to, how) in good:
                        found |= parts(to)
                        todo.append((to, how))
        return found

    def nets(self, who):
        if who in self.loose:
            return sorted(self.m.networks)
        return [who] if who in self.m.networks else self.m.components[who].get("attaches") or []

    def reached_from(self, near, kept, c):
        key = (near, kept is None, frozenset(kept or ()), c, frozenset(self.loose))
        if key not in self.reached_:
            self.reached_[key] = self.reaches_from(near, kept, c)
        return self.reached_[key]

    def reaches_from(self, near, kept, c):
        """Whether a packet of `near` gets to `c`: a route, and a firewall that admits a source it shows."""
        if near == c or c in self.loose and c in self.fed:
            return False
        if c in self.apart:
            return False
        comp = self.m.components.get(near, {})
        sender = [] if comp.get("passthrough") and kept is not None else [near]
        seen = {x for a in self.nets(near) for b in self.nets(c) for x in self.shown(a, b)}
        return any(self.admits(c, x) is not False for nat in seen for x in ([nat] if nat else sender + sorted(kept or ())))

    def started_reaches(self, c):
        """Compute that the attacker starts: on any network, behind any firewall it likes."""
        if c in self.loose and c in self.fed or c in self.apart or not self.nets(c):
            return False
        guards = [self.m.firewalls[g] for g in self.m.components[c].get("guarded_by") or []]
        if not guards or any(all_ or any(a in self.m.firewalls for a in allows) and
                             self.x != "started-compute-has-no-firewall" for all_, allows in guards):
            return True
        return any(self.reached_from(n, None, c) for n in self.m.networks)

    # -- calls (docs/callers.md) ---------------------------------------------------------------------------------
    @staticmethod
    def forwarded(w, r):
        return {c for role in (w.components.get(r) or {}).get("forwards_to") or [] for c in w.roles[role]}

    def called(self, c):
        """A function or a service that the import wrote: the provider calls it, for whoever may. The resource says what it
        is, and where there is none, or one of another kind, its type."""
        d = self.m.components[c]
        kind, fields = self.m.facts[c][:2] if hasattr(self.m, "facts") and c in self.m.facts else ("Component", {})
        if not generated(d) and self.x != "written-function-is-in-doubt":
            return False
        address = fields.get("terraform", "").strip('"')
        container = d["type"] == "container" and (self.x == "any-container-is-called" or kind == "Component" and not address)
        word = d["type"] == "function" or container
        if self.x == "type-alone-says-what-is-called":
            return word
        return word or kind.split(".")[-1] in CALLED or re.sub(r"^(module\.[^.]*(\[[^]]*\])?\.)*", "", address).split(".")[0] in FUNCTIONS

    def claimed(self, c):
        """`noUnseenCallers` on the function, or on its account or one above it unless the function says otherwise."""
        d = self.m.components[c]
        own = d.get("no_unseen_callers")
        if own is not None and (own or self.x != "claim-counts-where-it-is-taken-back"):
            return own
        a = d.get("account")
        while a is not None and self.x != "claim-of-the-account-is-none":
            if a in getattr(self.m, "calls_seen", ()):
                return True
            a = self.m.accounts[a]
        return False

    def unnamed(self, w):
        """What somebody may call or send to that the model does not name."""
        unread = {c for c, d in w.components.items() if d.get("delivers_to") and d.get("unread")}
        fed = lambda q: {c for r in w.components[q]["delivers_to"] for c in w.roles[r]}
        if self.x == "claim-settles-the-unread":
            unread = {q for q in unread if not any(self.called(c) and self.claimed(c) for c in fed(q))}
        calls = {c for c in w.components if self.called(c) and not self.claimed(c)}
        if self.x == "callers-in-a-vpc-are-seen":
            calls = {c for c in calls if not w.components[c].get("attaches")}
        return (unread if self.x not in ("unread-is-nobody", "unread-is-anybody") else set()) | (
            calls if self.x != "callers-are-all-seen" else set())

    def reach(self, sem, held, a, c, positions, state, owned, seen=()):
        """Whether the attacker reaches the damage `a` on `c`: by a right, or as whoever runs code on it, on what
        holds its code, or on a key of its data."""
        if sem.can(held, a, c, positions, state):
            return True
        if c in owned and self.x != "owner-does-nothing-to-it":
            return True
        comp = sem.m.components[c]
        keys = [k for k, _ in comp.get("encrypted_with") or []]
        behind = {"write": comp.get("code_from", ()) if self.x != "code-on-a-source-is-not-its-code" else (), "delete": keys}.get(a, ())
        if any(self.reach(sem, held, a, x, positions, state, owned, seen + (c,)) for x in behind if x not in seen + (c,)):
            return True
        # Whoever runs code on the key uses it for every reader.
        return a == "read" and any(k in owned for k in keys) and self.x != "owned-key-is-closed" and any(
            sem.does(who, "read", c, positions, state) for who in [*held, C.D.OUTSIDER])

    def spread(self, w, origin, start, exploited, first=()):
        """Everything an attacker reaches who may exploit the components of `exploited`: what it holds,
        the components whose code is its own, the relays and channels it uses, and where it sends from.
        `first`: the component that is in its hands from the start."""
        sem = C.Semantics(w)
        owned, held, started = set(first), set(start), False
        by_hole, sourced = set(), set()
        on = sorted(w.networks) if origin is None and self.x != "without-from-connects-from-nowhere" else w.positions(origin) if origin else []
        while True:
            positions = set(w.positions(origin))
            if self.x != "origin-sends-from-itself-alone":
                positions |= {x for n in on for x in self.out(n)}
            for c in owned:
                if self.x == "position-not-gained" or self.x == "code-from-gives-no-place" and c in sourced:
                    continue
                # a component on no network that the model names may be anywhere, also when it is read as on any of them
                positions |= {x for n in self.nets(c) for x in self.out(n)} if self.nets(c) and c not in self.loose else set(w.positions(None))
            if self.x == "sends-from-anywhere" or started:
                positions |= set(w.positions(None))
            positions = self.unlike(w, positions)
            gained = {s for c in owned for s in w.components[c]["runs_as"]}
            now, state, _ = sem.closure(held | gained, positions)
            reach = lambda a, c: self.reach(sem, now, a, c, positions, state, owned)
            if self.x != "owned-gives-runs-as-alone":
                now |= {s for c, comp in w.components.items() if comp.get("unlocks") and reach("read", c) for s in comp["unlocks"]}
            written = {c for c in w.components if reach("write", c)}
            before, started = started, started or self.x != "pass-starts-nowhere" and any(
                sem.permits(s, "pass", t, positions, state) for s in now for t in w.sets)
            sourced = {c for c in written - by_hole - set(first) if not any(
                sem.does(who, "write", c, positions, state) for who in [*now, C.D.OUTSIDER])}
            mine = owned | {c for c in written if w.compute(c)
                            and (self.x != "takeover-by-permission-counts" or c in exploited)}
            # the network and the channels, as docs/compromise.md has them
            actors = [(a, None) for a in (sorted(w.networks) if started else on) + sorted(mine)]
            relays, channels = set(), {c for c in mine if w.components[c].get("delivers_to")}
            while True:
                near = {}
                calling = {r for r, _ in relays if self.x != "relay-never-calls"} | (mine if self.x != "taken-relay-does-not-call" else set())
                told = {c for ch in channels for role in w.components[ch]["delivers_to"] for c in w.roles[role]}
                told |= {c for c in self.open if self.called(c)}
                if self.x != "relay-connects-to-a-function":
                    told |= {c for r in calling for c in self.forwarded(w, r) if self.called(c)}
                for c, comp in w.components.items():
                    if comp.get("delivers_to"):
                        continue
                    by = [(a, kept) for a, kept in actors if self.reached_from(a, kept, c)]
                    by += [(r, kept) for r, kept in relays if self.reached_from(r, kept, c) and any(
                        c in w.roles[role] for role in w.components[r]["forwards_to"])]
                    if started and self.started_reaches(c):
                        by.append((None, None))
                    if by:
                        near[c] = by
                r2 = set()
                for c, by in near.items():
                    comp = w.components[c]
                    if comp.get("forwards_to"):
                        keeps = (comp.get("keeps_source") or comp.get("passthrough")) and self.x != "relay-forgets-the-source"
                        r2 |= {(c, frozenset({*(kept or ()), a} - {None}) if keeps else frozenset()) for a, kept in by}
                for c in told:
                    comp = w.components[c]
                    if comp.get("forwards_to") and not comp.get("delivers_to") and self.x != "call-stops-at-a-relay":
                        keeps = (comp.get("keeps_source") or comp.get("passthrough")) and self.x != "called-relay-shows-nobody"
                        r2.add((c, frozenset({c if self.x == "called-relay-shows-itself" else UNSAID}) if keeps else frozenset()))
                c2 = {c for c, comp in w.components.items() if comp.get("delivers_to") and (
                    comp["senders"] is None or c in self.open or comp.get("unread") and self.x == "unread-is-anybody" or
                    self.x == "relay-sends-by-name" and any(r in x for r, _ in relays for x in [w.roles.get(s, [s]) for s in comp["senders"]]) or
                    any(a in x for a in mine for x in [w.roles.get(s, [s]) for s in comp["senders"]]) or
                    (c in written and self.x != "writes-do-not-send"))}
                c2 |= {c for c in told.union(*(self.forwarded(w, r) for r in calling)) if w.components[c].get("delivers_to")}
                if (r2 <= relays) and (c2 <= channels):
                    break
                relays |= r2
                channels |= c2
            # A message in a function that sends on runs its code, whoever put it there.
            run = told & channels if self.x == "sent-to-a-function-runs-nothing" else channels
            holes = {c for c in set(near) | (told - channels) | run if w.compute(c) and c in exploited}
            by_hole |= holes
            mine |= holes
            if mine == owned and now == held and started == before:
                return dict(sem=sem, held=held, state=state, positions=positions, owned=owned, by_hole=by_hole & set(exploited),
                            near=set(near) | told | channels, started=started)
            owned, held = mine, now

    def unlike(self, w, positions):
        """`positions`, or with `near_alone` one of all that no condition of the model tells apart: a file with fifty
        networks asks of two or three. The oracle asks of each."""
        if not self.near_alone:
            return sorted(positions)
        if not hasattr(self, "named_nets"):
            m = self.m
            lists = [d.get(f) for t in (m.sets, m.policies, m.guardrails, m.components) for d in t.values()
                     for f in ("allow", "deny", "ceiling", "admits")]
            text = " ".join(str(st["conds"]) for xs in lists for st in xs or ())
            self.named_nets = [n for n in sorted(m.networks) if f"'{n}'" in text]
        kinds = {}
        for p in sorted(positions):
            kinds.setdefault(tuple(p != ELSEWHERE and n in self.above(p) for n in self.named_nets), p)
        return sorted(kinds.values())

    def compute(self, w):
        return sorted(c for c in w.components if w.compute(c))

    def holes(self, w, check, start, first=()):
        """The components a hole may be tried in: all compute, or with `near_alone` those that the attacker uses a hole of
        when each has one. A hole in another gives him nothing, which the oracle, trying all, takes for no rule."""
        all_ = self.compute(w)
        return sorted(self.spread(w, check["origin"], start, set(all_), first)["by_hole"]) if self.near_alone else all_

    def in_hands(self, w, who):
        """A component as the subject is the attacker's, whatever its kind."""
        if isinstance(who, list):  # the reading "subjects-together"
            return [c for x in who for c in self.in_hands(w, x)]
        return [who] if who in w.components and (w.compute(who) or self.x != "only-compute-subjects-act") else []

    def goals(self, w, check, who, start, holes):
        r = self.spread(w, check["origin"], start, set(holes), self.in_hands(w, who))
        besides = check.get("besides", ())

        def hit(d):
            if d["action"] == "hold":
                before = start if self.x != "gained-is-held-from-the-start" else start | {
                    s for c in r["owned"] for s in w.components[c]["runs_as"]}
                return self.reaches(r["sem"], d, r["held"], before, r["state"], r["positions"], besides)
            acts = DATA if d["action"] == "any" else (d["action"],)
            return any(self.reach(r["sem"], r["held"], a, c, r["positions"], r["state"], r["owned"]) and (
                self.x != "login-needs-an-admitted-place" or not self.nets(c) or c in r["owned"] or
                any(self.admits(c, p) is not False for p in r["positions"] if p != ELSEWHERE))
                for a in acts for c in self.targets(d))
        return [hit(d) for d in self.deeds(check)]

    def joined(self, w, check, who, start):
        """`cannot(X, ...).from(N).withFootholds(n)`: X is the credential, or the component itself. One attacker
        reaches every deed of a `both`, with one choice of the holes."""
        each = [False] * len(self.deeds(check))
        for k in range(check["footholds"] + 1):
            for s in combinations(self.holes(w, check, start, self.in_hands(w, who)), k):
                got = self.goals(w, check, who, start, s)
                if all(got):
                    return True
                each = [a or b for a, b in zip(each, got)]
        return self.x == "both-with-holes-of-its-own" and all(each)

    def lost(self, w, check):
        """Some component is on a network, and the origin gets to none of them: a route may be missing."""
        starts = sorted(w.networks) if check["origin"] is None else w.positions(check["origin"])
        nets = {x for c in w.components.values() if not c.get("delivers_to") for x in c.get("attaches") or []}
        return bool(nets) and not any(self.carried(n, x) for n in starts for x in nets)

    def unsaid(self, w, asked):
        """The components of which the model does not say who connects to them, or to whom they connect: compute, relays and
        those of `asked`, on no network. A store has none, and a channel is entered by sending."""
        return {c for c, comp in w.components.items() if not comp.get("attaches") and not comp.get("delivers_to")
                and (w.compute(c) or (comp.get("forwards_to") or c in asked) and comp["type"] not in STORES)}

    def suppose(self, w, asked, ask, plain=False):
        """What `ask` answers when anybody may send to each channel whose senders are not read, and call each function that
        may have callers no state shows, and when each component that names no network may be on any. A check without
        permissions (`plain`) reads a component on no network as out of reach, but for a relay that a message gets to. What somebody wrote as fed by a
        channel is entered that way, so nobody connects to it, unless something else speaks of connections: a firewall,
        or a relay in front of it or in it. What an import wrote may be called by others, which it does not say."""
        self.loose = self.unsaid(w, asked)
        self.fed = {c for ch in w.components.values() for r in ch.get("delivers_to") or [] for c in w.roles[r]}
        behind = {c for relay in w.components.values() for r in relay.get("forwards_to") or [] for c in w.roles[r]}
        calls = {c for c, comp in w.components.items() if comp.get("guarded_by") or comp.get("forwards_to")} | behind
        if self.x != "fed-behind-a-relay-is-safe":
            self.fed -= calls
        if self.x != "fed-in-an-import-is-safe":
            self.fed -= {c for c, comp in w.components.items() if generated(comp)}
        if self.x == "fed-is-in-doubt":
            self.fed = set()
        # Nobody connects to what the provider calls.
        if self.x != "claimed-function-is-connected-to":
            self.apart = {c for c in self.loose if self.called(c)}
        if self.x == "claim-says-where-it-connects":
            self.loose -= {c for c in self.apart if self.claimed(c)}
        bare = not self.m.networks
        if bare:
            self.m.networks["somewhere"] = w.networks["somewhere"] = None
        try:
            if plain:
                sent = {c for ch in w.components.values() for r in ch.get("delivers_to") or [] for c in w.roles[r]} | set(
                    filter(self.called, w.components))
                self.loose = {c for c in self.loose & sent if self.forwarded(w, c) and self.x != "message-says-where-the-relay-is"}
            doubts = self.unnamed(w)
            if self.only:
                doubts, self.loose = doubts & self.only[0], self.loose & (self.only[0] | self.only[1])
            if self.x == "each-doubt-alone":
                loose = self.loose
                for one in [{c} for c in sorted(doubts)] + [None]:
                    self.open, self.loose = one or set(), set() if one else loose
                    if (self.open or self.loose) and ask():
                        return True
                return False
            self.open = doubts
            return ask() if self.loose or self.open else False
        finally:
            self.loose, self.fed, self.open, self.apart = set(), set(), set(), set()
            if bare:
                del self.m.networks["somewhere"], w.networks["somewhere"]

    def joined_verdict(self, check):
        """`cannot(...).withFootholds(n)`."""
        if self.reached_by(check):
            return "unmet"
        w = self.wide()
        if check["footholds"] and self.x != "lost-origin-is-met" and self.subjects(check) and self.lost(w, check):
            return "not decided"
        for who in self.subjects(check):
            asked = self.in_hands(w, who)
            if self.x != "unattached-is-out-of-reach" and self.suppose(w, asked, lambda: self.joined(w, check, who, self.start(w, who))):
                return "not decided"
        return "met"

    def needs(self, check, who, opened, loose):
        """Whether the check changes when `opened` alone is open to anybody, and `opened` and `loose` alone may be on any
        network; None for the second is all that names no network."""
        w = self.wide()
        self.only = (set(opened), set(w.components) if loose is None else set(loose))
        try:
            if check["kind"] == "cannot":
                return self.suppose(w, self.in_hands(w, who), lambda: self.joined(w, check, who, self.start(w, who)))
            targets, plain = self.targets(check), not check.get("permissions")
            if plain:
                w = self.without_permissions(w)
            start = set() if plain else {s for s, st in w.sets.items() if st["anyone"]}
            return self.suppose(w, targets, lambda: any(self.hits(w, check, start, s) for k in range(check["n"] + 1)
                                                        for s in combinations(self.holes(w, check, start), k)), plain)
        finally:
            self.only = None

    def hits(self, w, check, start, holes):
        """`resistsCompromise`: a connection to a member, or a right on it."""
        targets = self.targets(check)
        r = self.spread(w, check["origin"], start, set(holes))
        by_net = bool(targets & r["near"])
        by_right = any(self.reach(r["sem"], r["held"], a, c, r["positions"], r["state"], r["owned"]) for a in DATA for c in targets)
        if self.x == "connect-needs-credential" and check.get("permissions"):
            return by_right and (by_net or not any(self.nets(c) for c in targets))
        return by_net or by_right

    def without_permissions(self, w):
        for comp in w.components.values():
            comp.update(runs_as=[], unlocks=[], code_from=[], encrypted_with=[], shareable=False, admits=None)
        for st in w.sets.values():
            st.update(allow=[], policies=[], trusts=[], anyone=False)
        return w

    def minimal_sets(self, check, limit=3):
        """The minimal compromise sets of `resistsCompromise`, with `.withPermissions()` or without."""
        w = self.wide()
        if not check.get("permissions"):
            w = self.without_permissions(w)
        start = {s for s, st in w.sets.items() if st["anyone"]}
        found = []
        for k in range(max(limit, check["n"]) + 1):
            for s in combinations(self.holes(w, check, start), k):
                if not any(set(f) <= set(s) for f in found) and self.hits(w, check, start, s):
                    found.append(s)
        return found

    def resists(self, check):
        w, targets = self.wide(), self.targets(check)
        joined = check.get("permissions")
        if self.minimal_sets(check, 0):
            return "unmet"
        start = {s for s, st in w.sets.items() if st["anyone"]}
        doubted = lambda m, plain: self.suppose(m, targets, lambda: any(
            self.hits(m, check, start if joined else set(), s) for k in range(check["n"] + 1)
            for s in combinations(self.holes(m, check, start if joined else set()), k)), plain)
        fed = {c for ch in w.components.values() for r in ch.get("delivers_to") or [] for c in w.roles[r]}
        silent = {c for c in targets if not self.nets(c) and not w.components[c].get("delivers_to") and c not in fed}
        if not joined:
            # A relay on no network may be reached by anybody, and so what it calls.
            behind = {c for r, d in w.components.items() if not d.get("attaches") for c in self.forwarded(w, r)}
            claimed = {c for c in targets if self.called(c) and self.claimed(c)}
            if silent == targets and not targets & self.unnamed(w) and targets - (claimed - behind):
                return "not decided"
            starts = w.positions(check["origin"])
            # In a model that somebody wrote, a channel that anybody may use says that he thought of the ways in.
            sends = any(comp.get("delivers_to") and comp["senders"] is None for comp in w.components.values()) and not (
                any(map(self.called, w.components)) or any(comp.get("unread") for comp in w.components.values()))
            if self.x == "open-channel-finds-the-routes":
                sends = any(comp.get("delivers_to") and comp["senders"] is None for comp in w.components.values())
            if not sends and not any(self.carried(n, x) for n in starts for c in w.components for x in self.nets(c)):
                return "not decided"
            return "not decided" if doubted(self.without_permissions(self.wide()), True) else "met"
        if self.x == "one-attached-member-answers-for-all":
            return "not decided" if silent == targets and not all(w.components[c]["type"] in STORES for c in targets) else "met"
        # The permissions are all that leads into a store. Of any other part on no network the model does not say
        # who connects to it, and a check that this decides is not called safe.
        if self.lost(w, check) and self.x != "lost-origin-is-met":
            return "not decided"
        return "not decided" if self.x != "unattached-is-out-of-reach" and doubted(w, False) else "met"

    # -- any check -----------------------------------------------------------------------------------------------
    def verdict(self, check):
        return {"can": self.can, "cannot": self.cannot, "resistsCompromise": self.resists}[check["kind"]](check)
