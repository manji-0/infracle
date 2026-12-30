"""What is up while a scenario lasts, for `can(...).during(S)` (docs/permission-questions.md, Decision 5).

Written from docs/language-reference.md (Up conditions, Relation fields), docs/network.md (How routes are
chosen), docs/replicas.md, docs/delayed.md and docs/transitions.md, by recursion over the declarations, with no
circuit and no reading of the crates. A node is up when it serves, degraded or not: a soft dependency that is
down leaves its subject up.

What nobody can tell is asked of `known(doubt)`, true when it is settled in favour of the subject:

  ("figure", X)   the scenario names a network without a figure, or a link that is part of a network. The
                  language gives it no event of its own, and whoever wrote the line means that it is down
  ("needs", C)    a component that the import wrote: the state does not show what it `requires`

It does not know the rules on what crosses a `vpn`, a `directconnect` or a `peering` link, nor a firewall.
"""
import re

FIGURES = ("sla", "estimate", "mtbf", "mttr")
HOURS = {"s": 1 / 3600, "m": 1 / 60, "h": 1, "d": 24}


def split(body):
    parts, depth, cur = [], 0, ""
    for ch in body:
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(ch, 0)
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return [x for x in [*parts, cur.strip()] if x]


def listed(v):
    v = (v or "[]").strip()
    return split(v[1:-1]) if v.startswith("[") else [v]


def hours(text):
    n, unit = re.fullmatch(r"([\d.]+)([smhd])", text).groups()
    return float(n) * HOURS[unit]


def wrapped(item):
    """`soft(X, 1h)` as ("soft", "X", "1h"), and `X` as (None, "X", None)."""
    m = re.fullmatch(r"(\w+)\((\w+)(?:,\s*([\w.]+))?\)", item)
    return m.groups() if m else (None, item, None)


class Outage:
    """`facts`: {name: (type, {field: text}, the fields an `override` wrote)}; `mutant`: see semantics.MUTANTS."""

    def __init__(self, facts, scenario, known, mutant=None):
        self.facts, self.known, self.x = facts, known, mutant
        self.memo = {}
        fields = facts[scenario][1]
        named = [wrapped(x) for f in ("fails", "destroys") for x in listed(fields.get(f))
                 if not (f == "destroys" and mutant == "destroyed-is-not-down")]
        if mutant == "later-is-not-yet":
            named = [n for n in named if n[0] != "after"]
        names = {name for _, name, _ in named}
        self.stopped = {n for n in names if self.event(n)}
        self.eventless = names - self.stopped
        if mutant != "corruption-stops-nobody":
            for r in listed(fields.get("corrupts")):
                self.stopped |= {n for n in self.members(r) if self.kind(n) == "component"}

    # -- the declarations -------------------------------------------------------------------------------------
    def kind(self, n):
        return {"Region": "domain", "Zone": "domain", "Domain": "domain", "Role": "role", "Network": "network",
                "Link": "link", "Flow": "flow"}.get(self.facts[n][0], "component")

    def get(self, n, field):
        return self.facts[n][1].get(field)

    def event(self, n):
        """Whether the thing stops by itself."""
        if self.kind(n) == "network":
            return any(self.get(n, f) for f in FIGURES)
        return self.kind(n) != "link" or not self.get(n, "partOf")

    def members(self, role):
        out = []
        for n, (_, f, _) in self.facts.items():
            if any(wrapped(x)[1] == role for x in listed(f.get("fulfils"))):
                out.append(n)
        return out

    def with_end(self, x):
        """What a `requires` that names `x` needs: a flow needs both ends too, the roles that the part at an
        end fulfils or, when it fulfils none, the part (docs/network.md, "What requires a flow"). An external start
        is a user of the flow. No model here has an end that needs what requires the flow, nor one in a shard."""
        if self.kind(x) != "flow" or self.x == "a-flow-is-the-pipe-alone":
            return [x]
        out = [x]
        for side in ("to", "from"):
            end = self.get(x, side)
            user = side == "from" and self.x != "a-user-is-needed" and self.get(end, "scope") == '"external"'
            if self.kind(end) == "component" and not user:
                out += [wrapped(r)[1] for r in listed(self.get(end, "fulfils"))] or [end]
        return out

    def required(self, n):
        return [(word, e, grace) for word, x, grace in map(wrapped, listed(self.get(n, "requires")))
                for e in self.with_end(x)]

    def level(self, n, level):
        """The domains of a level that a component is in."""
        todo, out = listed(self.get(n, "in")), set()
        while todo:
            d = todo.pop()
            if self.facts[d][0].lower() == level:
                out.add(d)
            todo += listed(self.get(d, "in"))
        return out

    # -- up ---------------------------------------------------------------------------------------------------
    def up(self, n, t=None):
        """Whether `n` serves: at once, or `t` hours after everything of the scenario broke."""
        if (n, t) not in self.memo:
            self.memo[n, t] = getattr(self, "up_" + self.kind(n))(n, t)
        return self.memo[n, t]

    def back(self, n, t):
        repair = self.get(n, "maxRepair")
        return t is not None and repair is not None and hours(repair) <= t

    def stands(self, n, t):
        """Its own event: not one that the scenario stops, or back by `t`."""
        if self.back(n, t):
            return True
        if n in self.eventless:
            if self.x == "no-figure-no-failure":
                return True
            return self.x != "no-figure-is-down" and self.known(("figure", n))
        if n not in self.stopped:
            return True
        return False

    def placed(self, n, t):
        return self.x == "only-what-is-named" or all([self.up(d, t) for d in listed(self.get(n, "in"))])

    def needs(self, n, t):
        """The hard entries of `requires`, and those with a grace, read when it is over."""
        ok = True
        for word, x, grace in self.required(n):
            if self.x == "only-what-is-named":
                continue
            if word is None or (word == "soft" and self.x == "degraded-is-down"):
                ok &= self.up(x, t)
            elif word == "soft" and grace:
                ok &= self.up(x, max(t or 0, hours(grace)))
        return ok

    def up_domain(self, n, t):
        return self.stands(n, t) and self.placed(n, t)

    def up_component(self, n, t):
        ok = self.stands(n, t) and self.placed(n, t)
        starts = [x for word, x, _ in self.required(n) if word == "start"]
        if t is not None and starts and not (self.stands(n, None) and self.placed(n, None)):
            ok &= all([self.up(x, t) for x in starts])
        ok = ok and self.needs(n, t)
        back = self.x == "repaired-part-is-whole" and self.back(n, t)
        if ok and self.written_by_import(n) and self.x != "imported-part-is-whole" and not back:
            ok = self.known(("needs", n))
        return ok

    def written_by_import(self, n):
        """Whether the state is all there is to say what `n` requires. The import writes a `requires` on what it
        knows to need something, and never an empty one."""
        _, f, overridden = self.facts[n]
        if not (f.get("terraform") or f.get("marked") == "true"):
            return False
        return not ("requires" in overridden or ("requires" in f and not listed(f["requires"])))

    def up_role(self, r, t):
        members = self.members(r)
        need = int(self.get(r, "needs") or 1)
        text = lambda f: (self.get(r, f) or "").strip('"')
        if self.x == "only-what-is-named":
            return True
        if text("mode") == "shards":  # every user at once, so every member
            return all([self.up(m, t) for m in members]) and self.needs(r, t)
        marked = [m for m in members for x in listed(self.get(m, "fulfils")) if wrapped(x)[:2] == ("primary", r)]
        if self.x == "one-member-is-enough":
            need = 1
        if self.get(r, "replicas"):
            units = [[m] for m in members]
            if self.get(r, "spreadOver"):
                by = {}
                for m in members:
                    by.setdefault(min(self.level(m, text("spreadOver"))), []).append(m)
                units = list(by.values())
            down = sum(not all([self.up(m, t) for m in u]) for u in units)
            ok = down <= int(self.get(r, "replicas")) - need
        else:
            if text("withoutStandby") == "block":
                need += 1
            holders = marked if text("mode") == "failover" and text("replication") == "none" else members
            ok = sum([self.up(m, t) for m in holders]) >= need
        moves = text("mode") == "failover" or (self.get(r, "switchover") and len(members) > 1)
        starts = [x for word, x, _ in self.required(r) if word == "start"]
        if moves and starts and not all([self.up(x, t) for x in starts]):
            ok = ok and all([self.up(m, t) for m in marked or members])
        return ok and self.needs(r, t)

    def up_network(self, n, t):
        parent = self.get(n, "partOf")
        ok = self.stands(n, t) and self.placed(n, t)
        return ok and (not parent or self.x == "only-what-is-named" or self.up(parent, t))

    up_link = up_network

    def up_flow(self, f, t):
        ends = [[x] if self.kind(x) == "network" else listed(self.get(x, "attaches"))
                for x in (self.get(f, "from"), self.get(f, "to"))]
        return any([self.path_up(p, t) for a in ends[0] for b in ends[1] for p in self.paths(a, b)])

    # -- routes -----------------------------------------------------------------------------------------------
    def above(self, n):
        out = []
        while n and n not in out:
            out.append(n)
            n = self.get(n, "partOf")
        return out

    def beneath(self, n):
        """What has to be up for a network or a link to be up, itself included."""
        todo, out = [n], set()
        while todo:
            x = todo.pop()
            if x not in out:
                out.add(x)
                todo += listed(self.get(x, "in")) + listed(self.get(x, "partOf"))
        return out

    def with_up(self, up):
        """The same outage, but for what `up` names."""
        other = object.__new__(Outage)
        other.facts, other.known, other.x, other.memo = self.facts, self.known, self.x, {}
        other.stopped, other.eventless = self.stopped - up, self.eventless - up
        return other

    def path_up(self, path, t=None):
        return all([self.up(x, t) for x in path])

    def paths(self, start, end):
        """Every simple path from one network to another, each as what has to be up for it."""
        out = []

        def go(at, been, crossed):
            if at == end:
                return out.append(been + crossed)
            shared = next((a for a in self.above(end) if a in self.above(at)), None)
            best = (len(self.above(shared)), "local", shared) if shared else None
            for entry in split((self.get(at, "routes") or "{}").strip()[1:-1]):
                key, hops = (x.strip() for x in entry.split(":", 1))
                if key == "default" or key in self.above(end):
                    depth = 0 if key == "default" else len(self.above(key))
                    if best is None or depth > best[0]:
                        best = (depth, "route", hops)
            if best is None:
                return
            if best[1] == "local":
                if end not in been:
                    out.append(been + [end] + crossed + [best[2]])
                return
            for hop in listed(best[2]):
                if hop == "drop":
                    continue
                for to in self.beyond(hop, at):
                    if to not in been:
                        go(to, been + [to], crossed + [hop])
        go(start, [start], [])
        return out

    def beyond(self, hop, at):
        kind = self.kind(hop)
        if kind == "component":
            return [n for n in listed(self.get(hop, "attaches")) if n != at]
        if kind == "role":
            return self.beyond(self.members(hop)[0], at)
        a, b = listed(self.get(hop, "between"))
        here = self.above(at)
        i, j = (here.index(x) if x in here else len(here) for x in (a, b))
        end = b if i <= j else a
        lands = [n for n in listed(self.get(hop, "entersAt")) if n != end and end in self.above(n)]
        return lands or [end]
