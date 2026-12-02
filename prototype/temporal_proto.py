#!/usr/bin/env python3
"""Throwaway explicit-state explorer for the infracle temporal design. Not the product.

Builds the whole reachable graph of the failure/repair/failover transition system for one
.infra file, then decides each `property` the way docs/temporal.md specifies: safety by a
reachable bad state, liveness by a reachable triggered state that can stay off the goal
until a weakly fair stop or a weakly fair strongly connected component.

usage: python3 -I temporal_proto.py FILE.infra [--faults N]
"""
import os
import sys
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import infracle_proto as ip  # noqa: E402

FORMS = {"single_active", "recovers", "always"}


def parse(text):
    t, i = ip.tokens(text), 0
    decls, preds, props, current = {}, [], [], None
    while i < len(t):
        if t[i] == "module":
            i += 2
        elif t[i] in ip.KINDS or t[i] == "property":
            kind, ident, label = t[i], t[i + 1], t[i + 2].strip('"')
            i += 3
            clauses = {}
            while i + 1 < len(t) and t[i] in ip.CLAUSES | {"fencing"} and t[i + 1] != "(":
                clauses[t[i]] = t[i + 1].strip('"')
                i += 2
            if kind == "property":
                current = ident
                props.append({"id": ident, "label": label})
            else:
                decls[ident] = {"kind": kind, "id": ident, "label": label, **clauses}
        else:
            name = t[i]
            i, args = ip.group(t, i + 1)
            chain = {}
            while i < len(t) and t[i] == ".":
                cname = t[i + 1]
                i, cargs = ip.group(t, i + 2)
                chain[cname] = cargs
            if name in FORMS:
                props[-1].update(form=name, args=args, chain=chain)
                assert props[-1]["id"] == current
            else:
                preds.append((name, args, chain))
    return decls, preds, props


class System:
    def __init__(self, m, faults, over=None):
        self.m, self.faults = m, faults
        self.events = sorted(m.basic)
        self.roles = sorted(r for r, v in m.d.items() if v["kind"] == "role" and v.get("mode") == "failover")
        # a partition event per failover member: the member runs, but the monitor cannot see it
        self.isolations = [f"Isolate:{c}" for r in self.roles for c in m.members[r]]
        self.events = self.events + self.isolations
        self.fallible = [e for e in self.events
                         if over is None or (over == "partition" and e in self.isolations)
                         or (e in m.d and m.d[e].get("level") == over)]

    def initial(self):
        roles = tuple((self.m.members[r].index(self.m.primary[r]), "serving",
                       frozenset({self.m.primary[r]})) for r in self.roles)
        return (frozenset(), 0, roles)

    def role_state(self, s, r):
        return s[2][self.roles.index(r)]

    # the static structure function, with each failover role read from its state
    def up(self, s, n, memo=None):
        memo = {} if memo is None else memo
        if n in memo:
            return memo[n]
        if n in self.roles:
            act, phase, _ = self.role_state(s, n)
            r = (phase == "serving" and self.up(s, self.m.members[n][act], memo)
                 and all(self.up(s, x, memo) for x in self.m.deps(n, False)))
            memo[n] = r
            return r
        down = s[0]
        v = self.m.d[n]
        k = v["kind"]
        if k == "domain":
            r = n not in down and (n not in self.m.parent or self.up(s, self.m.parent[n], memo))
        elif k == "component":
            r = (n not in down and all(self.up(s, x, memo) for x in self.m.placed.get(n, []))
                 and all(self.up(s, x, memo) for x in self.m.deps(n, False)))
        elif k == "role":
            live = sum(self.up(s, c, memo) for c in self.m.members.get(n, []))
            r = live >= int(v.get("needs", 1)) and all(self.up(s, x, memo) for x in self.m.deps(n, False))
        else:
            r = all(self.up(s, x, memo) for x in self.m.deps(n, False))
        memo[n] = r
        return r

    def visible(self, s, c):
        return self.up(s, c) and f"Isolate:{c}" not in s[0]

    def with_role(self, s, r, new):
        roles = list(s[2])
        roles[self.roles.index(r)] = new
        return (s[0], s[1], tuple(roles))

    # (label, fair, target) for every enabled action
    def moves(self, s):
        down, used, _ = s
        out = []
        for e in self.events:
            if e in self.fallible and e not in down and used < self.faults:
                out.append((f"Fail({e})", False, (down | {e}, used + 1, s[2])))
            if e in down:
                out.append((f"Repair({e})", False, (down - {e}, used, s[2])))
        for r in self.roles:
            act, phase, believes = self.role_state(s, r)
            members = self.m.members[r]
            fenced = self.m.d[r].get("fencing") == "on"
            if phase == "serving" and not self.visible(s, members[act]):
                out.append((f"Detect({r})", True, self.with_role(s, r, (act, "switching", believes))))
            if phase == "switching":
                if self.visible(s, members[act]):
                    out.append((f"Resume({r})", True, self.with_role(s, r, (act, "serving", believes))))
                for i, c in enumerate(members):
                    if i != act and self.visible(s, c):
                        nb = frozenset({c}) if fenced else believes | {c}
                        out.append((f"Promote({r},{c})", True, self.with_role(s, r, (i, "serving", nb))))
            for c in believes:
                if c != members[act] and self.visible(s, c):
                    out.append((f"StepDown({r},{c})", True, self.with_role(s, r, (act, phase, believes - {c}))))
        return out


def explore(sys_, cap=2_000_000):
    init = sys_.initial()
    parent = {init: None}
    edges = {}
    q = deque([init])
    while q:
        s = q.popleft()
        edges[s] = sys_.moves(s)
        for label, _, t in edges[s]:
            if t not in parent:
                if len(parent) >= cap:
                    return None
                parent[t] = (s, label)
                q.append(t)
    return parent, edges


def trace(parent, s):
    out = []
    while parent[s] is not None:
        s, label = parent[s][0], parent[s][1]
        out.append(label)
    return list(reversed(out))


def sccs(nodes, succ):
    index, low, stack, on, out, n = {}, {}, [], set(), [], [0]
    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(succ(root)))]
        index[root] = low[root] = n[0]
        n[0] += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = n[0]
                    n[0] += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(succ(w))))
                    advanced = True
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = set()
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp.add(w)
                    if w == v:
                        break
                out.append(comp)
    return out


def liveness(edges, trigger, goal):
    states = list(edges)
    n_set = {s for s in states if not goal(s)}

    def succ_n(s):
        return [t for _, _, t in edges[s] if t in n_set and t != s]

    def fair_enabled(s):
        return {lab for lab, fair, t in edges[s] if fair and t != s}

    ends = set()
    for s in n_set:
        if not fair_enabled(s):
            ends.add(s)
    for comp in sccs(sorted(n_set, key=repr), succ_n):
        inner = {lab for s in comp for lab, fair, t in edges[s] if fair and t in comp and t != s}
        has_edge = any(t in comp and t != s for s in comp for _, _, t in edges[s])
        if not has_edge:
            continue
        labels = set().union(*(fair_enabled(s) for s in comp))
        if all(lab in inner or any(lab not in fair_enabled(s) for s in comp) for lab in labels):
            ends |= comp
    pred = {s: [] for s in n_set}
    for s in n_set:
        for t in succ_n(s):
            pred[t].append(s)
    avoid, q = set(ends), deque(ends)
    while q:
        t = q.popleft()
        for s in pred[t]:
            if s not in avoid:
                avoid.add(s)
                q.append(s)
    bad = [s for s in states if s in avoid and trigger(s)]
    return bad, ends


def main():
    path = sys.argv[1]
    default_faults = int(sys.argv[sys.argv.index("--faults") + 1]) if "--faults" in sys.argv else 1
    decls, preds, props = parse(open(path, encoding="utf-8").read())
    m = ip.Model(decls, preds)
    for p in props:
        faults = int(p["chain"].get("faults", [default_faults])[0])
        # recovers asks for recovery by failover alone: Repair is never weakly fair.
        if "without" in p["chain"]:
            sys.exit(f"property {p['id']}: UnknownMethod: `.without` does not exist; recovers already excludes repair")
        over = p["chain"].get("over", [None])[0]
        sys_ = System(m, faults, over)
        res = explore(sys_)
        if res is None:
            print(f"property {p['id']}: not decided (state cap)")
            continue
        parent, edges = res
        head = f"property {p['id']} {p['form']}({', '.join(p['args'])}) faults={faults} over={over} states={len(edges)}"
        if p["form"] == "single_active":
            r = p["args"][0]
            bad = [s for s in edges if sum(sys_.up(s, c) for c in sys_.role_state(s, r)[2]) > 1]
            if bad:
                first = min(bad, key=lambda s: len(trace(parent, s)))
                print(f"{head}: unmet  trace {' ; '.join(trace(parent, first))}")
            else:
                print(f"{head}: met")
        elif p["form"] == "recovers":
            node = p["args"][0]
            bad, ends = liveness(edges, lambda s: not sys_.up(s, node), lambda s: sys_.up(s, node))
            if bad:
                first = min(bad, key=lambda s: len(trace(parent, s)))
                stop = "stop" if first in ends else "path to a fair end"
                print(f"{head}: unmet  prefix {' ; '.join(trace(parent, first)) or '(initial)'} then {stop}, down={sorted(first[0])}")
            else:
                print(f"{head}: met")


if __name__ == "__main__":
    main()
