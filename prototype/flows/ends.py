#!/usr/bin/env python3
"""What requires a flow requires both of its ends: a second reading of docs/network.md, on random models.

    python3 prototype/flows/ends.py [--bin target/release/infracle] [--seed 1] [--models 2000] [--mutant NAME]

Written from the rule, not from the code:

- A flow alone is up when a path is: its networks and one of the hops between them.
- Whoever requires a flow requires its ends as well, held the same way: for the destination and for the start,
  each role that it fulfils, or itself when it fulfils none. An external start is a user, and is not required.
- An end that itself needs the dependant is not counted (it would close a cycle), and `check` warns, but not
  where the dependant is an end of the flow or a role that an end fulfils.

Each model is asked `survives` for a random outage, and `meetsRto`: with a `maxRepair` on every part and no
switchover, a service is back by `t` exactly when it would be up had the parts that are back by `t` never
stopped. The warnings are compared too. Exit code 1 on any difference.
"""
import argparse, pathlib, random, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

MUTANTS = ["pipe-alone", "the-member-not-its-role", "a-cycle-is-counted-once", "soft-ends-stop", "one-role-of-two",
           "the-start-is-free", "an-external-start-counts"]


class Model:
    def __init__(self, rng):
        self.zones = {f"Z{i}": rng.choice([5, 60]) for i in range(3)}
        roles = [f"R{i}" for i in range(rng.randint(2, 5))]
        comps = [f"C{i}" for i in range(rng.randint(3, 8))]
        self.hops = {f"H{i}": (rng.choice(list(self.zones)), rng.choice([5, 60])) for i in range(2)}
        self.zone = {c: rng.choice(list(self.zones)) for c in comps}
        self.repair = {c: rng.choice([5, 60]) for c in comps}
        self.net = {c: rng.choice("AB") for c in comps}
        self.external = {c for c in comps if rng.random() < .2}
        self.fulfils = {c: rng.sample(roles, rng.choice([0, 1, 1, 1, 2])) for c in comps}
        roles = [r for r in roles if any(r in f for f in self.fulfils.values())]
        self.members = {r: [c for c in comps if r in self.fulfils[c]] for r in roles}
        self.need = {r: rng.randint(1, len(m)) for r, m in self.members.items()}
        self.flows = {f"F{i}": (rng.choice(["NetA", "NetB"] + comps), rng.choice(comps))
                      for i in range(rng.randint(1, 5))}
        self.flows = {f: (a, b) for f, (a, b) in self.flows.items() if a != b}
        # Roles required by hand only go up the list, so that only a flow's end can close a cycle.
        self.requires = {}
        for c in comps:
            low = max([roles.index(r) for r in self.fulfils[c]], default=-1)
            self.requires[c] = self.draw(rng, roles[low + 1:] if rng.random() < .4 else [], .3)
        for i, r in enumerate(roles):
            self.requires[r] = self.draw(rng, roles[i + 1:] if rng.random() < .3 else [], .2)
        self.free_of_cycles(rng)
        for i in range(2):
            self.requires[f"S{i}"] = self.draw(rng, roles if rng.random() < .3 else [], .95)
        everything = list(self.zones) + comps + list(self.hops)
        self.fails = rng.sample(everything, rng.randint(1, 3))

    def draw(self, rng, roles, odds):
        picks = rng.sample(roles, min(len(roles), 1))
        if self.flows and rng.random() < odds:
            picks += rng.sample(list(self.flows), min(len(self.flows), rng.choice([1, 1, 2])))
        return [(x, rng.random() < .15) for x in picks]

    def written(self, n):
        """What `n` stops with, by what is written."""
        return [x for x, _ in self.requires.get(n, [])] + self.members.get(n, [])

    def free_of_cycles(self, rng):
        # A component without a role can still require a role that requires it back by hand: take such out.
        for n in list(self.requires):
            self.requires[n] = [(x, s) for x, s in self.requires[n] if not self.reaches(x, n, self.written)]

    def reaches(self, start, goal, below):
        todo, seen = [start], set()
        while todo:
            n = todo.pop()
            if n == goal:
                return True
            if n not in seen:
                seen.add(n)
                todo += below(n)
        return False

    # -- the rule ---------------------------------------------------------------------------------------------
    def ends(self, f, mutant=None):
        start, c = self.flows[f]
        if start.startswith("Net") or start in self.external and mutant != "an-external-start-counts":
            return self.stands_for(c, mutant)
        if mutant == "the-start-is-free":
            return self.stands_for(c, mutant)
        return self.stands_for(c, mutant) + self.stands_for(start, mutant)

    def stands_for(self, c, mutant):
        if mutant == "the-member-not-its-role":
            return [c]
        return (self.fulfils[c][:1] if mutant == "one-role-of-two" else self.fulfils[c]) or [c]

    def with_ends(self, n):
        return self.written(n) + [e for x, _ in self.requires.get(n, []) if x in self.flows for e in self.ends(x)]

    def counted(self, n, f, mutant=None):
        """The ends of `f` that `n` requires, and those left out with a warning."""
        own = [x for c in self.flows[f] if c in self.fulfils for x in [c] + self.fulfils[c]]
        yes, warned = [], []
        for e in self.ends(f, mutant):
            if not self.reaches(e, n, self.with_ends):
                yes.append(e)
            elif n not in own:
                warned.append((n, f, e))
        return yes, warned

    def up(self, n, stopped, mutant=None, active=()):
        at = lambda x: self.up(x, stopped, mutant, active + (n,))
        if n in active:
            return True
        if n in self.zones:
            return n not in stopped
        if n in self.hops:
            return n not in stopped and self.hops[n][0] not in stopped
        if n in self.flows:
            a, b = self.flows[n]
            start = a[-1] if a.startswith("Net") else self.net[a]
            return start == self.net[b] or any(at(h) for h in self.hops)
        needs = True
        for x, soft in self.requires.get(n, []):
            hold = not soft or mutant == "soft-ends-stop"
            if not soft and not at(x):
                needs = False
            if x in self.flows and hold and mutant != "pipe-alone":
                yes = self.ends(x) if mutant == "a-cycle-is-counted-once" else self.counted(n, x, mutant)[0]
                needs = needs and all(at(e) for e in yes)
        if n in self.members:
            return needs and sum(at(c) for c in self.members[n]) >= self.need[n]
        if n in self.zone:
            return needs and n not in stopped and self.zone[n] not in stopped
        return needs

    def minutes(self, n):
        return self.zones.get(n) or self.repair.get(n) or self.hops[n][1]

    def text(self):
        out = [f'const {z}: Zone = {{ label: "z", mtbf: 8760h, mttr: 1m, maxRepair: {m}m }}' for z, m in self.zones.items()]
        hops = ", ".join(self.hops)
        out += [f'const NetA: Network = {{ label: "a", routes: {{ NetB: [{hops}] }} }}',
                f'const NetB: Network = {{ label: "b", routes: {{ NetA: [{hops}] }} }}']
        out += [f'const {h}: Component = {{ label: "h", type: "router", mtbf: 800h, mttr: 1m, maxRepair: {m}m, in: {z}, '
                f'attaches: [NetA, NetB] }}' for h, (z, m) in self.hops.items()]
        req = lambda n: ("requires: [" + ", ".join(f"soft({x})" if s else x for x, s in self.requires[n]) + "]"
                         if self.requires[n] else "")
        for c, z in self.zone.items():
            more = [req(c), f"fulfils: [{', '.join(self.fulfils[c])}]" if self.fulfils[c] else ""]
            out.append(f'const {c}: Component = {{ label: "c", type: "vm", mtbf: 800h, mttr: 1m, maxRepair: {self.repair[c]}m, '
                       + ('scope: "external", ' if c in self.external else "") + ", ".join([f"in: {z}", f"attaches: [Net{self.net[c]}]"] + [m for m in more if m]) + " }")
        out += [f'const {r}: Role = {{ ' + ", ".join(x for x in ['label: "r"', f"needs: {k}", req(r)] if x) + " }"
                for r, k in self.need.items()]
        out += [f'const {f}: Flow = {{ label: "f", from: {a}, to: {b} }}' for f, (a, b) in self.flows.items()]
        for s in ("S0", "S1"):
            out.append(f'const {s}: Service = {{ ' + ", ".join(x for x in ['label: "s"', "slo: 99", "rto: 30m", req(s)] if x) + " }")
        out.append(f'const X: Scenario = {{ label: "x", fails: [{", ".join(self.fails)}] }}')
        out += [f"{c}({s}, X)" for s in ("S0", "S1") for c in ("survives", "meetsRto")]
        return "module t.ends\n" + "\n".join(out) + "\n"

    def expected(self, mutant=None):
        now = set(self.fails)
        late = {n for n in now if self.minutes(n) > 30}
        word = lambda ok: "met" if ok else "unmet"
        verdicts = {}
        for s in ("S0", "S1"):
            verdicts[f"survives({s}, X)"] = word(self.up(s, now, mutant))
            verdicts[f"meetsRto({s}, X)"] = word(self.up(s, late, mutant))
        warned = {w for n in self.requires for x, _ in self.requires[n] if x in self.flows for w in self.counted(n, x)[1]}
        return verdicts, warned


def ask(binary, folder, seed, mutant):
    m = Model(random.Random(seed))
    path = pathlib.Path(folder) / f"m{seed}.infra"
    path.write_text(m.text())
    r = subprocess.run([binary, "verify", str(path)], capture_output=True, text=True)
    said = r.stdout + r.stderr
    if "error[" in said:
        return seed, "refused", said[:600]
    got = dict(re.findall(r"^((?:survives|meetsRto)\(S\d, X\)): (met|unmet|not decided)", said, re.M))
    warned = set(re.findall(r"warning\[FlowEndNotCounted\]: `(\w+)` requires flow `(\w+)`, whose end `(\w+)`", said))
    verdicts, expected = m.expected(mutant)
    if got == verdicts and warned == expected:
        return seed, "same", (list(got.values()), len(warned), m.expected("pipe-alone")[0] != verdicts)
    return seed, "differs", f"said {got} {sorted(warned)}\nrule {verdicts} {sorted(expected)}\n{m.text()}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bin", default="target/release/infracle")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--models", type=int, default=2000)
    p.add_argument("--mutant", choices=MUTANTS)
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(8) as pool:
        all_ = list(pool.map(lambda s: ask(a.bin, folder, s, a.mutant), range(a.seed, a.seed + a.models)))
    bad = [x for x in all_ if x[1] != "same"]
    same = [x[2] for x in all_ if x[1] == "same"]
    print(f"models {len(all_)}, differ {sum(x[1] == 'differs' for x in bad)}, refused {sum(x[1] == 'refused' for x in bad)}; "
          f"met {sum(v.count('met') for v, _, _ in same)}, unmet {sum(v.count('unmet') for v, _, _ in same)}, "
          f"with a warning {sum(w > 0 for _, w, _ in same)}, the end decides {sum(d for _, _, d in same)}")
    for seed, what, text in bad[:2]:
        print(f"--- seed {seed}: {what}\n{text}")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
