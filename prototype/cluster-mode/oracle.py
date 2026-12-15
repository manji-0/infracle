#!/usr/bin/env python3
"""Independent check of docs/cluster-mode.md: a shards role whose members are roles, and
`quorum: "majority"`, against `infracle verify`.

A random model has one shards role `G` of two to four members. A member is a failover role of
one or two nodes (a shard), or now and then a component. Nodes sit in two or three zones. With
`quorum`, a user is served only while more than half of the members are up. Brute force over
every failure set and every class gives the mean availability, `everyone served`, the cuts with
the share of users each stops, and the share a scenario stops.

Run from the repository root:
    python3 prototype/cluster-mode/oracle.py target/release/infracle [cases]
"""
import itertools, os, random, re, subprocess, sys, tempfile
from fractions import Fraction as Fr


def gen(rng):
    zones = ["Za", "Zb", "Zc"][: rng.choice([2, 3])]
    m = {"zones": {z: (rng.choice([1000, 8760]), rng.choice([2, 4])) for z in zones}}
    members = []
    for i in range(rng.choice([2, 3, 4])):
        if rng.random() < 0.2:
            members.append(("comp", [(rng.choice(zones), rng.choice([500, 2000]), 1)]))
        else:
            n = rng.choice([1, 2, 2])
            members.append(("shard", [(rng.choice(zones), rng.choice([500, 2000]), rng.choice([1, 3]))
                                      for _ in range(n)]))
    m["members"] = members
    m["quorum"] = rng.random() < 0.6
    events = list(zones) + [f"N{i}_{j}" for i, (_, nodes) in enumerate(members) for j in range(len(nodes))]
    m["scenario"] = rng.sample(events, rng.choice([1, 2]))
    return m


def text(m):
    out = []
    for z, (f, r) in m["zones"].items():
        out.append(f'const {z}: Zone = {{ label: "{z}", mtbf: {f}h, mttr: {r}h }}')
    q = ', quorum: "majority"' if m["quorum"] else ""
    out.append(f'const G: Role = {{ label: "g", mode: "shards"{q} }}')
    for i, (kind, nodes) in enumerate(m["members"]):
        if kind == "comp":
            z, f, r = nodes[0]
            out.append(f'const N{i}_0: Component = {{ label: "n", in: {z}, mtbf: {f}h, mttr: {r}h, fulfils: G }}')
            continue
        if len(nodes) == 2:
            out.append(f'const S{i}: Role = {{ label: "s{i}", needs: 1, mode: "failover", switchover: 30s, '
                       f'replication: "async", maxLag: 1s, fulfils: G }}')
        else:
            out.append(f'const S{i}: Role = {{ label: "s{i}", needs: 1, fulfils: G }}')
        for j, (z, f, r) in enumerate(nodes):
            ful = f"primary(S{i})" if len(nodes) == 2 and j == 0 else f"S{i}"
            out.append(f'const N{i}_{j}: Component = {{ label: "n", in: {z}, mtbf: {f}h, mttr: {r}h, fulfils: {ful} }}')
    out.append('const Svc: Service = { label: "svc", requires: [G] }')
    out.append(f'const Sc: Scenario = {{ label: "sc", fails: [{", ".join(m["scenario"])}] }}')
    out.append("survives(Svc, Sc)")
    return "\n".join(out) + "\n"


def brute(m):
    f = dict(m["zones"])
    zone = {z: None for z in m["zones"]}
    for i, (_, nodes) in enumerate(m["members"]):
        for j, (z, a, b) in enumerate(nodes):
            f[f"N{i}_{j}"], zone[f"N{i}_{j}"] = (a, b), z
    events = list(f)
    p = {e: Fr(a, a + b) for e, (a, b) in f.items()}
    n = len(m["members"])

    def served(up):
        alive = [any(up[f"N{i}_{j}"] and up[zone[f"N{i}_{j}"]] for j in range(len(nodes)))
                 for i, (_, nodes) in enumerate(m["members"])]
        gate = not m["quorum"] or sum(alive) >= n // 2 + 1
        return [a and gate for a in alive]

    mean = everyone = Fr(0)
    for bits in itertools.product([True, False], repeat=len(events)):
        s = dict(zip(events, bits))
        pr = Fr(1)
        for e in events:
            pr *= p[e] if s[e] else 1 - p[e]
        u = served(s)
        mean += pr * sum(u) / n
        everyone += pr * all(u)

    def share(down):
        s = {e: e not in down for e in events}
        return Fr(sum(not x for x in served(s)), n)

    cuts = []
    for k in (1, 2, 3):
        for down in itertools.combinations(sorted(events), k):
            if any(set(c) <= set(down) for c, _ in cuts):
                continue
            sh = share(down)
            if sh > 0:
                cuts.append((down, sh))
    return {"mean": mean, "everyone": everyone, "cuts": cuts, "scenario": share(m["scenario"])}


def pct(out, label):
    mm = re.search(re.escape(label) + r":\s+([0-9.]+)%", out)
    return Fr(mm.group(1)) / 100 if mm else None


def share_text(s):
    t = f"{float(s) * 100:.1f}"
    return t[:-2] if t.endswith(".0") else t


def check(binary, m):
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as t:
        t.write(text(m))
    try:
        out = subprocess.run([binary, "verify", t.name], capture_output=True, text=True).stdout
    finally:
        os.unlink(t.name)
    b = brute(m)
    errs = []
    tol = Fr(1, 10**7)
    for label, want in [("availability (exact)", b["mean"]), ("everyone served", b["everyone"])]:
        got = pct(out, label)
        if got is None or abs(got - want) > tol:
            errs.append(f"{label}: {got and float(got)} vs {float(want):.9f}")
    listed = {}
    for line in out.splitlines():
        mm = re.match(r"\s+\{([^}]*)\}(?:\s+\(([0-9.]+)% of users\))?$", line)
        if mm:
            names = tuple(sorted(x.strip() for x in mm.group(1).split(",")))
            listed[names] = mm.group(2) or "100"
    want = {tuple(sorted(c)): share_text(sh) for c, sh in b["cuts"]}
    if listed != want:
        errs.append(f"cuts: {sorted(listed.items())} vs {sorted(want.items())}")
    sv = re.search(r"survives\(Svc, Sc\): (\w+)", out)
    met = b["scenario"] == 0
    if not sv or (sv.group(1) == "met") != met:
        errs.append(f"survives: {sv and sv.group(1)} vs {'met' if met else 'unmet'}")
    return errs, out


def main():
    binary = sys.argv[1]
    cases = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    bad = 0
    for seed in range(cases):
        m = gen(random.Random(seed))
        errs, out = check(binary, m)
        if errs:
            bad += 1
            if bad <= 3:
                print(f"seed {seed}:\n{text(m)}" + "\n".join(errs))
    print(f"{cases - bad} of {cases} agree")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
