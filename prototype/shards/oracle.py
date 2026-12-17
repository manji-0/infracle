#!/usr/bin/env python3
"""Independent check of docs/shares.md: what `mode: "shards"` reads, against `infracle verify`.

A random model has one or two shards roles. Their members share zones and a common dependency
`D`; a member of `A` may need the second shards role `B` (shares of shares), and a member may
need a failover pair `F` with a switchover. About half the models give members weights
(`share(R, w)`, docs/shares.md P40; a member without one weighs 1). A user is a class: one member
of each shards role, whose share is the product over the roles of its member's weight over the
role's total. Two references:

- Brute force over every failure set and every class, for the structure: the availability is
  the mean over classes weighted by share, `everyone served` the chance every class is up, a cut
  a minimal set that stops some class (with the total share of the classes it stops),
  `survives` met when every class is up, and the outage frequency the weighted mean over
  classes of `sum I(e) / (mtbf + mttr)`.
- Expansion: for each class, the same model with every shards role replaced by its chosen
  member, run through `infracle avail`; the switchover term and the outages of the shards
  model are the weighted mean over these.

Run from the repository root:
    python3 prototype/shards/oracle.py target/release/infracle [cases]
"""
import itertools, os, random, re, subprocess, sys, tempfile
from fractions import Fraction as Fr

ZONES = ["Z1", "Z2"]


def gen(rng):
    m = {"zone": {z: (rng.choice([1000, 2000]), rng.choice([4, 10])) for z in ZONES}}
    m["D"] = (rng.choice(ZONES), 1000, 5)
    roles = {"A": rng.choice([2, 3, 4, 5])}
    if rng.random() < 0.6:
        roles["B"] = rng.choice([2, 3])
    m["roles"] = roles
    m["failover"] = rng.random() < 0.4
    m["failback"] = m["failover"] and rng.random() < 0.5
    members = {}
    for r, n in roles.items():
        for i in range(1, n + 1):
            needs = []
            if rng.random() < 0.4:
                needs.append("D")
            if r == "A" and "B" in roles and rng.random() < 0.5:
                needs.append("B")
            if r == "A" and m["failover"] and i == 1:
                needs.append("F")
            members[f"{r}{i}"] = (r, rng.choice(ZONES), rng.choice([200, 500, 1000]),
                                  rng.choice([1, 4, 10]), needs)
    weighted = rng.random() < 0.5
    m["weight"] = {c: (rng.choice([1, 1, 2, 3, 5, Fr(3, 2)]) if weighted else 1) for c in members}
    # Sometimes the weight 1 is written out, which must read as no `share` at all.
    m["written"] = {c: weighted and rng.random() < 0.3 for c in members}
    m["members"] = members
    svc = ["A"]
    if "B" in roles and rng.random() < 0.5:
        svc.append("B")
    if rng.random() < 0.3:
        svc.append("D")
    m["service"] = svc
    events = ["R"] + ZONES + ["D"] + list(members) + (["F1", "F2"] if m["failover"] else [])
    m["scenario"] = rng.sample(events, rng.choice([1, 2]))
    return m


def text(m, cls=None):
    """The model as .infra; with `cls` (role -> member), each shards role keeps only that member."""
    out = ['const R: Region = { label: "r", mtbf: 100000h, mttr: 4h }']
    for z, (f, r) in m["zone"].items():
        out.append(f'const {z}: Zone = {{ label: "{z}", in: R, mtbf: {f}h, mttr: {r}h }}')
    z, f, r = m["D"]
    out.append(f'const D: Component = {{ label: "d", in: {z}, mtbf: {f}h, mttr: {r}h, fulfils: DR }}')
    out.append('const DR: Role = { label: "dr" }')
    ref = lambda n: "DR" if n == "D" else n
    for name, n in m["roles"].items():
        mode = ', mode: "shards"' if cls is None else ""
        out.append(f'const {name}: Role = {{ label: "{name}"{mode} }}')
    for c, (r, z, f, rep, needs) in m["members"].items():
        keep = cls is None or cls[r] == c
        w = m["weight"][c]
        wtext = str(w) if not isinstance(w, Fr) or w.denominator == 1 else str(float(w))
        wrap = cls is None and (w != 1 or m["written"][c])
        ful = (f", fulfils: share({r}, {wtext})" if wrap else f", fulfils: {r}") if keep else ""
        req = f", requires: [{', '.join(map(ref, needs))}]" if needs else ""
        out.append(f'const {c}: Component = {{ label: "{c}", in: {z}, mtbf: {f}h, mttr: {rep}h{req}{ful} }}')
    if m["failover"]:
        fb = ", failback: 30s" if m["failback"] else ""
        out.append(f'const F: Role = {{ label: "f", mode: "failover", switchover: 60s, replication: "sync"{fb} }}')
        out.append('const F1: Component = { label: "f1", in: Z1, mtbf: 300h, mttr: 2h, fulfils: primary(F) }')
        out.append('const F2: Component = { label: "f2", in: Z2, mtbf: 300h, mttr: 2h, fulfils: F }')
    out.append(f'const S: Service = {{ label: "s", requires: [{", ".join(map(ref, m["service"]))}] }}')
    if cls is None:
        out.append(f'const Sc: Scenario = {{ label: "sc", fails: [{", ".join(m["scenario"])}] }}')
        out.append("survives(S, Sc)")
    return "\n".join(out) + "\n"


def classes(m):
    names = list(m["roles"])
    pools = [[c for c, v in m["members"].items() if v[0] == r] for r in names]
    return [dict(zip(names, pick)) for pick in itertools.product(*pools)]


def weights(m):
    """Each class's share of the users, in the order of `classes`."""
    total = {r: sum(Fr(m["weight"][c]) for c, v in m["members"].items() if v[0] == r)
             for r in m["roles"]}
    out = []
    for cls in classes(m):
        w = Fr(1)
        for r, c in cls.items():
            w *= Fr(m["weight"][c]) / total[r]
        out.append(w)
    return out


def figures(m):
    """(event -> (mtbf, mttr)), (event -> zone or None)."""
    f = {"R": (100000, 4)}
    zone = {"R": None}
    for z, v in m["zone"].items():
        f[z], zone[z] = v, None
    z, a, b = m["D"]
    f["D"], zone["D"] = (a, b), z
    for c, (r, z, a, b, _) in m["members"].items():
        f[c], zone[c] = (a, b), z
    if m["failover"]:
        f["F1"], zone["F1"] = (300, 2), "Z1"
        f["F2"], zone["F2"] = (300, 2), "Z2"
    return f, zone


def up_fn(m, zone):
    def placed(e, up):
        z = zone[e]
        return up["R"] and (z is None or up[z]) and up[e]

    def node(n, up, cls, seen=()):
        if n in m["roles"]:
            return node(cls[n], up, cls)
        if n == "F":
            return placed("F1", up) or placed("F2", up)
        needs = m["members"][n][4] if n in m["members"] else []
        return placed(n, up) and all(node(x, up, cls) for x in needs)

    return lambda up, cls: all(node(n, up, cls) for n in m["service"])


def brute(m):
    f, zone = figures(m)
    events = list(f)
    p = {e: Fr(a, a + b) for e, (a, b) in f.items()}
    up = up_fn(m, zone)
    cl = classes(m)
    states = []
    for bits in itertools.product([True, False], repeat=len(events)):
        s = dict(zip(events, bits))
        pr = Fr(1)
        for e in events:
            pr *= p[e] if s[e] else 1 - p[e]
        states.append((s, pr, [up(s, c) for c in cl]))
    ws = weights(m)
    wsum = lambda u: sum(w for w, x in zip(ws, u) if x)
    mean = sum(pr * wsum(u) for _, pr, u in states)
    everyone = sum(pr for _, pr, u in states if all(u))
    # Outage frequency: per class sum over events of I(e) / (mtbf + mttr), then the mean.
    freq = Fr(0)
    for e in events:
        a, b = f[e]
        i_up = sum(pr / p[e] * wsum(u) for s, pr, u in states if s[e])
        i_dn = sum(pr / (1 - p[e]) * wsum(u) for s, pr, u in states if not s[e])
        freq += (i_up - i_dn) / (a + b)
    # Cuts: minimal sets of up to 3 events whose failure stops some class.
    all_up = {e: True for e in events}
    def share(down):
        s = dict(all_up, **{e: False for e in down})
        return sum(w for w, c in zip(ws, cl) if not up(s, c))
    cuts = []
    for k in (1, 2, 3):
        for down in itertools.combinations(sorted(events), k):
            if any(set(c) <= set(down) for c, _ in cuts):
                continue
            sh = share(down)
            if sh > 0:
                cuts.append((down, sh))
    return {"mean": mean, "everyone": everyone, "freq": freq, "cuts": cuts,
            "scenario": share(m["scenario"])}


def share(s):
    """A share as the CLI prints it: a percentage to one decimal, half up, without a trailing `.0`."""
    tenths = (Fr(s) * 2000 + 1) // 2
    t = f"{tenths // 10}.{tenths % 10}"
    return t[:-2] if t.endswith(".0") else t


def run(binary, cmd, body):
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as t:
        t.write(body)
    try:
        return subprocess.run([binary, cmd, t.name], capture_output=True, text=True).stdout
    finally:
        os.unlink(t.name)


def pct(out, label):
    mm = re.search(re.escape(label) + r":\s+([0-9.]+)%", out)
    return Fr(mm.group(1)) / 100 if mm else None


def per_year(out):
    mm = re.search(r"outages:\s+([0-9.]+) per year", out)
    return Fr(mm.group(1)) if mm else None


def check(binary, m):
    errs = []
    body = text(m)
    out = run(binary, "verify", body)
    b = brute(m)
    tol = Fr(1, 10**7)
    a = pct(out, "availability (exact)")
    if a is None or abs(a - b["mean"]) > tol:
        errs.append(f"availability {a} vs {float(b['mean']):.9f}")
    if True:
        e = pct(out, "everyone served")
        if e is None or abs(e - b["everyone"]) > tol:
            errs.append(f"everyone {e} vs {float(b['everyone']):.9f}")
    # Cuts, worst user, with their shares.
    listed = re.findall(r"^    \{([^}]*)\}(?:\s+\(([\d.]+)% of users\))?$", out, re.M)
    got = sorted((tuple(x.strip() for x in s.split(",")), sh) for s, sh in listed)
    want = sorted((tuple(c), "" if s == 1 else share(s)) for c, s in b["cuts"])
    if got != want:
        errs.append(f"cuts {got} vs {want}")
    sv = re.search(r"survives\(S, Sc\): (\w+)(?:\s+\[([^\]]*)\])?", out)
    want_met = b["scenario"] == 0
    if not sv or (sv.group(1) == "met") != want_met:
        errs.append(f"survives {sv and sv.group(0)} vs share {b['scenario']}")
    elif not want_met and b["scenario"] < 1 and f"down for {share(b['scenario'])}%" not in (sv.group(2) or ""):
        errs.append(f"survives share {sv.group(0)} vs {b['scenario']}")
    if not m["failover"]:
        y = per_year(out)
        want_y = b["freq"] * 8760
        if y is None or abs(y - want_y) > Fr(1, 100):
            errs.append(f"outages {y} vs {float(want_y):.4f}")
    # Expansion: the mean of the per-class models.
    outs = [run(binary, "avail", text(m, c)) for c in classes(m)]
    ws = weights(m)
    for label in ["availability (exact)", "switchover term", "avail. with switchover"]:
        vals = [pct(o, label) for o in outs]
        mean = sum(w * v for w, v in zip(ws, vals))
        got = pct(out, label)
        if got is None or abs(got - mean) > Fr(1, 10**7):
            errs.append(f"{label} {got} vs expansion {float(mean):.9f}")
    ys = [per_year(o) for o in outs]
    y = per_year(out)
    want_y = sum(w * v for w, v in zip(ws, ys))
    if y is None or abs(y - want_y) > Fr(2, 100):
        errs.append(f"outages {y} vs expansion {float(want_y):.4f}")
    return errs


def main():
    binary = sys.argv[1]
    cases = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    bad = 0
    for seed in range(cases):
        m = gen(random.Random(seed))
        errs = check(binary, m)
        if errs:
            bad += 1
            print(f"seed {seed}: " + "; ".join(errs))
    print(f"{cases - bad}/{cases} agree")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
