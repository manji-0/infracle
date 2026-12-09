#!/usr/bin/env python3
"""--basis sla cross-check: avail, fully up, cut sets, switchover term. Every component gets an sla
(so its placement folds); some roles get one (members fold, their requires stay: P30). Semantics from language-reference
'Up conditions' + delayed.md ('folded events have no maxRepair')."""
import itertools, os, random, re, subprocess, sys
from fractions import Fraction as Fr
import fuzz
class EvS(fuzz.Ev):
    def __init__(s, m, rsla):
        super().__init__(m); s.rsla = rsla
        s.fig = dict(s.fig); 
        for r in rsla: s.fig["@" + r] = {"rep": None}
    def ev_up(s, e, failed, t):
        if e in s.cm or e.startswith("@"): return e not in failed      # folded: never back
        return super().ev_up(e, failed, t)
    def up(s, n, failed, mode, t, memo):
        key = (n, t)
        if key in memo: return memo[key]
        if n in s.cm:
            v = (n not in failed) and s.deps(s.cm[n]["requires"], failed, mode, t, memo)
        elif n in s.rsla:
            # P30: the contract covers the members, not what they require; k units must
            # still have their members' requires up. No spare: the members are folded.
            ro = s.rm[n]; us = s.units(ro)
            k = len(us) - (ro["replicas"] - ro["needs"]) if ro["replicas"] else ro["needs"]
            cnt = sum(all(s.deps(s.cm[c]["requires"], failed, mode, t, memo) for c in u) for u in us)
            v = ("@" + n not in failed) and cnt >= k and s.deps(ro["requires"], failed, mode, t, memo)
        else:
            return super().up(n, failed, mode, t, memo)
        memo[key] = v; return v
    def supp(s, n, mode):
        out = set(); seen = set()
        def go(n, t):
            if (n, t) in seen: return
            seen.add((n, t))
            def deps(reqs):
                for tgt, kind, g in reqs:
                    if kind == "hard": go(tgt, t)
                    elif kind == "soft":
                        if mode == "full": go(tgt, t)
                    else:
                        if mode == "full": go(tgt, t)
                        go(tgt, g[1] if t is None or g[1] > t else t)
            if n in s.cm: out.add(n); deps(s.cm[n]["requires"])
            elif n in s.rsla:
                out.add("@" + n); deps(s.rm[n]["requires"])
                for c in s.rm[n]["members"]: deps(s.cm[c]["requires"])
            elif n in s.rm:
                for c in s.rm[n]["members"]: go(c, t)
                deps(s.rm[n]["requires"])
            else: deps(s.sm[n]["requires"])
        go(n, None); return sorted(out)
def run(seed):
    m = fuzz.gen(seed); r = random.Random(seed * 7 + 1)
    sla = {c["name"]: Fr(r.choice(["99", "99.5", "95", "90"])) for c in m["comps"]}
    rsla = {ro["name"]: Fr(r.choice(["99.9", "98", "97"])) for ro in m["roles"] if r.random() < 0.35}
    src = fuzz.emit(m)
    for c, v in sla.items(): src = src.replace(f'const {c}: Component = {{ label: "{c}"', f'const {c}: Component = {{ label: "{c}", sla: {float(v):g}')
    for ro, v in rsla.items(): src = src.replace(f'const {ro}: Role = {{ label: "{ro}"', f'const {ro}: Role = {{ label: "{ro}", sla: {float(v):g}')
    src = "\n".join(l for l in src.splitlines() if not l.startswith(("survives", "tolerates"))) + "\n"
    path = os.path.join(fuzz.OUT, f"s{seed}.infra"); open(path, "w").write(src)
    out = subprocess.run([fuzz.BIN, "avail", path, "--basis", "sla"], capture_output=True, text=True).stdout
    if "error[" in out: os.remove(path); return ["skip"]
    out += subprocess.run([fuzz.BIN, "cuts", path, "--basis", "sla"], capture_output=True, text=True).stdout
    ev = EvS(m, rsla); svc, _ = fuzz.parse(out); diffs = []
    P = lambda e: (rsla[e[1:]] if e.startswith("@") else sla[e]) / 100
    for s in m["services"]:
        sn = s["name"]; g = svc[sn]
        for mode, key in (("core", "avail"), ("full", "full")):
            sup = ev.supp(sn, mode); tot = Fr(0); tab = {}
            for bits in itertools.product([0, 1], repeat=len(sup)):
                failed = frozenset(e for e, b in zip(sup, bits) if b); v = ev.sf(sn, failed, mode); tab[failed] = v
                if v:
                    p = Fr(1)
                    for e in sup: p *= (1 - P(e)) if e in failed else P(e)
                    tot += p
            if "not decided" in g.get(key, "not decided"): diffs.append(f"{sn} {key} cli={g.get(key)}"); continue
            if abs(Fr(fuzz.PCT.search(g[key]).group(1)) / 100 - tot) > Fr(2, 10**7): diffs.append(f"{sn} {key} cli={g[key]} exp={fuzz.pct(tot)}")
            if mode == "core":
                cuts = []
                for k in range(4):
                    for comb in itertools.combinations(sup, k):
                        fs = frozenset(comb)
                        if not tab[fs] and not any(set(c) <= fs for c in cuts): cuts.append(comb)
                exp = sorted(tuple(sorted(x.lstrip("@") for x in c)) for c in cuts)
                got = sorted(tuple(sorted(c)) for c in g["cuts"])
                if exp != got: diffs.append(f"{sn} cuts cli={got} exp={exp}")
    if not diffs: os.remove(path)
    return diffs
bad = skip = 0
for s in range(int(sys.argv[1]), int(sys.argv[2])):
    d = run(s)
    if d == ["skip"]: skip += 1
    elif d: bad += 1; print(s, d[:4])
print("bad", bad, "skip", skip)
