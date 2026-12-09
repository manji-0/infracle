#!/usr/bin/env python3
"""Importance / gain / blast radius cross-check on the fuzz models. Usage: fuzz_imp.py a b"""
import itertools, os, re, subprocess, sys
from fractions import Fraction as Fr
import fuzz
def run(seed):
    m = fuzz.gen(seed); ev = fuzz.Ev(m)
    path = os.path.join(fuzz.OUT, f"i{seed}.infra"); open(path, "w").write(fuzz.emit(m))
    out = subprocess.run([fuzz.BIN, "verify", path], capture_output=True, text=True).stdout
    diffs = []; cur = None
    for line in out.splitlines():
        mm = re.match(r"service (\w+) ", line)
        if mm: cur = mm.group(1); sup = ev.support(cur, "core"); continue
        mm = re.match(r"\s+(\w+)\s+I\(e\)\s+([\d.]+)%\s+gain\s+([\d.]+)%", line)
        if mm and cur:
            e = mm.group(1); others = [x for x in sup if x != e]; imp = Fr(0)
            for bits in itertools.product([0, 1], repeat=len(others)):
                failed = frozenset(x for x, b in zip(others, bits) if b)
                if ev.sf(cur, failed, "core") and not ev.sf(cur, failed | {e}, "core"):
                    p = Fr(1)
                    for x in others:
                        px = fuzz.prob(ev.fig[x], "est"); p *= (1 - px) if x in failed else px
                    imp += p
            gain = imp * (1 - fuzz.prob(ev.fig[e], "est"))
            if abs(Fr(mm.group(2)) / 100 - imp) > Fr(2, 10**7): diffs.append(f"{cur} I({e}) cli={mm.group(2)} exp={float(imp*100):.5f}")
            if abs(Fr(mm.group(3)) / 100 - gain) > Fr(2, 10**7): diffs.append(f"{cur} gain({e}) cli={mm.group(3)} exp={float(gain*100):.5f}")
        mm = re.match(r"  (\w+): down (.*); degraded (.*)$", line)
        if mm:
            e = mm.group(1)
            down = sorted(s["name"] for s in m["services"] if not ev.sf(s["name"], frozenset([e]), "core"))
            deg = sorted(s["name"] for s in m["services"] if ev.sf(s["name"], frozenset([e]), "core") and not ev.sf(s["name"], frozenset([e]), "full"))
            g = lambda t: sorted(x.strip() for x in t.split(",") if x.strip() != "-")
            if g(mm.group(2)) != down or g(mm.group(3)) != deg: diffs.append(f"blast {e}: cli={line.strip()} exp down={down} deg={deg}")
    os.remove(path) if not diffs else None
    return diffs
bad = 0
for s in range(int(sys.argv[1]), int(sys.argv[2])):
    d = run(s)
    if d: bad += 1; print(s, d[:4])
print("bad", bad)
