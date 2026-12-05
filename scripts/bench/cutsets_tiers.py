"""TIERS roles of PER members each (needs PER-2), spread over 3 zones, behind one service.

usage: python3 scripts/bench/cutsets_tiers.py TIERS PER > model.infra   (events = TIERS*PER + 3)
"""
import sys
tiers=int(sys.argv[1]); per=int(sys.argv[2])
z=3
out=[]
for i in range(z): out.append(f'const Az{i}: Zone = {{ label: "z{i}", estimate: 99.95 }}')
req=[]
for t in range(tiers):
    for m in range(per):
        out.append(f'const C{t}_{m}: Component = {{ label: "c{t}_{m}", estimate: 99.5, in: Az{m%z}, fulfils: R{t} }}')
    out.append(f'const R{t}: Role = {{ label: "r{t}", needs: {max(1,per-2)} }}')
    req.append(f'R{t}')
out.append(f'const S: Service = {{ label: "s", slo: 99.9, window: 30d, requires: [{", ".join(req)}] }}')
print("\n".join(out))
