"""One role of N members needing N-3, in one zone: C(N, 4) cut sets of size 4.

usage: python3 scripts/bench/cutsets_wide.py [N] > model.infra
"""
import sys

n = int(sys.argv[1]) if len(sys.argv) > 1 else 40
out = ['const Az0: Zone = { label: "z", estimate: 99.95 }']
for m in range(n):
    out.append(f'const C{m}: Component = {{ label: "c{m}", estimate: 99.5, in: Az0, fulfils: R }}')
out.append(f'const R: Role = {{ label: "r", needs: {n - 3} }}')
out.append('const S: Service = { label: "s", slo: 99.9, window: 30d, requires: [R] }')
print("\n".join(out))
