"""Prints a model of N failover shards in one shards role, for timing `infracle verify`.

Usage: python3 scale.py N [q]   # q adds quorum: "majority"

Each shard is a primary and a replica in two of three zones, in turn, as the
figures of docs/cluster-mode.md (Cost) were measured on.
"""
import sys
n = int(sys.argv[1])
q = sys.argv[2:] == ["q"]
out='const Za: Zone = { label: "a", mtbf: 8760h, mttr: 4h }\nconst Zb: Zone = { label: "b", mtbf: 8760h, mttr: 4h }\nconst Zc: Zone = { label: "c", mtbf: 8760h, mttr: 4h }\n'
out+='const G: Role = { label: "g", mode: "shards"%s }\n' % (', quorum: "majority"' if q else '')
zs=['Za','Zb','Zc']
for i in range(n):
    p,r=zs[i%3],zs[(i+1)%3]
    out+=f'const S{i}: Role = {{ label: "s", needs: 1, mode: "failover", switchover: 30s, replication: "async", maxLag: 1s, fulfils: G }}\nconst P{i}: Component = {{ label: "p", in: {p}, mtbf: 2000h, mttr: 1h, fulfils: primary(S{i}) }}\nconst R{i}: Component = {{ label: "r", in: {r}, mtbf: 2000h, mttr: 1h, fulfils: S{i} }}\n'
out+='const Svc: Service = { label: "svc", slo: 99.9, rto: 5m, requires: [G] }\nconst LoseA: Scenario = { label: "a", fails: [Za] }\nsurvives(Svc, LoseA)\nmeetsRto(Svc, LoseA)\n'
print(out,end='')
