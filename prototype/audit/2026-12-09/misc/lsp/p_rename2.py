"""Rename: captures, trades, syntax errors."""
from lspc import *
from p_rename import run, NET
BASE = '''module t.b
const Tokyo: Region = { label: "r", mtbf: 43800h, mttr: 2h }
const Az1: Zone = { label: "z", mtbf: 8760h, mttr: 4h, in: Tokyo }
const Az2: Zone = { label: "z2", mtbf: 8760h, mttr: 4h, in: Tokyo }
const A1: Component = { label: "a1", mtbf: 1000h, mttr: 1h, in: Az1, fulfils: Web }
const A2: Component = { label: "a2", mtbf: 1000h, mttr: 1h, in: Az2, fulfils: Web }
const D1: Component = { label: "d1", mtbf: 1000h, mttr: 1h, in: Az1, fulfils: Db }
const Web: Role = { label: "web", needs: 1, requires: [Db] }
const Db: Role = { label: "db", needs: 1 }
const Svc: Service = { label: "svc", slo: 99.9, requires: [Web] }
const LoseAz1: Scenario = { label: "lose", fails: [Az1] }
survives(Svc, LoseAz1)
'''
if __name__ == '__main__':
    # (a) dangling reference captured: Cache is undeclared; rename Db -> Cache
    A = BASE.replace('requires: [Db] }', 'requires: [Db, soft(Cache)] }')
    run('capture', {'a.infra': A}, 'a.infra', 'Db', 'Cache', nth=1)
    # (a2) dangling in a check: survives(Svc, LoseAz2) undeclared; rename LoseAz1 -> LoseAz2
    A2 = BASE + 'survives(Svc, LoseAz2)\n'
    run('capture2', {'a.infra': A2}, 'a.infra', 'LoseAz1', 'LoseAz2')
    # (b) trade one DuplicateDeclaration for another
    B = BASE + 'const Az1: Zone = { label: "dup", mtbf: 1h, mttr: 1h, in: Tokyo }\n'
    run('trade', {'a.infra': B}, 'a.infra', 'Az1', 'Az2')
    run('trade_b', {'a.infra': B}, 'a.infra', 'Az1', 'Az2', nth=4)
    # (c) syntax error: a use sits in a statement that does not parse
    C = BASE.replace('const Svc: Service = { label: "svc", slo: 99.9, requires: [Web] }', 'const Svc: Service = { label: "svc", slo: 99.9, requires: [Web] ')
    d = run('syntax', {'a.infra': C}, 'a.infra', 'Web', 'Front', nth=0)
    if d: print(open(d + '/a.infra').read())
    C2 = BASE.replace('survives(Svc, LoseAz1)', 'survives(Svc, LoseAz1')
    d = run('syntax2', {'a.infra': C2}, 'a.infra', 'LoseAz1', 'Gone')
    if d: print(open(d + '/a.infra').read()[-120:])
