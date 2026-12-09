"""Rename across variants, MODEL directories, libraries."""
from lspc import *
from p_rename import run
from p_rename2 import BASE
V = '''module t.v
extends "./base.infra"
override const Web: Role = { label: "web2", needs: 2, requires: [soft(Db)] }
override A1 { mttr: 2h }
const Cache: Role = { label: "cache", needs: 1 }
const C1: Component = { label: "c1", mtbf: 1000h, mttr: 1h, in: Az2, fulfils: primary(Cache) }
const P: Property = { label: "p", holds: always(up(Db) or not down(Az1)) }
delete LoseAz1
delete survives(Svc, LoseAz1)
'''
V2 = '''module t.v2
extends "./v.infra"
override Web { needs: 1 }
delete P
const LoseDb: Scenario = { label: "x", fails: [D1, Az1] }
meetsRto(Svc, LoseDb)
'''
B2 = BASE.replace('slo: 99.9,', 'slo: 99.9, rto: 1h,')
files = {'base.infra': B2, 'v.infra': V, 'v2.infra': V2}
T = ['base.infra', 'v.infra', 'v2.infra']
for t in T: print(t, cli('check', fixture('v0', files) + '/' + t)[1].splitlines()[1:])
i = 0
for openf, needle, nth, new in [('base.infra', 'Web', 0, 'Front'), ('v.infra', 'Web', 0, 'Front'), ('v2.infra', 'Web', 0, 'Front'), ('base.infra', 'Db', 0, 'Store'), ('v.infra', 'Db', 0, 'Store'),
        ('base.infra', 'Az1', 0, 'ZoneA'), ('v2.infra', 'Az1', 0, 'ZoneA'), ('base.infra', 'LoseAz1', 0, 'Scn'), ('v.infra', 'LoseAz1', 1, 'Scn'), ('base.infra', 'Svc', 0, 'Shop'), ('v.infra', 'Svc', 0, 'Shop'),
        ('base.infra', 'A1', 0, 'App1'), ('v.infra', 'A1', 0, 'App1'), ('v.infra', 'P', 0, 'Prop'), ('v2.infra', 'P', 0, 'Prop'), ('v.infra', 'Cache', 0, 'Kv'),
        # collisions
        ('base.infra', 'Db', 0, 'Cache'), ('base.infra', 'Az2', 0, 'LoseDb'), ('base.infra', 'Az2', 0, 'P'), ('v.infra', 'Cache', 0, 'LoseDb'), ('base.infra', 'D1', 0, 'C1')]:
    i += 1
    run('v%d' % i, files, openf, needle, new, nth=nth, targets=T)
