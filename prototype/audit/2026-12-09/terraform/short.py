import re
PRE=('survives','tolerates','meets','resists','reaches')
def vl(t):
    out=[]
    for l in t.splitlines():
        if l.startswith(PRE): out.append(l.strip()[:160])
        elif 'error[' in l or ('warning[' in l and 'Orphan' not in l and 'Unguarded' not in l and 'Vacuous' not in l): out.append(re.sub(r'^\S+ ','',l)[:230])
    return out
def short(o,keys=('verify_old','verify_new'),diff=12,pre=None):
    for k in keys:
        if k in o: print('  ',k,o[k][0],' | '.join(vl(o[k][1])))
    for k in ('drift_oldmodel_newstate','drift_newmodel_newstate'):
        rc,t=o[k]; print('  ',k,rc,' | '.join(re.sub(r'^\S+ ','',l)[:330] for l in t.splitlines() if 'Drift' in l) or ('ok' if rc==0 else 'check-errors'))
    print('   import--check(old gen vs new state):',o['importcheck_old_vs_newstate'][0])
    d=o['diff'].splitlines()[4:4+diff]
    if d: print('\n'.join('      '+l[:420] for l in d))
