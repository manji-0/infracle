"""Verdict diagnostics vs CLI verify lines on handmade fixtures (dir model, variant chain), and staleness."""
from lspc import *
from p_verify import ver, brief, vdiags
from p_rename2 import BASE
from p_rename4 import files as MF
from p_hover import V, V2
def cli_verdicts(target, basis='estimate'):
    rc, out = cli('verify', '--basis', basis, target)
    lines = [l.strip() for l in out.splitlines()]
    return rc, [l for l in lines if re.search(r'(: |\s)(met|unmet|not decided)\b', l) and not l.startswith(('outages:', 'asserted'))], out
def compare(name, d, target, openf, basis='estimate'):
    rc, cl, out = cli_verdicts(d + '/' + target, basis)
    c = Client(root=d); c.open(d + '/' + openf)
    r = brief(ver(c, d + '/' + openf, {'basis': basis}))
    vd = vdiags(c)
    print('== %s basis=%s: LSP counts %s ; CLI rc=%d met=%d unmet=%d notdecided=%d' % (name, basis, r, rc, sum(' met' in l and 'unmet' not in l for l in cl), sum('unmet' in l for l in cl), sum('not decided' in l for l in cl)))
    for v in vd:
        msg = re.sub(r'^in \S+: ', '', v[4])
        print('   %s  [%s]' % (v, 'in CLI' if msg.strip() in out or msg.strip()[:100] in out else 'NOT IN CLI OUTPUT'))
    return c
SVC2 = MF['m/sub/svc.infra'] + 'const Pr: Property = { label: "p", holds: always(up(Svc)) }\nmeetsRto(Svc, Lose)\n'
F = dict(MF); F['m/sub/svc.infra'] = SVC2.replace('slo: 99.9,', 'slo: 99.99999, rto: 1m,')
d = fixture('vf1', F)
for b in ('estimate', 'sla'):
    c = compare('dir model, main.infra open (verdicts live in sub/svc.infra, not open)', d, 'm', 'm/main.infra', b)
c.close(d + '/m/main.infra'); print('   after closing the only open doc, verdict diagnostics left:', vdiags(c)); c.kill()
d = fixture('vf2', {'base.infra': BASE.replace('slo: 99.9,', 'slo: 99.99999, rto: 1m,') + 'meetsRto(Svc, LoseAz1)\nconst Pr: Property = { label: "p", holds: always(up(Svc)) }\n', 'v.infra': V, 'v2.infra': V2})
for f in ('base.infra', 'v.infra', 'v2.infra'):
    for b in ('estimate', 'sla'):
        compare(f, d, f, f, b).kill()
