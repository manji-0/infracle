"""infracle.verify vs CLI verify; argument forms; timeouts."""
from lspc import *
S = '/Users/manji0/src/infracle/samples'
def vdiags(c):
    out = []
    for u, ds in sorted(c.diags.items()):
        for x in ds:
            if x.get('source') == 'infracle verify':
                out.append((os.path.basename(u), x['range']['start']['line'] + 1, {2: 'warning', 3: 'info'}[x['severity']], x.get('code'), x['message'][:150]))
    return out
def ver(c, p, *extra, timeout=40):
    r = c.req('workspace/executeCommand', {'command': 'infracle.verify', 'arguments': [uri(p), *extra]}, timeout)
    if c.alive(): c.sync()
    return r
def brief(r): return r.get('result', r.get('error', r))
if __name__ == '__main__':
    p = S + '/checkout/checkout.infra'
    c = Client(root=S + '/checkout')
    c.open(p)
    print('estimate      ', brief(ver(c, p)))
    print('{basis:sla}   ', brief(ver(c, p, {'basis': 'sla'})), len(vdiags(c)))
    for arg in ('sla', {'Basis': 'sla'}, {'basis': 'SLA'}, ['sla'], {'basis': None}, 5, None, {'basis': 'sla', 'maxCut': 1}):
        r = brief(ver(c, p, arg)); print('arg %-28r -> %s ; PerfectSla shown: %s' % (arg, r, any(v[3] == 'PerfectSla' for v in vdiags(c))))
    print('extra third arg', brief(ver(c, p, {'basis': 'estimate'}, {'basis': 'sla'})))
    print('no arguments  ', brief(c.req('workspace/executeCommand', {'command': 'infracle.verify', 'arguments': []})))
    print('non-file uri  ', brief(c.req('workspace/executeCommand', {'command': 'infracle.verify', 'arguments': ['untitled:1']})))
    print('not open      ', brief(ver(c, S + '/failover/failover.infra')))
    print('other command ', brief(c.req('workspace/executeCommand', {'command': 'x', 'arguments': []})))
    # unsaved buffer: verdict follows the buffer, not the disk
    t = open(p).read()
    c.change(p, t.replace('slo: 99.9,', 'slo: 90,'))
    print('unsaved slo 90', brief(ver(c, p)), [v for v in vdiags(c) if 'slo' in v[4]])
    c.kill()
