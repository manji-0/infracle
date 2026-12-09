"""initializationOptions.verifyTimeoutSeconds: large values."""
from lspc import *
from p_verify import ver, brief, S
p = S + '/checkout/checkout.infra'
for opt in (1e300, 1e20, 1e19, 1e18, 1e10, -1, 0, 'x', 0.0001):
    c = Client(root=S + '/checkout', init_opts={'verifyTimeoutSeconds': opt}, initialize=False)
    r = c.req('initialize', {'processId': None, 'rootUri': None, 'capabilities': {}, 'initializationOptions': {'verifyTimeoutSeconds': opt}})
    if 'EOF' in r: print('verifyTimeoutSeconds=%r -> initialize: server EXIT %s stderr: %s' % (opt, r['exit'], r['stderr'][-400:])); continue
    c.note('initialized', {}); c.open(p)
    r = ver(c, p, timeout=15)
    time.sleep(0.2)
    print('verifyTimeoutSeconds=%r -> verify: %s alive=%s %s' % (opt, brief(r), c.alive(), c.err.decode()[-400:] if not c.alive() else ''))
    c.kill()
