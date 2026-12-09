"""Rename differential: apply the WorkspaceEdit, compare CLI check/verify before and after (new name mapped back, columns ignored)."""
from lspc import *
import sys
def norm(out, new=None, old=None):
    out = re.sub(r':(\d+):\d+:', r':\1:', out)
    if new: out = re.sub(r'\b%s\b' % re.escape(new), old, out)
    return out
def run(name, files, openf, needle, new, nth=0, targets=None, also_open=(), show=True):
    d = fixture(name, files); p = d + '/' + openf
    targets = [d + '/' + t for t in (targets or [openf])]
    before = {t: (cli('check', t), cli('verify', t)) for t in targets}
    c = Client(root=d); text = c.open(p)
    for o in also_open: c.open(d + '/' + o)
    l, ch = pos_of(text, needle, nth)
    r = c.req('textDocument/rename', dict(c.at(p, l, ch), newName=new))
    c.kill()
    if 'error' in r: print('[%s] %s -> %s REFUSED: %s' % (name, needle, new, r['error']['message'])); return None
    if 'result' not in r: print('[%s] BAD %s' % (name, r)); return None
    edit = r['result'] or {}
    n = sum(len(v) for v in (edit.get('changes') or {}).values())
    apply_edit(edit)
    same = True
    for t in targets:
        a = (cli('check', t), cli('verify', t))
        for k, (x, y) in enumerate(zip(before[t], a)):
            if x[0] != y[0] or norm(x[1]) != norm(y[1], new, needle):
                same = False
                if show:
                    print('[%s] %s -> %s ACCEPTED (%d edits) but %s of %s DIFFERS:' % (name, needle, new, n, ('check', 'verify')[k], os.path.basename(t)))
                    import difflib
                    for dl in difflib.unified_diff(norm(x[1]).splitlines(), norm(y[1], new, needle).splitlines(), 'before rc=%d' % x[0], 'after rc=%d' % y[0], lineterm='', n=0): print('    ' + dl[:260])
    if same: print('[%s] %s -> %s accepted (%d edits), check+verify unchanged' % (name, needle, new, n))
    return d
NET = '''module t.net
const Tokyo: Region = { label: "r", mtbf: 43800h, mttr: 2h }
const Az1: Zone = { label: "z", mtbf: 8760h, mttr: 4h, in: Tokyo }
const Vpc: Network = { label: "vpc", in: Tokyo }
const Pub: Network = { label: "pub", in: Az1, partOf: Vpc }
const Priv: Network = { label: "priv", in: Az1, partOf: Vpc, routes: { OnPrem: Dx1, Ext: Nat } }
const OnPrem: Network = { label: "onprem" }
const Ext: Network = { label: "ext" }
const Dx1: Link = { label: "dx", mtbf: 4380h, mttr: 4h, between: [Priv, OnPrem] }
const Nat: Component = { label: "nat", mtbf: 4000h, mttr: 30m, in: Az1, attaches: [Pub, Priv] }
const Igw: Link = { label: "igw", mtbf: 4380h, mttr: 4h, between: [Pub, Ext] }
const App: Component = { label: "app", type: "vm", mtbf: 1000h, mttr: 1h, in: Az1, attaches: [Priv], fulfils: Web, requires: [ToPay, ToDc] }
const Pay: Component = { label: "pay", scope: "external", estimate: 99.9, attaches: [Ext] }
const Dc: Component = { label: "dc", scope: "external", estimate: 99.9, attaches: [OnPrem] }
const ToPay: Flow = { label: "app to pay", from: App, to: Pay }
const ToDc: Flow = { label: "app to dc", from: App, to: Dc }
const Web: Role = { label: "web", needs: 1 }
const Svc: Service = { label: "svc", slo: 99, requires: [Web] }
const Lose: Scenario = { label: "lose", fails: [Dx1] }
survives(Svc, Lose)
tolerates(Svc, 1)
const P: Property = { label: "p", holds: always(up(Svc) or up(Az1)) }
'''
if __name__ == '__main__':
    # 1. route key renamed to `default`
    run('rk_default', {'a.infra': NET}, 'a.infra', 'Ext', 'default')
    run('rk_default2', {'a.infra': NET}, 'a.infra', 'OnPrem', 'default')
    # 2. notation words
    for i, (needle, new) in enumerate([('Az1', 'or'), ('Az1', 'not'), ('Svc', 'and'), ('Svc', 'up'), ('Web', 'soft'), ('Web', 'primary'), ('Az1', 'true'), ('Svc', 'survives'), ('Lose', 'fails'), ('Tokyo', 'const'), ('Tokyo', 'Region'), ('Web', 'Role'), ('Svc', 'Internet'), ('Ext', 'Internet'), ('Tokyo', 'delete'), ('Tokyo', 'override'), ('Tokyo', 'extends'), ('Tokyo', 'module'), ('Tokyo', 'import'), ('Tokyo', 'interface'), ('Svc', 'always'), ('Az1', 'down'), ('Tokyo', '東京'), ('Tokyo', 'a-b'), ('Tokyo', '1x'), ('Tokyo', ''), ('Tokyo', 'A B'), ('Tokyo', 'Az1'), ('Tokyo', 'x.y'), ('Tokyo', '_'), ('Tokyo', 'label'), ('Tokyo', 'export')]):
        run('w%d' % i, {'a.infra': NET}, 'a.infra', needle, new)
