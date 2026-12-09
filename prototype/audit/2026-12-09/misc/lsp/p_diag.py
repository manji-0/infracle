"""Diagnostics vs CLI check: variants with a broken base, model directories, unsaved buffers, close, files leaving."""
from lspc import *
from p_rename2 import BASE
from p_rename4 import files as MF
def show(c, d, label):
    print(' --', label)
    for u, ds in sorted(c.diags.items()):
        print('   ', urllib.parse.unquote(u).replace('file://' + d, ''), fmt(ds))
def clicheck(d, t):
    rc, out = cli('check', d + '/' + t); return rc, [l.replace(d, '') for l in out.splitlines()[1:] if l]
if __name__ == '__main__':
    # 1. variant whose (closed) base has its own error
    BAD = BASE.replace('in: Az2, fulfils: Web', 'in: Nowhere, fulfils: Web')
    V = 'module t.v\nextends "./base.infra"\noverride D1 { mttr: 2h }\n'
    d = fixture('d1', {'base.infra': BAD, 'v.infra': V})
    print('1. CLI check v.infra', clicheck(d, 'v.infra'))
    c = Client(root=d); c.open(d + '/v.infra'); show(c, d, 'open v only')
    print('   verify:', c.req('workspace/executeCommand', {'command': 'infracle.verify', 'arguments': [uri(d + '/v.infra')]}))
    c.open(d + '/base.infra'); show(c, d, 'then open base')
    c.close(d + '/base.infra'); show(c, d, 'then close base'); c.kill()
    # 1b. base has only a warning
    WARN = BASE + 'const Lone: Component = { label: "lone", mtbf: 1h, mttr: 1h, in: Az1 }\n'
    d = fixture('d1b', {'base.infra': WARN, 'v.infra': V})
    print('1b. CLI check v.infra', clicheck(d, 'v.infra'))
    c = Client(root=d); c.open(d + '/v.infra'); show(c, d, 'open v only'); c.kill()
    # 2. model directory: unsaved member edit, new member not on disk, close
    d = fixture('d2', MF); m = d + '/m'
    print('2. CLI check m', clicheck(d, 'm'))
    c = Client(root=d); t = c.open(m + '/main.infra'); show(c, d, 'open main')
    c.change(m + '/main.infra', t.replace('const Web: Role = { label: "web", needs: 1 }', '')); show(c, d, 'unsaved: Web removed in main (svc.infra not open should get UnknownReference)')
    c.change(m + '/main.infra', t); show(c, d, 'restored')
    c.open(m + '/new.infra', 'module t.new\nconst Web: Role = { label: "dup", needs: 1 }\n'); show(c, d, 'new unsaved member declaring Web again')
    c.close(m + '/new.infra'); show(c, d, 'closed new member (never on disk)')
    c.change(m + '/main.infra', t.replace('in: Az1', 'in: Nope')); show(c, d, 'error in main')
    c.close(m + '/main.infra'); show(c, d, 'closed main with unsaved error'); c.kill()
    # 3. library open vs closed; unsaved library edit seen by importer; library leaves
    c = Client(root=d); t = c.open(m + '/main.infra'); lib = open(m + '/lib/vm.infra').read()
    c.open(m + '/lib/vm.infra', lib.replace('mttr = 30m', 'mttr = 30m\n  bogus = 1')); show(c, d, 'lib open with bad field, main open')
    c.close(m + '/lib/vm.infra'); show(c, d, 'lib closed'); c.kill()
    open(m + '/lib/vm.infra', 'w').write(lib.replace('mttr = 30m', 'mttr = 30m\n  bogus = 1'))
    print('3. CLI check m', clicheck(d, 'm')); print('   CLI check lib', clicheck(d, 'm/lib/vm.infra'))
    c = Client(root=d); t = c.open(m + '/main.infra'); show(c, d, 'lib broken on disk, main open')
    c.change(m + '/main.infra', t.replace('import { Vm, FastVm } from "./lib/vm.infra"\n', '\n')); show(c, d, 'import removed (lib leaves model)')
    c.kill()
