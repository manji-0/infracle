"""Rename of interfaces, networks and compromise names across a variant; verify on degenerate models."""
from lspc import *
from p_rename import run, NET
from p_verify import ver, brief
B = NET.replace('module t.net\n', 'module t.net\ninterface Rack extends Zone {\n  mtbf = 8760h\n  mttr = 4h\n}\ninterface Box extends Component {\n  mtbf = 1000h\n  in: Rack\n}\n') \
    + 'const Internet: Network = { label: "inet" }\nconst Fw: Firewall = { label: "fw", allows: [Pub] }\nconst R2: Rack = { label: "rack", in: Tokyo }\nresistsCompromise(App, 1)\nresistsCompromise(App, 0).from(Ext)\n'
V = '''module t.v
extends "./base.infra"
interface BigBox extends Box {
  mttr = 3h
}
override const App: Box = { label: "app", type: "vm", mttr: 1h, in: R2, attaches: [Priv], guardedBy: [Fw], fulfils: Web, requires: [ToPay, ToDc] }
override Priv { routes: { OnPrem: Dx1, Ext: [Nat], default: Nat } }
const App2: BigBox = { label: "app2", type: "vm", in: R2, attaches: [Priv], fulfils: Web }
const ToExt: Flow = { label: "f", from: App2, to: Ext }
delete resistsCompromise(App, 0).from(Ext)
delete survives(Svc, Lose)
resistsCompromise(Web, 1).from(OnPrem)
const Q: Property = { label: "q", holds: recovers(ToExt).over("zone").faults(1) }
'''
files = {'base.infra': B, 'v.infra': V}; T = ['base.infra', 'v.infra']
if __name__ == '__main__':
    d = fixture('r5', files)
    for t in T: print(t, [l[-150:] for l in cli('check', d + '/' + t)[1].splitlines()[1:]])
    i = 0
    for openf, needle, nth, new in [('base.infra', 'Rack', 0, 'Shelf'), ('v.infra', 'Box', 1, 'Chassis'), ('v.infra', 'BigBox', 0, 'Huge'), ('base.infra', 'Ext', 0, 'Outside'), ('v.infra', 'Ext', 0, 'Outside'), ('base.infra', 'App', 0, 'Api'), ('v.infra', 'App', 0, 'Api'),
            ('base.infra', 'Priv', 0, 'Inner'), ('v.infra', 'Priv', 0, 'Inner'), ('base.infra', 'OnPrem', 0, 'Dc1'), ('base.infra', 'Fw', 0, 'Wall'), ('base.infra', 'Dx1', 0, 'Line'), ('base.infra', 'Nat', 0, 'Gw'), ('v.infra', 'ToExt', 0, 'Out'), ('base.infra', 'Svc', 0, 'Shop'), ('base.infra', 'Lose', 0, 'Scn'), ('base.infra', 'Internet', 0, 'Www'), ('base.infra', 'Ext', 0, 'default'), ('base.infra', 'Pub', 0, 'Internet2')]:
        i += 1
        run('r5_%d' % i, files, openf, needle, new, nth=nth, targets=T, show=False)
    # verify on degenerate models
    for name, text in [('empty', ''), ('only module', 'module t.x\n'), ('library', 'module t.l\nexport interface Vm extends Component {\n  mtbf = 1h\n}\n'), ('no service', 'module t.n\nconst R: Region = { label: "r" }\n'), ('service no slo', 'module t.n\nconst Ro: Role = { label: "r", needs: 0 }\nconst S: Service = { label: "s", requires: [Ro] }\ntolerates(S, 1)\n'), ('syntax error', 'const')]:
        d = fixture('deg', {'a.infra': text}); p = d + '/a.infra'; c = Client(root=d); c.open(p)
        r = ver(c, p, timeout=10); print('verify %-14s -> %s | CLI rc=%s %r' % (name, brief(r), *[(a, b[-110:]) for a, b in [cli('verify', p)]][0])); c.kill()
