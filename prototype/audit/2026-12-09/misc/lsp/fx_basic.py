from lspc import *
M = '''module t.a
const R: Region = { label: "東京😀", mtbf: 43800h, mttr: 2h }
const Z: Zone = { label: "注文😀", mtbf: 8760h, mttr: 4h, in: R }; const Bad: Component = { label: "日本😀", in: Nope }
const C: Component = { label: "c", mtbf: 100h, mttr: 1h, in: Z, fulfils: Ro }
const Ro: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", slo: 99.9, requires: [Ro] }
'''
d = fixture('basic', {'a.infra': M})
p = d + '/a.infra'
print(cli('check', p))
for utf8 in (False, True):
    c = Client(root=d, utf8=utf8); c.open(p)
    print(utf8, c.init['result']['capabilities'].get('positionEncoding'), fmt(c.d(p)))
    c.kill()
