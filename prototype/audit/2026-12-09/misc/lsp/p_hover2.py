"""Hover on a type name: lsp.md says fields, defaults, constraints, source and asOf."""
from lspc import *
T = '''module t.h
import { Ec2Instance } from "aws"
interface SmallVm extends Component {
  label = "社内標準の VM"
  type = "vm"
  sla = 99.5
  mtbf = 720h
  mttr = 45m
  source = "社内運用記録 2026 上期"
  asOf = "2026-07-01"
}
interface Pinned extends SmallVm {
  in: Zone
  mtbf: Duration
}
const R: Region = { label: "r", mtbf: 43800h, mttr: 2h }
const Z: Zone = { label: "z", mtbf: 8760h, mttr: 4h, in: R }
const A: SmallVm = { in: Z, fulfils: Ro }
const B: Pinned = { in: Z, fulfils: Ro, mtbf: 1h }
const E: Ec2Instance = { label: "e", in: Z, fulfils: Ro }
const Ro: Role = { label: "r", needs: 1 }
'''
d = fixture('hover2', {'a.infra': T}); p = d + '/a.infra'
print(cli('check', p)[1])
c = Client(root=d); c.open(p)
for needle, nth in (('SmallVm', 0), ('Pinned', 0), ('SmallVm', 2), ('A:', 0), ('B:', 0), ('Ec2Instance', 1), ('Zone', 0), ('Ro:', 0)):
    l, ch = pos_of(T, needle, nth)
    r = c.res('textDocument/hover', c.at(p, l, ch))
    print('## hover `%s` line %d\n%s' % (needle, l + 1, r and r['contents']['value']))
c.kill()
