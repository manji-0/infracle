"""Rename in a MODEL directory, a library, with unsaved buffers."""
from lspc import *
from p_rename import run
LIB = '''module t.lib
export interface Vm extends Component {
  mtbf = 1000h
  mttr = 1h
}
export interface FastVm extends Vm {
  mttr = 30m
}
'''
TYPES = '''module t.types
interface Rack extends Zone {
  mtbf = 8760h
  mttr = 4h
}
interface Small extends Vm {
  mttr = 2h
}
const Tokyo: Region = { label: "r", mtbf: 43800h, mttr: 2h }
const Az1: Rack = { label: "z1", in: Tokyo }
const Az2: Rack = { label: "z2", in: Tokyo }
'''
MAIN = '''module t.main
import { Vm, FastVm } from "./lib/vm.infra"
const A1: Vm = { label: "a1", in: Az1, fulfils: Web }
const A2: FastVm = { label: "a2", in: Az2, fulfils: Web }
const A3: Small = { label: "a3", in: Az2, fulfils: Web }
const Web: Role = { label: "web", needs: 1 }
'''
SVC = '''module t.svc
const Svc: Service = { label: "svc", slo: 99.9, requires: [Web] }
const Lose: Scenario = { label: "lose", fails: [Az1, A2] }
survives(Svc, Lose)
tolerates(Svc, 1).over("zone")
'''
OTHER = '''module t.other
import { Vm } from "../m/lib/vm.infra"
const R: Region = { label: "r", mtbf: 43800h, mttr: 2h }
const X: Vm = { label: "x", in: R, fulfils: Ro }
const FastVm: Role = { label: "ro", needs: 1 }
const Ro: Role = { label: "ro", needs: 1 }
const Rack: Service = { label: "s", requires: [Ro] }
'''
files = {'m/MODEL': '', 'm/lib/vm.infra': LIB, 'm/types.infra': TYPES, 'm/main.infra': MAIN, 'm/sub/svc.infra': SVC, 'other/o.infra': OTHER}
T = ['m', 'other/o.infra', 'm/lib/vm.infra']
if __name__ == '__main__':
    d = fixture('m0', files)
    for t in T: print(t, cli('check', d + '/' + t)[1].splitlines()[1:])
    i = 0
    for openf, needle, nth, new in [('m/main.infra', 'Web', 0, 'Front'), ('m/sub/svc.infra', 'Web', 0, 'Front'), ('m/sub/svc.infra', 'Az1', 0, 'ZoneA'), ('m/types.infra', 'Rack', 0, 'Shelf'), ('m/types.infra', 'Az2', 0, 'ZoneB'),
            ('m/main.infra', 'Small', 0, 'Tiny'), ('m/main.infra', 'Vm', 0, 'Machine'), ('m/main.infra', 'Vm', 1, 'Machine'), ('m/lib/vm.infra', 'Vm', 0, 'Machine'), ('m/types.infra', 'Vm', 0, 'Machine'), ('other/o.infra', 'Vm', 0, 'Machine'),
            ('m/lib/vm.infra', 'FastVm', 0, 'Quick'),
            # collisions
            ('m/lib/vm.infra', 'Vm', 0, 'Ro'), ('m/lib/vm.infra', 'Vm', 0, 'Small'), ('m/lib/vm.infra', 'Vm', 0, 'Web'), ('m/main.infra', 'Web', 0, 'Svc'), ('m/main.infra', 'Web', 0, 'Rack'), ('m/types.infra', 'Rack', 0, 'Vm'), ('m/types.infra', 'Rack', 0, 'FastVm'),
            ('m/lib/vm.infra', 'Vm', 0, 'Component'), ('m/lib/vm.infra', 'Vm', 0, 'FastVm')]:
        i += 1
        run('m%d' % i, files, openf, needle, new, nth=nth, targets=T)
