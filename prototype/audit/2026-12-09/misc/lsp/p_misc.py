"""Large file, rapid edits, completion contexts, base edits and variants, no-folder rename, watched files."""
from lspc import *
from p_rename2 import BASE
from p_hover import V
from p_rename4 import files as MF
# 1. large file + rapid edits
n = 4000
big = 'module t.big\nconst R: Region = { label: "r", mtbf: 43800h, mttr: 2h }\n' + ''.join('const Z%d: Zone = { label: "z%d 東京😀", mtbf: 8760h, mttr: 4h, in: R }\nconst C%d: Component = { label: "c", mtbf: 100h, mttr: 1h, in: Z%d, fulfils: Ro }\n' % (i, i, i, i) for i in range(n)) + 'const Ro: Role = { label: "r", needs: 1 }\nconst S: Service = { label: "s", slo: 99.9, requires: [Ro] }\n'
d = fixture('big', {'a.infra': big}); p = d + '/a.infra'
c = Client(root=d); t0 = time.time(); c.open(p); t1 = time.time()
print('1. big file %d bytes, %d decls: open+diagnostics %.2fs, diags=%d' % (len(big.encode()), 2 * n + 3, t1 - t0, len(c.d(p))))
t0 = time.time()
for i in range(30): c.note('textDocument/didChange', {'textDocument': {'uri': uri(p), 'version': i + 2}, 'contentChanges': [{'text': big + '// %d\n' % i}]})
r = c.req('textDocument/hover', c.at(p, 2 * n + 2, 7), 120); print('   30 rapid full-text edits then hover: %.2fs, hover ok=%s' % (time.time() - t0, bool(r.get('result'))))
l, ch = pos_of(big, 'Ro', 0)
t0 = time.time(); r = c.req('textDocument/references', dict(c.at(p, l, ch), context={'includeDeclaration': True}), 120); print('   references of Ro: %s in %.2fs' % (len(r.get('result') or []), time.time() - t0))
t0 = time.time(); r = c.req('textDocument/rename', dict(c.at(p, l, ch), newName='Rx'), 120); print('   rename of Ro: %s edits in %.2fs' % (sum(len(v) for v in (r.get('result') or {}).get('changes', {}).values()) if 'result' in r else r, time.time() - t0))
c.kill()
# 2. completion contexts (lsp.md table), LF and CRLF, after Japanese
def comp(c, p, text, marker='|'):
    i = text.index(marker); t = text.replace(marker, '', 1); c.change(p, t)
    l = t.count('\n', 0, i); col = len(t[t.rfind('\n', 0, i) + 1:i].encode('utf-16-le')) // 2
    r = c.res('textDocument/completion', c.at(p, l, col)); return [x['label'] for x in (r or [])] if isinstance(r, list) else r
d = fixture('comp', {'a.infra': BASE, 'base.infra': BASE, 'v.infra': V, 'lib/vm.infra': MF['m/lib/vm.infra']}); p = d + '/a.infra'
for nl in ('\n', '\r\n'):
    c = Client(root=d); c.open(p)
    B = BASE.replace('\n', nl)
    print('2. nl=%r' % nl)
    print('   type annotation      ', comp(c, p, B + 'const N: |')[:12])
    print('   field name           ', comp(c, p, B + 'const N: Component = { label: "日本😀", |'))
    print('   field name next line ', comp(c, p, B + 'const N: Component = { label: "日本😀",' + nl + '  |'))
    print('   in:                  ', comp(c, p, B + 'const N: Component = { label: "日本😀", in: |'))
    print('   fulfils: [A,         ', comp(c, p, B + 'const N: Component = { label: "x", fulfils: [Web, |'))
    print('   requires: [soft(     ', comp(c, p, B + 'const N: Role = { label: "x", requires: [soft(|'))
    print('   fails: [             ', comp(c, p, B + 'const N: Scenario = { label: "x", fails: [|'))
    print('   check argument       ', comp(c, p, B + 'survives(|'))
    print('   holds: always(up(    ', comp(c, p, B + 'const N: Property = { label: "x", holds: always(up(|'))
    print('   import names         ', (comp(c, p, 'module t.b' + nl + 'import { | } from "aws"' + nl + B[B.index('const'):]) or [])[:5])
    print('   import path          ', comp(c, p, 'module t.b' + nl + 'import { Vm } from "./|' + nl + B[B.index('const'):]))
    print('   after a value        ', comp(c, p, B + 'const N: Component = { label: "x" |'))
    print('   in a comment         ', comp(c, p, B + '// in: |'))
    c.kill()
c = Client(root=d); pv = d + '/v.infra'; c.open(pv)
print('   override X {         ', comp(c, pv, V + 'override A1 { |'))
print('   override X { in:     ', comp(c, pv, V + 'override A1 { in: |'))
print('   delete               ', comp(c, pv, V + 'delete |'))
print('   override (name)      ', comp(c, pv, V + 'override |'))
c.kill()
# 3. base edited (unsaved) while a variant is open
d = fixture('bv', {'base.infra': BASE, 'v.infra': V}); c = Client(root=d)
c.open(d + '/v.infra'); c.open(d + '/base.infra')
print('3. both open', fmt(c.d(d + '/v.infra')), fmt(c.d(d + '/base.infra')))
c.change(d + '/base.infra', BASE.replace('const D1:', 'const D9:'))
print('   base renames D1 (unsaved): variant', fmt(c.d(d + '/v.infra')), '| base', fmt(c.d(d + '/base.infra')))
print('   CLI on disk says', cli('check', d + '/v.infra')[1].splitlines()[1:])
c.close(d + '/base.infra'); print('   base closed without saving: variant', fmt(c.d(d + '/v.infra')))
c.kill()
# 4. rename of a base name with the variant not open and no workspace folder
d = fixture('nofolder', {'base.infra': BASE, 'v.infra': V}); c = Client(root=None); t = c.open(d + '/base.infra')
l, ch = pos_of(t, 'D1'); r = c.req('textDocument/rename', dict(c.at(d + '/base.infra', l, ch), newName='D9'))
print('4. no folder: rename D1 in base ->', {os.path.basename(k): len(v) for k, v in (r.get('result') or {}).get('changes', {}).items()} if 'result' in r else r, '(variant v.infra writes `override D1`)')
c.kill()
# 5. watched files: MODEL removed / file leaves the model
d = fixture('watch', MF); m = d + '/m'; c = Client(root=d, watch=True); c.open(m + '/sub/svc.infra')
reg = [x for x in c.notes if x.get('method') == 'client/registerCapability']
print('5. registered watchers:', [w['globPattern'] for x in reg for r_ in x['params']['registrations'] for w in r_['registerOptions']['watchers']])
print('   in model:', {k[-14:]: len(v) for k, v in c.diags.items()})
os.remove(m + '/MODEL'); c.note('workspace/didChangeWatchedFiles', {'changes': [{'uri': uri(m + '/MODEL'), 'type': 3}]}); c.sync()
print('   MODEL removed:', {k[-14:]: fmt(v)[:2] for k, v in c.diags.items()})
open(m + '/MODEL', 'w').write(''); open(m + '/main.infra', 'a').write('const Bad: Role = { label: "b", needs: 1 }\n'); c.note('workspace/didChangeWatchedFiles', {'changes': [{'uri': uri(m + '/MODEL'), 'type': 1}]}); c.sync()
print('   MODEL back, main.infra broken on disk:', {k[-14:]: fmt(v)[:2] for k, v in c.diags.items()})
os.remove(m + '/main.infra'); c.note('workspace/didChangeWatchedFiles', {'changes': [{'uri': uri(m + '/main.infra'), 'type': 3}]}); c.sync()
print('   main.infra deleted:', {k[-14:]: fmt(v)[:1] for k, v in c.diags.items()})
c.kill()
