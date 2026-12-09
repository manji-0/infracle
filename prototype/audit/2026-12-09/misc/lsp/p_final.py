"""Follow-ups: watcher registration, capture in another declaration, syntax-error rename consequence, positions after emoji."""
from lspc import *
from p_rename import run
from p_rename2 import BASE
# 1. watcher registration
d = fixture('w', {'a.infra': BASE}); p = d + '/a.infra'
c = Client(root=d, watch=True); c.open(p)
print('1. server->client requests after one `initialized`:', [(m.get('method'), json.dumps(m.get('params'))[:200]) for m in c.notes if 'id' in m and 'method' in m])
c.note('initialized', {}); c.sync()
print('   after a second `initialized`:', [m.get('method') for m in c.notes if 'id' in m and 'method' in m]); c.kill()
# 2. capture, dangling name in another declaration / field
A = BASE.replace('const Svc: Service = { label: "svc", slo: 99.9, requires: [Web] }', 'const Svc: Service = { label: "svc", slo: 99.9, requires: [Web, Cache] }')
run('capture3', {'a.infra': A}, 'a.infra', 'Db', 'Cache', nth=1)
A = BASE.replace('in: Az2, fulfils: Web', 'in: Az3, fulfils: Web')
run('capture4', {'a.infra': A}, 'a.infra', 'Az1', 'Az3')
# 3. syntax error: close the brace afterwards
C = BASE.replace('requires: [Web] }', 'requires: [Web] ')
d = run('syntax', {'a.infra': C}, 'a.infra', 'Web', 'Front', nth=0)
fixed0 = fixture('syntax_orig_fixed', {'a.infra': BASE}) + '/a.infra'
t = open(d + '/a.infra').read().replace('requires: [Web] ', 'requires: [Web] }'); open(d + '/a.infra', 'w').write(t)
print('3. original with the brace closed :', cli('check', fixed0)[1].splitlines()[1:])
print('   renamed copy with the brace closed:', [l[-90:] for l in cli('check', d + '/a.infra')[1].splitlines()[1:]])
# 4. positions after an emoji on the same line
T = 'module t.e\nconst R: Region = { label: "東京😀", mtbf: 1h, mttr: 1h }; const Z: Zone = { label: "注文😀😀", mtbf: 1h, mttr: 1h, in: R }\n'.replace('; const', '\nconst')
T = 'module t.e\nconst R: Region = { label: "r", mtbf: 1h, mttr: 1h }\nconst Z: Zone = { label: "注文😀😀", mtbf: 1h, mttr: 1h, in: R, description: "😀" }\nconst Ro: Role = { label: "😀", needs: 1 }\nconst C: Component = { label: "東京😀", mtbf: 1h, mttr: 1h, in: Z, description: "😀😀", fulfils: Ro }\n'
for utf8 in (False, True):
    d = fixture('emoji', {'a.infra': T}); p = d + '/a.infra'; c = Client(root=d, utf8=utf8); c.open(p)
    l, ch = pos_of(T, 'Ro }', utf8=utf8); l2, ch2 = pos_of(T, 'Ro:', utf8=utf8)
    h = c.res('textDocument/hover', c.at(p, l, ch)); df = c.res('textDocument/definition', c.at(p, l, ch))
    print('4. utf8=%s use of Ro after emoji at %s: hover range %s (expect start %s) def %s (expect %s)' % (utf8, (l, ch), h and (h['range']['start']['line'], h['range']['start']['character'], h['range']['end']['character']), (l, ch), df and (df['range']['start']['line'], df['range']['start']['character']), (l2, ch2)))
    # one unit before (inside the preceding ": " ) must not be on the name; mid-surrogate
    l3, ch3 = pos_of(T, 'in: R,', utf8=utf8, inside=4)
    r = c.req('textDocument/rename', dict(c.at(p, l3, ch3), newName='Reg'))
    edits = sorted((e['range']['start']['line'], e['range']['start']['character'], e['range']['end']['character']) for v in r['result']['changes'].values() for e in v)
    print('   rename R (use after 2 emoji): edits %s expected %s' % (edits, sorted([pos_of(T, 'R:', utf8=utf8) + (pos_of(T, 'R:', utf8=utf8)[1] + 1,), (l3, ch3, ch3 + 1)])))
    c.kill()
    c2 = Client(root=d, utf8=utf8); c2.open(p); r = c2.req('textDocument/rename', dict(c2.at(p, l3, ch3), newName='Reg')); c2.kill()
    apply_edit(r['result'], utf8=utf8); print('   applied:', cli('check', p)[1].splitlines()[-1], '| line 3:', open(p).read().splitlines()[2][-40:])
