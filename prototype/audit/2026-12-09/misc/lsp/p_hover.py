"""Hover / definition / references / symbols on variants."""
from lspc import *
from p_rename2 import BASE
V = '''module t.v
extends "./base.infra"
override const Web: Role = { label: "web2", needs: 2 }
override D1 { mttr: 2h }
const X: Component = { label: "x", mtbf: 1h, mttr: 1h, in: Az1, fulfils: Web, requires: [Db] }
'''
V2 = '''module t.v2
extends "./v.infra"
override Web { needs: 3 }
override const D1: Component = { label: "d1 again", mtbf: 5h, mttr: 5h, in: Az2, fulfils: Db }
const Y: Component = { label: "y", mtbf: 1h, mttr: 1h, in: Az1, fulfils: Web, requires: [Db] }
'''
if __name__ == '__main__':
    d = fixture('h1', {'base.infra': BASE, 'v.infra': V, 'v2.infra': V2})
    for t in ('v.infra', 'v2.infra'): print(t, cli('check', d + '/' + t)[1].splitlines()[1:])
    c = Client(root=d)
    def hv(f, needle, nth=0):
        p = d + '/' + f; text = open(p).read(); l, ch = pos_of(text, needle, nth)
        r = c.res('textDocument/hover', c.at(p, l, ch)); df = c.res('textDocument/definition', c.at(p, l, ch))
        print('## hover %s `%s`#%d (line %d)\n%s\n   def -> %s' % (f, needle, nth, l + 1, (r or {}).get('contents', {}).get('value') if r else r, df and (os.path.basename(df['uri']), df['range']['start'])))
    tv = c.open(d + '/v.infra'); tv2 = c.open(d + '/v2.infra')
    hv('v.infra', 'Web', 0)      # name in `override const Web`: the model reads needs: 2, label web2
    hv('v.infra', 'Web', 1)      # a use of Web in the variant
    hv('v.infra', 'D1', 0)       # override D1 { mttr: 2h }
    hv('v2.infra', 'Web', 0)     # override Web { needs: 3 } over the override const of v
    hv('v2.infra', 'Web', 1)
    hv('v2.infra', 'D1', 0)      # override const D1 over v's field override
    hv('v2.infra', 'Db', 1)
    print('symbols v2', [(s['name'], s['detail']) for s in c.res('textDocument/documentSymbol', {'textDocument': {'uri': uri(d + '/v2.infra')}})])
    l, ch = pos_of(tv2, 'Web', 1)
    print('refs Web from v2:', sorted((os.path.basename(x['uri']), x['range']['start']['line'] + 1) for x in c.res('textDocument/references', dict(c.at(d + '/v2.infra', l, ch), context={'includeDeclaration': True}))))
    print('refs Web from v2 no decl:', sorted((os.path.basename(x['uri']), x['range']['start']['line'] + 1) for x in c.res('textDocument/references', dict(c.at(d + '/v2.infra', l, ch), context={'includeDeclaration': False}))))
    c.kill()
