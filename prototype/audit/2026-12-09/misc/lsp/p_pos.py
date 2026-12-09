"""Positions: CRLF, BOM, tabs, lone CR; and a fuzz of every request at every position."""
from lspc import *
BODY = '''module t.a
const R: Region = { label: "東京😀", mtbf: 43800h, mttr: 2h }
const Z: Zone = { label: "注文😀",\tmtbf: 8760h, mttr: 4h, in: R }
const Bad: Component = { label: "日本😀", in: Nope }
const C: Component = { label: "c", mtbf: 100h, mttr: 1h, in: Z, fulfils: Ro }
const Ro: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", slo: 99.9, requires: [Ro] }
survives(S, Nope2)
'''
variants = {'lf': BODY, 'crlf': BODY.replace('\n', '\r\n'), 'bom': '﻿' + BODY, 'cr': BODY.replace('\n', '\r'), 'empty': '', 'nonl': BODY.rstrip('\n')}
for name, text in variants.items():
    d = fixture('pos_' + name, {'a.infra': text}); p = d + '/a.infra'
    rc, out = cli('check', p)
    print('==', name, 'CLI rc', rc); print('\n'.join(l.replace(p, '') for l in out.splitlines()[1:]))
    for utf8 in (False, True):
        c = Client(root=d, utf8=utf8); c.open(p, text)
        print(' lsp utf8=%s' % utf8, fmt(c.d(p)))
        # fuzz
        lines = text.split('\n'); bad = 0; n = 0
        for li in range(len(lines) + 2):
            L = lines[li] if li < len(lines) else ''
            for ch in range(len(L.encode()) + 3):
                for m in ('textDocument/hover', 'textDocument/definition', 'textDocument/prepareRename', 'textDocument/completion'):
                    r = c.req(m, c.at(p, li, ch)); n += 1
                    if 'HANG' in r or 'EOF' in r: bad += 1; print('  BAD', m, li, ch, r); break
                r = c.req('textDocument/references', dict(c.at(p, li, ch), context={'includeDeclaration': True})); n += 1
                if 'HANG' in r or 'EOF' in r: bad += 1; print('  BAD refs', li, ch, r)
                if not c.alive(): break
            if not c.alive(): break
        print('  fuzz', n, 'requests, bad', bad, 'alive', c.alive())
        if name in ('crlf', 'bom', 'cr') and c.alive():
            l, ch = pos_of(text, 'Ro] }', utf8=utf8) if name != 'cr' else (0, 0)
            print('  hover Ro use', (c.res('textDocument/hover', c.at(p, l, ch)) or {}).get('range'), 'expected line', l, 'ch', ch)
            print('  def', c.res('textDocument/definition', c.at(p, l, ch)))
        c.kill()
