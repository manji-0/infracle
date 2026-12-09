"""Protocol robustness: each case on a fresh server; reports exit/hang/response."""
from lspc import *
from p_rename2 import BASE
d = fixture('proto', {'a.infra': BASE, 'sp ace/注文 +@(x),=.infra': BASE.replace('in: Az2, fulfils: Web', 'in: Nope, fulfils: Web')}); p = d + '/a.infra'
def status(c, label, r=None):
    time.sleep(0.3)
    alive = c.alive()
    hov = c.req('textDocument/hover', c.at(p, 1, 7), 5) if alive else None
    print('%-52s -> %s | alive=%s%s%s' % (label, json.dumps(r)[:230] if r is not None else '', alive, '' if alive else ' exit=%s stderr=%r' % (c.p.poll(), c.err.decode()[-250:]), '' if not alive or (hov and 'result' in hov) else ' STILL-ANSWERS=%s' % hov))
    c.kill()
def fresh(**k):
    c = Client(root=d, **k); c.open(p); return c
def frame(b): return b'Content-Length: %d\r\n\r\n' % len(b) + b
c = Client(initialize=False); r = c.req('textDocument/hover', {'textDocument': {'uri': uri(p)}, 'position': {'line': 0, 'character': 0}}); print('request before initialize ->', r); c.kill()
c = Client(initialize=False); c.note('textDocument/didOpen', {'textDocument': {'uri': uri(p), 'languageId': 'infra', 'version': 1, 'text': BASE}}); r = c.req('initialize', {'capabilities': {}}); print('didOpen before initialize, then initialize ->', 'result' in r, c.alive()); c.kill()
c = Client(initialize=False); r = c.req('initialize', {'capabilities': 5}); time.sleep(.2); print('initialize with bad params ->', json.dumps(r)[:200], 'alive', c.alive(), c.err.decode()[-200:]); c.kill()
c = Client(initialize=False); r = c.req('initialize', {'capabilities': {}}); r2 = c.req('initialize', {'capabilities': {}}); print('second initialize ->', json.dumps(r2)[:200]); c.kill()
c = fresh(); c.raw(frame(b'{"jsonrpc":"2.0","id":99,"method":"textDocument/hover","params":{')); status(c, 'malformed JSON body')
c = fresh(); c.raw(frame(b'[1,2,3]')); status(c, 'JSON array (batch) message')
c = fresh(); c.raw(frame(b'{"jsonrpc":"2.0"}')); status(c, 'message with neither method nor id')
c = fresh(); c.raw(b'Content-Length: abc\r\n\r\n{}'); status(c, 'bad Content-Length')
c = fresh(); c.raw(b'Hello: 1\r\n\r\n'); status(c, 'header without Content-Length')
c = fresh(); c.raw(frame('{"jsonrpc":"2.0","method":"x","params":"\ud83d"}'.encode('utf-8', 'surrogatepass'))); status(c, 'invalid UTF-8 body')
c = fresh(); status(c, 'unknown request method', c.req('foo/bar', {}))
c = fresh(); c.note('foo/bar', {}); status(c, 'unknown notification')
c = fresh(); status(c, 'hover with params: null', c.req('textDocument/hover', None))
c = fresh(); status(c, 'hover with negative position', c.req('textDocument/hover', c.at(p, -1, -1)))
c = fresh(); status(c, 'hover with huge position', c.req('textDocument/hover', c.at(p, 2**31, 2**31)))
c = fresh(); status(c, 'hover at 2^32 (out of u32)', c.req('textDocument/hover', c.at(p, 2**32, 0)))
c = fresh(); status(c, 'hover on a document that is not open', c.req('textDocument/hover', c.at(d + '/nope.infra', 0, 0)))
c = fresh(); status(c, 'hover on non-file URI', c.req('textDocument/hover', {'textDocument': {'uri': 'untitled:Untitled-1'}, 'position': {'line': 0, 'character': 0}}))
c = fresh(); status(c, 'rename with params missing newName', c.req('textDocument/rename', c.at(p, 1, 7)))
c = fresh(); c.note('textDocument/didChange', {'textDocument': {'uri': uri(p), 'version': 2}, 'contentChanges': []}); c.sync(); status(c, 'didChange with no changes', fmt(c.d(p)))
c = fresh(); c.note('textDocument/didChange', {'textDocument': {'uri': uri(p), 'version': 2}, 'contentChanges': [{'range': {'start': {'line': 1, 'character': 6}, 'end': {'line': 1, 'character': 11}}, 'text': 'Kyoto'}]}); c.sync(); status(c, 'incremental didChange (range) on a Full-sync server', fmt(c.d(p))[:2])
c = fresh(); c.note('textDocument/didChange', {'textDocument': {'uri': uri(p), 'version': 2}, 'contentChanges': [{'range': {'start': {'line': 999, 'character': 6}, 'end': {'line': 1, 'character': 0}}, 'text': 'x'}]}); c.sync(); status(c, 'didChange with out-of-range range', fmt(c.d(p))[:2])
c = fresh(); c.note('textDocument/didChange', {'textDocument': {'uri': uri(d + '/unopened.infra'), 'version': 2}, 'contentChanges': [{'text': 'const X: Zone = { }'}]}); c.sync(); status(c, 'didChange for a document never opened', {k[-20:]: fmt(v) for k, v in c.diags.items()})
c = fresh(); c.note('textDocument/didClose', {'textDocument': {'uri': uri(d + '/unopened.infra')}}); c.note('textDocument/didClose', {'textDocument': {'uri': uri(p)}}); c.note('textDocument/didClose', {'textDocument': {'uri': uri(p)}}); status(c, 'didClose twice / never opened')
c = fresh(); c.note('textDocument/didOpen', {'textDocument': {'uri': 'untitled:Untitled-1', 'languageId': 'infra', 'version': 1, 'text': 'const X: Zone = { }'}}); c.sync(); status(c, 'didOpen untitled: (non-file) with an error in it', {k: fmt(v) for k, v in c.diags.items() if 'untitled' in k.lower()})
c = fresh(); c.note('exit', None); time.sleep(0.5); print('%-52s -> alive=%s exit=%s' % ('exit without shutdown', c.alive(), c.p.poll())); c.kill()
c = fresh(); r = c.req('shutdown', None); r2 = c.req('textDocument/hover', c.at(p, 1, 7), 3); time.sleep(0.3); print('%-52s -> shutdown=%s hover-after=%s exit=%s' % ('request after shutdown', r.get('result', r), json.dumps(r2)[:200], c.p.poll())); c.kill()
c = fresh(); c.p.stdin.close(); time.sleep(0.5); print('%-52s -> exit=%s stderr=%r' % ('stdin closed without shutdown', c.p.poll(), c.err.decode()[-200:])); c.kill()
# URIs
q = d + '/sp ace/注文 +@(x),=.infra'
for label, u in [('percent-encoded (python quote)', uri(q)), ('raw unescaped', 'file://' + q), ('lowercase escapes', uri(q).replace('%E6', '%e6').replace('%2B', '%2b')), ('file://localhost', 'file://localhost' + urllib.parse.quote(q)), ('file:/ single slash', 'file:' + urllib.parse.quote(q)), ('with /./ and /../', uri(d + '/x/../sp ace/./注文 +@(x),=.infra'))]:
    c = Client(root=d)
    c.note('textDocument/didOpen', {'textDocument': {'uri': u, 'languageId': 'infra', 'version': 1, 'text': open(q).read()}}); c.sync()
    h = c.req('textDocument/hover', {'textDocument': {'uri': u}, 'position': {'line': 1, 'character': 7}})
    keys = list(c.diags)
    print('URI %-30s sent %s\n      diagnostics published under %s same-string=%s n=%s hover=%s' % (label, u[-60:], [k[-75:] for k in keys], keys == [u], [len(v) for v in c.diags.values()], 'result' in h and h['result'] is not None))
    c.kill()
