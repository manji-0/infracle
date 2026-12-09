"""Minimal JSON-RPC client for `infracle lsp` (Content-Length framing). Rerunnable helper."""
import json, os, queue, shutil, subprocess, sys, threading, time, re, urllib.parse
BIN = '/private/tmp/claude-501/s/197959600708/scratchpad/audit/infracle'
HERE = os.path.dirname(os.path.abspath(__file__))

def uri(p): return 'file://' + urllib.parse.quote(p)
def fixture(name, files):
    """Fresh directory HERE/fx/<name> with files {rel: text or bytes}."""
    d = os.path.join(HERE, 'fx', name)
    shutil.rmtree(d, ignore_errors=True)
    for rel, text in files.items():
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f: f.write(text if isinstance(text, bytes) else text.encode())
    return d
def cli(*args):
    r = subprocess.run([BIN, *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

class Client:
    def __init__(self, root=None, utf8=False, init_opts=None, watch=False, initialize=True):
        self.p = subprocess.Popen([BIN, 'lsp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.q = queue.Queue(); self.id = 0; self.diags = {}; self.notes = []; self.err = b''
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._err, daemon=True).start()
        if initialize:
            caps = {}
            if utf8: caps['general'] = {'positionEncodings': ['utf-8', 'utf-16']}
            if watch: caps['workspace'] = {'didChangeWatchedFiles': {'dynamicRegistration': True}}
            self.init = self.req('initialize', {'processId': None, 'rootUri': uri(root) if root else None,
                                 'capabilities': caps, 'initializationOptions': init_opts})
            self.note('initialized', {})
    def _err(self):
        self.err = self.p.stderr.read()
    def _read(self):
        f = self.p.stdout
        while True:
            n = None
            while True:
                line = f.readline()
                if not line: self.q.put(None); return
                line = line.strip()
                if not line: break
                if line.lower().startswith(b'content-length:'): n = int(line.split(b':')[1])
            m = json.loads(f.read(n))
            self.q.put(m)
    def raw(self, b): self.p.stdin.write(b); self.p.stdin.flush()
    def send(self, m):
        b = json.dumps(m).encode(); self.raw(b'Content-Length: %d\r\n\r\n' % len(b) + b)
    def note(self, method, params): self.send({'jsonrpc': '2.0', 'method': method, 'params': params})
    def send_req(self, method, params):
        self.id += 1; self.send({'jsonrpc': '2.0', 'id': self.id, 'method': method, 'params': params}); return self.id
    def wait(self, id, timeout=10):
        end = time.time() + timeout
        while True:
            try: m = self.q.get(timeout=max(0.01, end - time.time()))
            except queue.Empty: return {'HANG': True}
            if m is None: return {'EOF': True, 'exit': self.p.wait(), 'stderr': self.err.decode(errors='replace')}
            if 'id' in m and 'method' not in m and m['id'] == id: return m
            self._side(m)
    def _side(self, m):
        if m.get('method') == 'textDocument/publishDiagnostics':
            self.diags[m['params']['uri']] = m['params']['diagnostics']
        elif 'method' in m and 'id' in m: self.send({'jsonrpc': '2.0', 'id': m['id'], 'result': None})
        self.notes.append(m)
    def req(self, method, params, timeout=10):
        return self.wait(self.send_req(method, params), timeout)
    def res(self, method, params, timeout=10):
        r = self.req(method, params, timeout)
        return r.get('result') if 'result' in r else r
    def sync(self):
        """Round trip so every earlier notification was processed and its diagnostics read."""
        return self.req('textDocument/documentSymbol', {'textDocument': {'uri': 'file:///nonexistent-sync'}})
    def open(self, path, text=None):
        if text is None: text = open(path, encoding='utf-8', newline='').read()
        self.note('textDocument/didOpen', {'textDocument': {'uri': uri(path), 'languageId': 'infra', 'version': 1, 'text': text}})
        self.sync(); return text
    def change(self, path, text):
        self.note('textDocument/didChange', {'textDocument': {'uri': uri(path), 'version': 2}, 'contentChanges': [{'text': text}]}); self.sync()
    def close(self, path):
        self.note('textDocument/didClose', {'textDocument': {'uri': uri(path)}}); self.sync()
    def at(self, path, line, ch): return {'textDocument': {'uri': uri(path)}, 'position': {'line': line, 'character': ch}}
    def d(self, path): return self.diags.get(uri(path))
    def alive(self): return self.p.poll() is None
    def kill(self):
        try: self.p.kill()
        except Exception: pass

def pos_of(text, needle, nth=0, utf8=False, inside=0):
    """LSP position of the nth occurrence of needle (+inside chars)."""
    i = -1
    for _ in range(nth + 1): i = text.index(needle, i + 1)
    i += inside
    line = text.count('\n', 0, i); col = text[text.rfind('\n', 0, i) + 1:i]
    return line, (len(col.encode('utf-8')) if utf8 else len(col.encode('utf-16-le')) // 2)

def apply_edit(edit, utf8=False):
    """Apply a WorkspaceEdit's `changes` to the files on disk."""
    for u, edits in (edit.get('changes') or {}).items():
        p = urllib.parse.unquote(u[len('file://'):])
        text = open(p, encoding='utf-8', newline='').read()
        lines = text.split('\n')
        def off(pos):
            base = sum(len(l) + 1 for l in lines[:pos['line']]); l = lines[pos['line']]; u_ = 0
            for k, c in enumerate(l):
                if u_ >= pos['character']: return base + k
                u_ += len(c.encode('utf-8')) if utf8 else len(c.encode('utf-16-le')) // 2
            return base + len(l)
        for e in sorted(edits, key=lambda e: (e['range']['start']['line'], e['range']['start']['character']), reverse=True):
            a, b = off(e['range']['start']), off(e['range']['end'])
            text = text[:a] + e['newText'] + text[b:]
        open(p, 'w', encoding='utf-8', newline='').write(text)

def fmt(diags):
    return sorted('%d:%d-%d:%d %s %s %s' % (d['range']['start']['line'] + 1, d['range']['start']['character'] + 1,
        d['range']['end']['line'] + 1, d['range']['end']['character'] + 1, {1: 'error', 2: 'warning', 3: 'info'}.get(d.get('severity')), d.get('code'), d['message']) for d in (diags or []))
