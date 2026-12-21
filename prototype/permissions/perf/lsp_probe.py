"""P49: what `infracle.verify` in the language server does with the permission checks.

Starts `infracle lsp`, opens one model, runs `infracle.verify` and reports the wall time of the
request and its counts (met, unmet, notDecided), beside the number of verdicts `infracle verify`
prints for the same file, split into `cannot` lines and the rest. A count that leaves the `cannot`
lines out means the server does not run the permission checks (docs/sat-performance.md, LSP).

Run from the repository root:  python3 prototype/permissions/perf/lsp_probe.py B FILE... [--timeout S]
"""

import json
import os
import subprocess
import sys
import time


class Client:
    def __init__(self, binary, root, timeout):
        self.p = subprocess.Popen([binary, "lsp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)
        self.next = 1
        self.req("initialize", {"processId": os.getpid(), "rootUri": "file://" + root,
                                "capabilities": {},
                                "initializationOptions": {"verifyTimeoutSeconds": timeout}})
        self.note("initialized", {})

    def send(self, msg):
        body = json.dumps(msg).encode()
        self.p.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.p.stdin.flush()

    def read(self):
        length = None
        while True:
            line = self.p.stdout.readline()
            if line in (b"\r\n", b"\n"):
                break
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        return json.loads(self.p.stdout.read(length))

    def note(self, method, params):
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def req(self, method, params):
        i = self.next
        self.next += 1
        self.send({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
        while True:
            m = self.read()
            if m.get("id") == i and "method" not in m:
                return m

    def close(self):
        try:
            self.req("shutdown", None)
            self.note("exit", None)
        except (BrokenPipeError, OSError):
            pass
        self.p.wait(timeout=10)


def cli_counts(binary, path):
    out = subprocess.run([binary, "verify", path], capture_output=True, text=True).stdout
    lines = out.splitlines()
    cannot = sum(l.startswith("cannot(") for l in lines)
    return cannot


def main():
    args = sys.argv[1:]
    timeout = 30.0
    if "--timeout" in args:
        i = args.index("--timeout")
        timeout = float(args[i + 1])
        del args[i:i + 2]
    binary, files = args[0], args[1:]
    for path in files:
        path = os.path.abspath(path)
        c = Client(binary, os.path.dirname(path), timeout)
        uri = "file://" + path
        c.note("textDocument/didOpen", {"textDocument": {"uri": uri, "languageId": "infracle",
                                                         "version": 1, "text": open(path).read()}})
        t0 = time.perf_counter()
        r = c.req("workspace/executeCommand", {"command": "infracle.verify", "arguments": [uri]})
        wall = time.perf_counter() - t0
        c.close()
        print(f"{os.path.relpath(path)}\tlsp_wall={wall:.3f}s\tresult={json.dumps(r.get('result', r.get('error')))}"
              f"\tcli_cannot_lines={cli_counts(binary, path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
