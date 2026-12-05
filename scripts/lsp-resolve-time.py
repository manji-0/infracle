#!/usr/bin/env python3
"""Times what the language server does on each edit: resolve every model that has an open
document and publish the diagnostics (docs/lsp.md, 実装の状態).

usage: scripts/lsp-resolve-time.py MODEL_DIR [RUNS]   (from the repository root, after
       `cargo build --release`)

Opens every .infra file under MODEL_DIR, then sends RUNS full-text `didChange`s of the first
file and waits for the answer of a request sent right after each. The server handles messages
in order, so the wait ends when it has resolved and published. The time includes the JSON-RPC
round trip over a pipe, so it is an upper bound of the resolve alone.
"""
import json
import os
import statistics
import subprocess
import sys
import time


def send(proc, message):
    body = json.dumps(message).encode()
    proc.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
    proc.stdin.flush()


def read(proc):
    length = None
    while True:
        line = proc.stdout.readline().strip()
        if not line:
            break
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":")[1])
    return json.loads(proc.stdout.read(length))


def main():
    model_dir = os.path.abspath(sys.argv[1])
    runs = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    files = sorted(
        os.path.join(root, f)
        for root, _, names in os.walk(model_dir)
        for f in names
        if f.endswith(".infra")
    )
    proc = subprocess.Popen(
        ["target/release/infracle", "lsp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"processId": None, "rootUri": None, "capabilities": {}}})
    read(proc)
    send(proc, {"jsonrpc": "2.0", "method": "initialized", "params": {}})
    texts = {}
    for f in files:
        texts[f] = open(f, encoding="utf-8").read()
        send(proc, {"jsonrpc": "2.0", "method": "textDocument/didOpen",
                    "params": {"textDocument": {"uri": "file://" + f, "languageId": "infra",
                                                "version": 1, "text": texts[f]}}})
    next_id = [2]

    def settle():
        send(proc, {"jsonrpc": "2.0", "id": next_id[0], "method": "infracle/ping", "params": {}})
        while read(proc).get("id") != next_id[0]:
            pass
        next_id[0] += 1

    settle()
    times = []
    first = files[0]
    for version in range(2, runs + 2):
        start = time.perf_counter()
        send(proc, {"jsonrpc": "2.0", "method": "textDocument/didChange",
                    "params": {"textDocument": {"uri": "file://" + first, "version": version},
                               "contentChanges": [{"text": texts[first]}]}})
        settle()
        times.append((time.perf_counter() - start) * 1000)
    size = sum(len(t.encode()) for t in texts.values())
    print(f"{model_dir}: {len(files)} files, {size} bytes, {runs} edits")
    print(f"  min {min(times):.2f} ms  median {statistics.median(times):.2f} ms  "
          f"max {max(times):.2f} ms")
    proc.stdin.close()
    proc.kill()


main()
