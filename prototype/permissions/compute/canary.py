#!/usr/bin/env python3
"""canary.py [path/to/infracle] [seed]: does any command write a value that compute is given?

For each place and each form of `given.py`, a state has a value of its own in the place, one more in it that is
the password of a database, and others in the databases, the secrets, the parameters and the keys. Each command
of RUNS then reads the state or its model, and so does the language server. What it writes to the standard
output, to the standard error and into files is searched for:

  - each value, its first and its last ten characters, with its quotes escaped, in percent-encoding and in hex;
  - its Base64, at each of the three places where it may start in a longer text;
  - its MD5, SHA-1, SHA-2 and BLAKE2 hashes, whole or cut to ten characters, in hex and in Base64.

The same state with other values of other lengths has to give the same model, so no length and no hash of
another kind is in it either. The states of BROKEN make the commands fail, with the values in what is broken.

Fails on a hit, on a difference, on a panic, and when some command or some broken state did not run for each.
"""
import base64
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../../../target/release/infracle"))
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else 1
sys.argv = [sys.argv[0], B]
sys.path.insert(0, HERE)
import given  # noqa: E402

given.CUT = lambda v: v
# Each form of each place, and what gives each place's component more to say: an address without its password, a
# login in a URL, a password that the state does not give, a parameter and a secret that is not in the state.
JOBS = [(p, f, False) for p, f in given.FORMS] + [(p, "present", True) for p in given.LOCATIONS]

# Without the letter p: P50 reads a text that has "pass" or "pwd" in it as one that may be a password.
LETTERS = "abcdefghjkmnqrstuvwxyzABCDEFGHJKLMNQRSTUVWXYZ23456789"


def values(rng, long):
    """The values of a state: the same number of them for each length."""
    new = lambda n: "".join(rng.choice(LETTERS) for _ in range(n))
    n = 61 if long else 44
    return {"own": new(n), "one": new(n + 3), "two": new(n + 5), "key": new(40), "pem": new(n + 9), "none": new(n + 1)}


def forms(v):
    raw = v.encode()
    yield v
    yield v[:10]
    yield v[-10:]
    yield json.dumps(v)[1:-1]
    yield quote(v, safe="")
    yield raw.hex()
    for shift in range(3):
        text = base64.b64encode(b"x" * shift + raw).decode().rstrip("=")
        yield text[4 if shift else 0:-2]
    for h in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "blake2s"):
        digest = hashlib.new(h, raw)
        yield digest.hexdigest()[:10]
        yield base64.b64encode(digest.digest()).decode()[:10]
        yield base64.urlsafe_b64encode(digest.digest()).decode()[:10]


def state_of(i, place, form, more, long):
    """The state, the values in it and whether the place has its value."""
    rng = random.Random(SEED * 1000 + i)
    v = values(random.Random(f"{SEED} {i} {long}"), long)
    w = given.make(rng, (place, form))
    w["dbs"][0].update(password=v["one"], known=True)
    w["dbs"][1].update(password=v["two"])
    w["key"], w["pem"], w["none"] = v["key"], v["pem"], v["none"]
    for s in w["secrets"] + w["parameters"]:
        s["shown"] = True
    if more:
        w["dbs"][1]["known"] = False
        w["plants"] = [x for x in w["plants"] if x["place"] is place]
    for plant in w["plants"]:
        hosts = [db["address"] for db in w["dbs"]]
        if not plant["place"].refs:
            plain = [("HOST", hosts[0]), ("A", v["own"]), ("B", v["one"])]
            if more:
                plain = [("HOST", hosts[i % 2]), ("A", v["own"]), ("U", f"mysql://app:{v['none']}@elsewhere:3306/x")]
            plant["what"] = ("one", "beside", plain)
        elif more:
            names = [f"projects/{given.PA}/secrets/gone"] if w["google"] else [
                given.arn("ssm", "parameter/" + w["parameters"][0]["name"].lstrip("/")), given.arn("secretsmanager", "secret:gone-AbCdEf")]
            plant["what"] = ("secret", None, [(f"S{n}", name) for n, name in enumerate(names)])
            w["parameters"] = [{**x, "in": True} for x in w["parameters"]]
    state, _ = given.state_of(w)
    return state, list(v.values())


def broken(state, vs):
    """States that no command can read whole, or at all."""
    text = json.dumps(state)
    resources = state["values"]["root_module"]["resources"]
    at = max(text.rfind(v) for v in vs)
    yield "cut in a value", text[:at + 12]
    yield "a value outside a text", text.replace(f'"{vs[1]}"', vs[1])
    for name, part in (("a text for the resources", vs[0]), ("a value for a resource", [vs[0], *resources])):
        yield name, json.dumps({**state, "values": {"root_module": {"resources": part}}})
    yield "a value for the values", json.dumps({**state, "values": {"root_module": {"resources": [{**r, "values": vs[0]} for r in resources]}}})
    yield "a value for the version", json.dumps({**state, "format_version": vs[0]})
    yield "two of each resource", json.dumps({**state, "values": {"root_module": {"resources": resources * 2}}})
    odd = [{**r, "values": {k: [{"x": [v, vs[0], 1.5, None]}] for k, v in r["values"].items()}} for r in resources]
    yield "each attribute of another kind", json.dumps({**state, "values": {"root_module": {"resources": odd}}})


BROKEN = ["cut in a value", "a value outside a text", "a text for the resources", "a value for a resource", "a value for the values",
          "a value for the version", "two of each resource", "each attribute of another kind"]
RUNS = ["import", "import -", "import --guardrails", "import --check", "import --check, stale", "check", "verify", "compromise", "compromise --smt2",
        "drift", "drift, stale", "diagram placement", "diagram network", "diagram architecture", "cost", "avail", "cuts", "impact", "paths", "lsp"]


def lsp(path, text):
    """What the server writes for the model: diagnostics, a hover, the symbols, a completion and `infracle.verify`."""
    uri = "file://" + path
    at = {"textDocument": {"uri": uri}, "position": {"line": 4, "character": 8}}
    asks = [("textDocument/hover", at), ("textDocument/documentSymbol", {"textDocument": {"uri": uri}}), ("textDocument/completion", at),
            ("textDocument/definition", at), ("workspace/executeCommand", {"command": "infracle.verify", "arguments": [uri]})]
    says = [{"id": 1, "method": "initialize", "params": {"processId": None, "rootUri": "file://" + os.path.dirname(path), "capabilities": {}}},
            {"method": "initialized", "params": {}},
            {"method": "textDocument/didOpen", "params": {"textDocument": {"uri": uri, "languageId": "infra", "version": 1, "text": text}}}]
    says += [{"id": n, "method": m, "params": p} for n, (m, p) in enumerate(asks, 2)]
    p = subprocess.Popen([B, "lsp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def say(message):
        body = json.dumps({"jsonrpc": "2.0", **message}).encode()
        p.stdin.write(b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
        p.stdin.flush()

    out, answered = [], set()
    for s in says:
        say(s)
    while answered != set(range(1, len(asks) + 2)):
        size = 0
        while (line := p.stdout.readline().strip()):
            if line.lower().startswith(b"content-length:"):
                size = int(line.split(b":")[1])
        if not size:
            break
        message = p.stdout.read(size).decode()
        out.append(message)
        message = json.loads(message)
        if "method" not in message:
            answered.add(message.get("id"))
        elif "id" in message:
            say({"id": message["id"], "result": None})
    say({"id": 99, "method": "shutdown"})
    say({"method": "exit"})
    rest = p.communicate(timeout=60)
    if len(answered) != len(asks) + 1:
        raise RuntimeError(f"the server answered {sorted(answered)}")
    return "\n".join(out) + rest[0].decode() + rest[1].decode()


def one(job):
    i, (place, form, more) = job
    ran, bad = Counter(), []
    where = f"{place.kind}: {place.name}, {form}{', more' * more}"
    state, vs = state_of(i, place, form, more, False)
    other, _ = state_of(i, place, form, more, True)
    marks = {f for v in vs for f in forms(v)}

    def look(name, text):
        ran[name] += 1
        # An import names the resources, and no name is a value.
        bad.extend(f"{name} writes {m!r}" for m in marks if m in text)
        if "panicked at" in text:
            bad.append(f"{name} panics: {text[-300:]}")

    def run(name, *args, stdin=None):
        r = subprocess.run([B, *args], capture_output=True, text=True, input=stdin)
        if "Usage:" in r.stderr:
            bad.append(f"{name}: {r.stderr[-300:]}")
        look(name, r.stdout + r.stderr)
        return r

    with tempfile.TemporaryDirectory() as d:
        at = lambda n: os.path.join(d, n)
        open(at("state.json"), "w").write(json.dumps(state))
        open(at("other.json"), "w").write(json.dumps(other))
        r = run("import", "import", "terraform", at("state.json"))
        out = r.stdout
        if r.returncode or not out:
            return ran, [f"import fails: {r.stderr[-300:]}   [{where}]"]
        if subprocess.run([B, "import", "terraform", at("other.json")], capture_output=True, text=True).stdout.replace("other.json", "state.json") != out:
            bad.append("values of another length give another model")
        run("import -", "import", "terraform", "-", stdin=json.dumps(state))
        run("import --guardrails", "import", "terraform", at("state.json"), "--guardrails", at("state.json"))
        names = re.findall(r"^const (\w+): (\w+) =", out, re.M)
        sets = [n for n, t in names if t == "PermissionSet"]
        those = [n for n, t in names if n.endswith("One") or n.endswith("Two")]
        asks = "".join(f'cannot({s}, "read", {n})\n' for s in sets[:6] for n in those)
        # As if nothing were given, so that `drift` and `--check` have something to say.
        stale = re.sub(r"(runsAs|unlocks): \[[^\]]*\]", r"\1: []", out)
        for name, text in (("", out), (", stale", stale)):
            open(at("g.infra"), "w").write(text)
            open(at("m.infra"), "w").write(text + "\n" + asks)
            run("import --check" + name, "import", "terraform", at("state.json"), "-o", at("g.infra"), "--check")
            run("drift" + name, "drift", at("m.infra"), at("state.json"))
        open(at("m.infra"), "w").write(out + "\n" + asks)
        for name in ("check", "verify", "compromise", "cost", "avail", "cuts", "impact", "paths"):
            run(name, name, at("m.infra"))
        os.mkdir(at("smt"))
        run("compromise --smt2", "compromise", at("m.infra"), "--smt2", at("smt"))
        files = [os.path.join(p, f) for p, _, fs in os.walk(at("smt")) for f in fs]
        ran["files of --smt2"] += len(files)
        for f in files:
            look("a file of --smt2", f + open(f).read())
        for view in ("placement", "network", "architecture"):
            run(f"diagram {view}", "diagram", "--view", view, at("m.infra"))
        look("lsp", lsp(at("m.infra"), out + "\n" + asks))
        for name, text in broken(state, vs):
            open(at("broken.json"), "w").write(text)
            r = run(f"broken: {name}", "import", "terraform", at("broken.json"))
            ran["broken, and it says so"] += bool(r.returncode)
            run("broken, drift", "drift", at("m.infra"), at("broken.json"))
            run("broken, --check", "import", "terraform", at("broken.json"), "-o", at("g.infra"), "--check")
    return ran, [f"{b}   [{where}]" for b in bad]


def main():
    # What has to be found is found: each form of a value, in a text that has it.
    v = values(random.Random(0), False)["own"]
    for text in (v, base64.b64encode(f"a={v}".encode()).decode(), hashlib.sha256(v.encode()).hexdigest(), base64.b64encode(f"ab={v}".encode()).decode(),
                 base64.b64encode(f"abc={v}".encode()).decode()):
        assert any(f in text for f in forms(v)), text
    total, failures, ran = Counter(), 0, 0
    with ThreadPoolExecutor(int(os.environ.get("THREADS", 8))) as pool:
        for count, bad in pool.map(one, enumerate(JOBS)):
            ran += 1
            total += count
            for b in bad:
                failures += 1
                if failures <= 40:
                    print("  " + b)
    want = len(JOBS)
    for name in RUNS + [f"broken: {b}" for b in BROKEN]:
        if total[name] != want:
            failures += 1
            print(f"  {name} ran {total[name]} times and not {want}")
    if not total["files of --smt2"] or total["broken, and it says so"] < want:
        failures += 1
        print("  no query was written, or no state was refused")
    runs = sum(n for k, n in total.items() if k not in ("files of --smt2", "broken, and it says so"))
    print(f"canary.py: seed {SEED}, {ran} states (each form of {len(given.LOCATIONS)} places), {runs} outputs searched, {total['files of --smt2']} of them files of queries; "
          f"{total['broken, and it says so']} imports of a broken state refused; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
