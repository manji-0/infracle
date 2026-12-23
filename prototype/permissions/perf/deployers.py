"""P51: two binaries must write the same formula and print the same bytes on random models in which a
few sets write much compute (docs/sat-performance.md, Implemented (P51)).

The baseline (baseline.py) holds few such models, and none large. This draws, for one seed:

- `small`: the P50 oracle's random models (accounts, denies, policies, guardrails, conditions,
  `anyone` and created sets) with its `shareable`, `admits`, `encryptedWith` and `unlocks`, and
  deployers on top;
- `shape`: gen.py's `sparse`, `dense` and `guarded` at 12 to 60 sets with one compute per two to eight
  sets, written by one to three deployers under a random condition, some of the compute a cluster that
  runs as several sets, and `shareable`, `admits`, `encryptedWith`, `unlocks`, `grant` and denies of the
  compute spread over the model.

Compared per model: stdout, stderr, exit code and every `--smt2` file of `compromise`, and stdout and
exit code of `verify`. The first binary is the reference. A model the reference does not finish in the
cap is counted, not compared. Fails on a difference, on a kind of field no compared model had, and when
fewer than half of the models were compared.

Run from the repository root:  python3 prototype/permissions/perf/deployers.py R B [COUNT] [SEED] [--jobs N] [--cap S]
"""
import argparse
import concurrent.futures as cf
import importlib.util
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen  # noqa: E402

_spec = importlib.util.spec_from_file_location("p50_oracle", os.path.join(HERE, "..", "datastores", "oracle.py"))
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)

FIELDS = ("deny: [", "Guardrail", "Account", "admits: [", "unlocks: [", "encryptedWith: [", "anyone: true",
          "createdBy: [", "shareable: true", "trusts: [", ".from(", ".notFrom(", "revoke(", "grant(")


def give(line, field, item):
    """`item` added to the list `field` of a declaration on one line."""
    if f"{field}: []" in line:
        return line.replace(f"{field}: []", f"{field}: [{item}]", 1)
    if re.search(rf"\b{field}: \[", line):
        return re.sub(rf"\b{field}: \[", lambda m: f"{m.group(0)}{item}, ", line, count=1)
    return line.replace("{ ", f"{{ {field}: [{item}], ", 1)


def deploy(rng, text, compute):
    """`compute` new components, and the sets that write them."""
    lines = text.splitlines()
    at = {m.group(1): i for i, line in enumerate(lines) if (m := re.match(r"const (\w+): PermissionSet", line))}
    sets = list(at)
    zone = re.search(r"^const (\w+): Zone", text, re.M)
    place = f", in: {zone.group(1)}" if zone else ""
    nets = re.findall(r"^const (\w+): Network", text, re.M)
    accounts = re.findall(r"^const (\w+): Account", text, re.M)

    def cond(p):
        return f".{rng.choice(['from', 'notFrom'])}({rng.choice(nets)})" if nets and rng.random() < p else ""

    deployers = rng.sample(sets, min(len(sets), rng.randint(1, 3)))
    new = []
    for i in range(compute):
        c = f"Deployed{i:02}"
        runs = rng.sample(sets, min(len(sets), rng.randint(2, 5) if rng.random() < 0.2 else 1))
        extra = f", account: {rng.choice(accounts)}" if accounts and rng.random() < 0.5 else ""
        extra += ", shareable: true" if rng.random() < 0.1 else ""
        new.append(f'const {c}: Component = {{ label: "{c.lower()}", type: "container"{place}, '
                   f"runsAs: [{', '.join(runs)}]{extra} }}")
        for d in deployers:
            if rng.random() < 0.9:
                lines[at[d]] = give(lines[at[d]], "allow", f"write({c}){cond(0.15)}")
        if rng.random() < 0.15:
            d = rng.choice(deployers)
            lines[at[d]] = give(lines[at[d]], "deny", f"write({c}){cond(0.3)}")
        if "shareable" in extra:
            s = rng.choice(sets)
            lines[at[s]] = give(lines[at[s]], "allow", f"grant({c})")
    # The first deployer is reached from somewhere, now and then under a condition.
    s = rng.choice(sets)
    lines[at[s]] = give(lines[at[s]], "allow", f"pass({deployers[0]}){cond(0.6)}")
    checks = next((i for i, line in enumerate(lines) if line.startswith("cannot(")), len(lines))
    return "\n".join(lines[:checks] + new + lines[checks:]) + "\n"


def stores(rng, text):
    """The fields of P50 on some components of a gen.py model."""
    lines = text.splitlines()
    sets = re.findall(r"^const (\w+): PermissionSet", text, re.M)
    at = {m.group(1): i for i, line in enumerate(lines) if (m := re.match(r"const (\w+): PermissionSet", line))}
    comps = re.findall(r"^const (\w+): Component", text, re.M)
    accounts = re.findall(r"^const (\w+): Account", text, re.M)
    keys = set(rng.sample(comps, max(1, len(comps) // 10)))
    for i, line in enumerate(lines):
        m = re.match(r"const (\w+): Component", line)
        if not m:
            continue
        c, extra = m.group(1), []
        if rng.random() < 0.1:
            extra.append("shareable: true")
            s = rng.choice(sets)
            lines[at[s]] = give(lines[at[s]], "allow", f"grant({c})")
        if rng.random() < 0.06:
            extra.append(f"unlocks: [{rng.choice(sets)}]")
        if c in keys or rng.random() < 0.04:
            who = [rng.choice(sets)] + ([rng.choice(accounts)] if accounts and rng.random() < 0.5 else [])
            extra.append(f"admits: [read({', '.join(who)}), write({rng.choice(sets)})]")
        elif rng.random() < 0.08:
            key = rng.choice(sorted(keys))
            extra.append(f"encryptedWith: [{f'caller({key})' if rng.random() < 0.6 else key}]")
        if extra:
            lines[i] = line[:-2] + ", " + ", ".join(extra) + " }"
    return "\n".join(lines) + "\n"


def model(rng, i):
    if i % 2:
        m = D.P.random_model(rng, legacy=False)
        D.decorate(rng, m)
        D.plant_unlocks(rng, m)
        return deploy(rng, D.text(m), rng.randint(2, 6))
    n = rng.randint(12, 60)
    text = gen.gen(n, rng.choice(["sparse", "dense", "guarded", "guarded"]), rng.randrange(10**6))
    if rng.random() < 0.6:
        text = stores(rng, text)
    return deploy(rng, text, max(2, n // rng.randint(2, 8)))


def outputs(binary, path, cap):
    with tempfile.TemporaryDirectory() as d:
        r = subprocess.run([binary, "compromise", path, "--smt2", d], capture_output=True, timeout=cap)
        out = {"stdout": r.stdout, "stderr": r.stderr, "exit": r.returncode}
        for f in sorted(os.listdir(d)):
            out[f] = open(os.path.join(d, f), "rb").read()
    r = subprocess.run([binary, "verify", path], capture_output=True, timeout=cap)
    out["verify"] = (r.stdout, r.returncode)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reference")
    ap.add_argument("binary")
    ap.add_argument("count", type=int, nargs="?", default=200)
    ap.add_argument("seed", type=int, nargs="?", default=4242)
    ap.add_argument("--jobs", type=int, default=5)
    ap.add_argument("--cap", type=float, default=20)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    texts = [model(rng, i) for i in range(a.count)]
    seen, fields, files, shown = Counter(), Counter(), 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        def one(i):
            path = os.path.join(tmp, f"m{i:04}.infra")
            open(path, "w").write(texts[i])
            try:
                want = outputs(os.path.abspath(a.reference), path, a.cap)
            except subprocess.TimeoutExpired:
                return "reference over the cap", []
            if b"error[" in want["stdout"] + want["stderr"]:
                return "rejected", []
            try:
                got = outputs(os.path.abspath(a.binary), path, 3 * a.cap)
            except subprocess.TimeoutExpired:
                return "differs", ["timeout"]
            bad = sorted(k for k in want.keys() | got.keys() if want.get(k) != got.get(k))
            return ("differs" if bad else "same"), bad or list(want)

        with cf.ThreadPoolExecutor(a.jobs) as ex:
            for i, (verdict, what) in enumerate(ex.map(one, range(a.count))):
                seen[verdict] += 1
                if verdict in ("same", "differs"):
                    fields.update(f for f in FIELDS if f in texts[i])
                if verdict == "same":
                    files += sum(k.endswith(".smt2") for k in what)
                if verdict == "differs" and shown < 3:
                    shown += 1
                    print(f"--- model {i}: {', '.join(what)[:200]}")
    missing = [f for f in FIELDS if not fields[f]]
    compared = seen["same"] + seen["differs"]
    print(f"deployers.py: seed {a.seed}, models {dict(seen)}, --smt2 files compared {files}, fields absent {missing}")
    print("fields: " + ", ".join(f"{f} {fields[f]}" for f in FIELDS))
    return 1 if seen["differs"] or missing or 2 * compared < a.count else 0


if __name__ == "__main__":
    sys.exit(main())
