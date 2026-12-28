"""P52e: the cost of the checks that join `cannot` and `resistsCompromise` (docs/permission-questions.md).

Run: python3 prototype/permissions/perf/joined.py gen N SHAPE [SEED] > model.infra
     python3 prototype/permissions/perf/joined.py time B [N,N,...]       seconds of `verify` per model

A model of gen.py whose compute stands on a network: a third of it on `Internet`, the rest in subnets of `Private`, each
behind a firewall that admits two others, a tenth of it as relays. In `flat` every machine admits everybody, so the
attacker chooses among all of them at each step, the worst case of the search. The checks: one `resistsCompromise` with
permissions and one `cannot` with footholds for n of 1, 2 and 3 each, and one with `"*"` as its subject.
"""
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SHAPES = ("sparse", "dense", "guarded", "flat")


def gen(n, shape, seed=1, checks=True):
    base = "sparse" if shape == "flat" else shape
    text = subprocess.run([sys.executable, os.path.join(HERE, "gen.py"), str(n), base, str(seed)],
                          capture_output=True, text=True, check=True).stdout
    rng = random.Random(f"joined-{n}-{shape}-{seed}")
    lines = [x for x in text.splitlines() if not x.startswith("cannot(")]
    comps = [m.group(1) for x in lines if (m := re.match(r"const (C\d+): Component", x))]
    out, subnets = [], max(2, n // 20)
    for x in lines:
        m = re.match(r"const (C\d+): Component = \{(.*)\}$", x)
        if not m or 'type: "vm"' not in x and 'type: "function"' not in x and "compromisable" not in x:
            out.append(x)
            continue
        name, body = m.groups()
        net = "Internet" if shape == "flat" or rng.random() < 0.33 else f"Sub{rng.randrange(subnets)}"
        out.append(f"const {name}: Component = {{{body.rstrip().rstrip(',')}, attaches: [{net}], guardedBy: [F{name}] }}")
        allows = "allowsAll: true" if shape == "flat" else "allows: [" + ", ".join(
            [*rng.sample(comps, 2)] + ["Internet"] * (net == "Internet" and rng.random() < 0.3)) + "]"
        out.append(f'const F{name}: Firewall = {{ label: "f", {allows} }}')
    out += [f'const Sub{i}: Network = {{ label: "s", partOf: Private }}' for i in range(subnets)]
    out.append('const Nobody: PermissionSet = { label: "n", allow: [], trusts: [] }')
    if checks:
        for k in (1, 2, 3):
            out.append(f"resistsCompromise({comps[-k]}, {k}).withPermissions()")
            out.append(f'cannot(Nobody, "delete", {comps[-k]}).from(Internet).withFootholds({k})')
        out.append(f'cannot("*", "delete", {comps[-1]}).from(Internet).withFootholds(1)')
    return "\n".join(out) + "\n"


def one(binary, n, shape):
    with tempfile.NamedTemporaryFile("w", suffix=".infra") as f:
        f.write(gen(n, shape))
        f.flush()
        start = time.monotonic()
        r = subprocess.run([binary, "verify", f.name], capture_output=True, text=True, timeout=600)
        took = time.monotonic() - start
    lines = re.findall(r"^(?:cannot|resistsCompromise).*: (met|unmet|not decided)", r.stdout, re.M)
    return n, shape, took, len(lines), lines


if __name__ == "__main__":
    if sys.argv[1] == "gen":
        sys.stdout.write(gen(int(sys.argv[2]), sys.argv[3], *map(int, sys.argv[4:])))
    else:
        sizes = [int(x) for x in (sys.argv[3] if len(sys.argv) > 3 else "50,100,200").split(",")]
        with ThreadPoolExecutor(4) as ex:
            for n, shape, took, k, lines in ex.map(lambda a: one(sys.argv[2], *a), [(n, s) for n in sizes for s in SHAPES]):
                print(f"{shape:8} {n:4} sets: {took:7.2f} s, {k} verdicts: {' '.join(lines)}")
