"""P49: the models the equivalence baseline runs on (docs/sat-performance.md, Checks).

- `tracked`: every tracked `.infra` file that declares a `PermissionSet` or a `cannot` (git ls-files).
- `oracle`: the models of prototype/permissions/p47/oracle.py for one seed, in the order its run()
  draws them: `count` in P44 syntax (A), then `count` in the new syntax (B).
- `perf`: gen.py's four shapes at 10, 25 and 50 sets, seeds 1 and 2.

Each model is written under prototype/permissions/perf/out/models/ (untracked) with a fixed relative
path, because diagnostics print the path. Run from the repository root.
"""

import os
import random
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "p47"))
sys.path.insert(0, HERE)

OUT = os.path.join("prototype", "permissions", "perf", "out", "models")
PERF_SIZES = (10, 25, 50)
SHAPES = ("chain", "sparse", "dense", "guarded")


def tracked():
    files = subprocess.run(["git", "ls-files", "-z", "*.infra"], capture_output=True, text=True,
                           check=True).stdout.split("\0")
    files = [f for f in files if f]
    out = []
    for f in sorted(files):
        t = open(f, errors="replace").read()
        if re.search(r":\s*PermissionSet\b", t) or re.search(r"^\s*cannot\(", t, re.M):
            out.append(f)
    return out


def oracle(seed, count):
    import oracle as o  # prototype/permissions/p47/oracle.py
    rng = random.Random(seed)
    d = os.path.join(OUT, f"oracle-{seed}")
    os.makedirs(d, exist_ok=True)
    paths = []
    for part, legacy in (("a", True), ("b", False)):
        for i in range(count):
            m = o.random_model(rng, legacy=legacy)
            p = os.path.join(d, f"{part}{i:04}.infra")
            write(p, o.text(m))
            paths.append(p)
    return paths


def perf(sizes=PERF_SIZES, seeds=(1, 2)):
    import gen
    d = os.path.join(OUT, "perf")
    os.makedirs(d, exist_ok=True)
    paths = []
    for shape in SHAPES:
        for n in sizes:
            for seed in seeds:
                p = os.path.join(d, f"{shape}-{n:03}-{seed}.infra")
                write(p, gen.gen(n, shape, seed))
                paths.append(p)
    return paths


def write(path, text):
    if os.path.exists(path) and open(path).read() == text:
        return
    with open(path, "w") as f:
        f.write(text)


def corpus(parts, oracle_seeds=(4242, 7, 99), oracle_count=1000):
    out = []
    if "tracked" in parts:
        out += [("tracked", p) for p in tracked()]
    if "oracle" in parts:
        for s in oracle_seeds:
            out += [(f"oracle-{s}", p) for p in oracle(s, oracle_count)]
    if "perf" in parts:
        out += [("perf", p) for p in perf()]
    return out


if __name__ == "__main__":
    for group, p in corpus(sys.argv[1:] or ["tracked", "oracle", "perf"]):
        print(group, p)
