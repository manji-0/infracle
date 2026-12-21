"""P49: which outputs depend on the model batsat happens to find (docs/sat-performance.md, The cause).

Runs `verify` and `compromise` of the reference binary and of the instrumented binary
(instrument.sh) with INFRACLE_PERTURB=<seed>, which randomizes batsat's polarity, initial activity
and decisions but leaves the formula and the queries as they are. Every model of the corpus is
compared, and each difference is classified:

- `verdict`: a `cannot` verdict, a `holds:`/`read:`/`write:`/`delete:` line or the exit code differs
  (must be 0: those are answers of the formula, not of one model);
- `from`: the chain differs only in a step's ` from N` suffix;
- `steps`: the chain's steps differ otherwise.

Run from the repository root, after baseline.py has written the models:

  python3 prototype/permissions/perf/perturb.py REFERENCE INSTRUMENTED [seeds...]
"""

import concurrent.futures as cf
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus  # noqa: E402

FROM = re.compile(r" from [A-Za-z_][A-Za-z0-9_]*$")


def parts(stdout):
    lines = stdout.splitlines()
    answers, chains = [], []
    current = None
    for l in lines:
        if l.startswith("cannot("):
            answers.append(l)
            current = []
            chains.append(current)
        elif current is not None and l.startswith("  ") and not l.startswith("  holds"):
            current.append(l)
        else:
            current = None
            if l.startswith("  holds:") or l.startswith("  read:") or l.startswith("  write:") \
                    or l.startswith("  delete:") or l.startswith("permission set "):
                answers.append(l)
    return answers, chains


def classify(a, b):
    if a == b:
        return None
    (ra, ca), (rb, cb) = parts(a[0]), parts(b[0])
    if ra != rb or a[1] != b[1]:
        return "verdict"
    strip = lambda cs: [[FROM.sub("", l) for l in c] for c in cs]
    if strip(ca) == strip(cb):
        return "from"
    if ca != cb:
        return "steps"
    return "other"


def run(binary, path, command, env):
    r = subprocess.run([binary, command, path], capture_output=True, text=True,
                       env=dict(os.environ, **env))
    return r.stdout, r.returncode


def main():
    ref, inst = sys.argv[1], sys.argv[2]
    seeds = sys.argv[3:] or ["1", "2", "3"]
    models = [(g, p) for g, p in corpus.corpus(["tracked", "composed", "oracle", "perf"])]
    # keep the models baseline.tsv keeps
    keep = set()
    manifest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "baseline.tsv")
    for line in open(manifest):
        if not line.startswith("#"):
            keep.add(line.split("\t")[1])
    models = [(g, p) for g, p in models if p in keep]
    work = [(g, p, c) for g, p in models for c in ("verify", "compromise")]
    with cf.ThreadPoolExecutor(os.cpu_count()) as ex:
        base = list(ex.map(lambda w: run(ref, w[1], w[2], {}), work))
        for seed in seeds:
            got = list(ex.map(lambda w: run(inst, w[1], w[2], {"INFRACLE_PERTURB": seed}), work))
            counts = {}
            models_with = set()
            for (g, p, c), a, b in zip(work, base, got):
                k = classify(a, b)
                if k:
                    counts[(g, c, k)] = counts.get((g, c, k), 0) + 1
                    models_with.add(p)
            print(f"seed {seed}: runs {len(work)}, models with a difference {len(models_with)}")
            for (g, c, k), n in sorted(counts.items()):
                print(f"  {g:12} {c:10} {k:8} {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
