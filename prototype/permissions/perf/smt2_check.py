"""P49: the `--smt2` files of a binary, file by file (docs/sat-performance.md, Decision 4 and Checks).

`files`: for every model of the baseline manifest, runs `compromise --smt2` with the reference binary
R and the binary B and compares the files one by one. Decision 4 (a) allows only the set files
(`<Set>.smt2`) to change; every `cannot-<i>.smt2` must be byte-identical and the file names the
same. Each model is classified:

- `same`: every file equal;
- `sets`: only set files differ, every `cannot-<i>.smt2` is byte-identical (allowed);
- `cannot`: a `cannot-<i>.smt2` differs (not allowed);
- `names`: the file names differ (not allowed);
- `output`: the run's stdout, stderr or exit code differs (not allowed).

`z3`: runs B with `--smt2` on the given models and gives each file to z3; z3's answer to every
`(check-sat)` must be the answer the comment before the query says the CLI took
(`; <note>: sat|unsat`).

Run from the repository root:

  python3 prototype/permissions/perf/smt2_check.py files R B [--manifest baseline.tsv] [--jobs N]
  python3 prototype/permissions/perf/smt2_check.py z3 B Z3 MODEL... [--jobs N]
  python3 prototype/permissions/perf/smt2_check.py z3 B Z3 --oracle SEED COUNT [--jobs N]
"""

import argparse
import concurrent.futures as cf
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

QUERY = re.compile(r"^; (.*): (sat|unsat)\n\(push 1\)\n", re.M)


def smt2(binary, path):
    d = tempfile.mkdtemp(prefix="p49smt")
    try:
        r = subprocess.run([binary, "compromise", path, "--smt2", d], capture_output=True)
        files = {n: open(os.path.join(d, n), "rb").read() for n in sorted(os.listdir(d))}
        return (r.stdout, r.stderr, r.returncode), files
    finally:
        shutil.rmtree(d, ignore_errors=True)


def classify(ref, binary, path):
    (ra, a), (rb, b) = smt2(ref, path), smt2(binary, path)
    if ra != rb:
        return "output", path
    if sorted(a) != sorted(b):
        return "names", path
    differ = [n for n in a if a[n] != b[n]]
    if not differ:
        return "same", path
    if any(n.startswith("cannot-") for n in differ):
        return "cannot", path
    return "sets", path


def files(a):
    models = []
    for line in open(a.manifest):
        if line.startswith("#"):
            continue
        r = line.rstrip("\n").split("\t")
        if r[2] == "smt2":
            models.append(r[1])
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        got = list(ex.map(lambda p: classify(a.ref, a.binary, p), models))
    counts = {}
    for kind, path in got:
        counts[kind] = counts.get(kind, 0) + 1
    print(f"models {len(got)}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    bad = [(k, p) for k, p in got if k in ("cannot", "names", "output")]
    for k, p in bad[:20]:
        print(f"  {k}: {p}")
    return 1 if bad else 0


def z3_file(z3, path, text):
    want = [m.group(2) for m in QUERY.finditer(text)]
    checks = text.count("(check-sat)")
    r = subprocess.run([z3, "-smt2", path], capture_output=True, text=True)
    got = [l for l in r.stdout.split() if l in ("sat", "unsat", "unknown")]
    return len(want), checks, want == got and len(want) == checks


def z3_model(binary, z3, path):
    d = tempfile.mkdtemp(prefix="p49z3")
    try:
        r = subprocess.run([binary, "compromise", path, "--smt2", d], capture_output=True, text=True)
        if "error[" in r.stdout + r.stderr or r.returncode not in (0, 1, 2):
            return None
        out = []
        for n in sorted(os.listdir(d)):
            p = os.path.join(d, n)
            out.append((path, n) + z3_file(z3, p, open(p).read()))
        return out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def z3(a):
    models = list(a.models)
    if a.oracle:
        import corpus
        seed, count = a.oracle
        models += corpus.oracle(int(seed), int(count) // 2)
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        got = list(ex.map(lambda p: z3_model(a.binary, a.z3, p), models))
    # A model that the binary refuses has no file, so that no answer of z3 would differ.
    refused = [p for p, rs in zip(models, got) if rs is None]
    rows = [r for rs in got for r in rs or ()]
    queries = sum(r[2] for r in rows)
    bad = [r for r in rows if not r[4]]
    sets = [r for r in rows if not r[1].startswith("cannot-")]
    print(f"models {len(models)}, files {len(rows)} ({len(sets)} set files), queries {queries}, "
          f"files where z3 differs {len(bad)}, models refused {len(refused)}")
    for r in bad[:20]:
        print(f"  {r[0]} {r[1]}: {r[2]} answers for {r[3]} queries")
    for p in refused[:20]:
        print(f"  refused: {p}")
    return 1 if bad or refused else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    f = sub.add_parser("files")
    f.add_argument("ref")
    f.add_argument("binary")
    f.add_argument("--manifest", default=os.path.join(HERE, "baseline.tsv"))
    f.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    z = sub.add_parser("z3")
    z.add_argument("binary")
    z.add_argument("z3")
    z.add_argument("models", nargs="*")
    z.add_argument("--oracle", nargs=2, metavar=("SEED", "COUNT"))
    z.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    a = ap.parse_args()
    return files(a) if a.mode == "files" else z3(a)


if __name__ == "__main__":
    sys.exit(main())
