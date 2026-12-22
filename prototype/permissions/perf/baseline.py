"""P49 equivalence baseline (docs/sat-performance.md, Checks).

Runs `compromise` and `verify` (and, with --smt2, `compromise --smt2 DIR`) of a binary on every model
of the corpus (corpus.py) and records, per model and command, the SHA-256 of stdout, of stderr and the
exit code, plus counts that show the permission work happened (set blocks, `cannot` lines, chain
lines). `record` writes the manifest; `check` runs another binary and lists every row that differs.

Run from the repository root:

  python3 prototype/permissions/perf/baseline.py record B prototype/permissions/perf/baseline.tsv
  python3 prototype/permissions/perf/baseline.py check  B prototype/permissions/perf/baseline.tsv
  options: --parts tracked,oracle,perf   --smt2   --jobs N   --env NAME=VALUE (for the binary)

`check` exits 1 when any row differs and prints the first differences with both outputs' cannot
and chain lines, so a change in a chain is visible. With `--reference R --stores`, a differing row is
run again on both binaries, and one whose only change is `OrphanComponent` warnings that R prints and B
does not is counted apart: P50 exempts a data store of the permission model (docs/data-policies.md,
Decision 1), which the P47 oracle's models hold. A row is (group, path, command); the manifest's
header names the binary's commit it was recorded with.
"""

import argparse
import concurrent.futures as cf
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus  # noqa: E402

COMMANDS = ("compromise", "verify")


def sha(b):
    return hashlib.sha256(b).hexdigest()[:20]


def counts(stdout):
    text = stdout.decode(errors="replace")
    lines = text.splitlines()
    blocks = sum(l.startswith("permission set ") for l in lines)
    cannot = sum(l.startswith("cannot(") for l in lines)
    chain = 0
    in_cannot = False
    for l in lines:
        if l.startswith("cannot("):
            in_cannot = True
        elif in_cannot and l.startswith("  "):
            chain += 1
        else:
            in_cannot = False
    return blocks, cannot, chain


def run_one(binary, env, group, path, command):
    e = dict(os.environ, **env)
    if command == "smt2":
        d = tempfile.mkdtemp(prefix="p49smt")
        try:
            r = subprocess.run([binary, "compromise", path, "--smt2", d], capture_output=True, env=e)
            h = hashlib.sha256()
            for name in sorted(os.listdir(d)):
                h.update(name.encode() + b"\0" + open(os.path.join(d, name), "rb").read() + b"\0")
            files = len(os.listdir(d))
        finally:
            shutil.rmtree(d, ignore_errors=True)
        return (group, path, command, h.hexdigest()[:20], sha(r.stderr), str(r.returncode),
                str(files), "0", "0")
    r = subprocess.run([binary, command, path], capture_output=True, env=e)
    b, c, ch = counts(r.stdout)
    return (group, path, command, sha(r.stdout), sha(r.stderr), str(r.returncode), str(b), str(c), str(ch))


def rows(binary, parts, smt2, jobs, env, only=None):
    """`only`: the (path, command) rows of a manifest; without it the tracked models are selected
    by their output under `binary`."""
    models = corpus.corpus(parts)
    cmds = COMMANDS + (("smt2",) if smt2 else ())
    with cf.ThreadPoolExecutor(jobs) as ex:
        if only is None:
            tracked = [(g, p) for g, p in models if g in ("tracked", "composed")]
            probe = list(ex.map(lambda w: run_one(binary, env, w[0], w[1], "compromise"), tracked))
            keep = {r[1] for r in probe if int(r[6]) + int(r[7]) > 0}
            print(f"tracked and composed models {len(tracked)}, with permission output {len(keep)}")
            models = [(g, p) for g, p in models if g not in ("tracked", "composed") or p in keep]
            work = [(g, p, c) for g, p in models for c in cmds]
        else:
            work = [(g, p, c) for (g, p, c) in only if c in cmds and g.split("-")[0] in parts]
        out = list(ex.map(lambda w: run_one(binary, env, *w), work))
    return out


def head(binary):
    try:
        v = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    except OSError:
        v = "?"
    return f"# P49 baseline; recorded at commit {v} with {binary}\n"


def show(binary, env, path, command):
    if command == "smt2":
        return "(smt2 files differ)"
    r = subprocess.run([binary, command, path], capture_output=True, env=dict(os.environ, **env))
    lines = r.stdout.decode(errors="replace").splitlines()
    keep = [l for l in lines if l.startswith("cannot(") or l.startswith("  ") and not l.startswith("  holds")]
    return "\n".join(keep[:40])


def only_orphans(reference, binary, env, path, command):
    """Both outputs are equal but for OrphanComponent warnings that only the reference prints."""
    def lines(b, e):
        r = subprocess.run([b, command, path], capture_output=True, env=dict(os.environ, **e))
        text = r.stdout.decode(errors="replace").splitlines() + ["--"] + r.stderr.decode(errors="replace").splitlines()
        orphans = [l for l in text if "warning[OrphanComponent]" in l]
        return r.returncode, [l for l in text if l not in orphans], set(orphans)
    if command == "smt2":
        return False
    a, b = lines(reference, {}), lines(binary, env)
    return a[:2] == b[:2] and b[2] < a[2]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["record", "check"])
    ap.add_argument("binary")
    ap.add_argument("manifest")
    ap.add_argument("--parts", default="tracked,composed,oracle,perf")
    ap.add_argument("--smt2", action="store_true")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--env", action="append", default=[])
    ap.add_argument("--reference", help="a binary whose output to show beside a differing row")
    ap.add_argument("--stores", action="store_true",
                    help="count apart the rows that only lose the OrphanComponent warning of a store")
    a = ap.parse_args()
    env = dict(x.split("=", 1) for x in a.env)
    parts = a.parts.split(",")
    if a.mode == "record":
        got = rows(a.binary, parts, a.smt2, a.jobs, env)
        with open(a.manifest, "w") as f:
            f.write(head(a.binary))
            f.write("# group\tpath\tcommand\tstdout\tstderr\texit\tblocks\tcannot\tchain\n")
            for r in got:
                f.write("\t".join(r) + "\n")
        groups = {}
        for r in got:
            groups.setdefault(r[0], [0, 0, 0, 0])
            g = groups[r[0]]
            g[0] += 1
            g[1] += int(r[6]) if r[2] != "smt2" else 0
            g[2] += int(r[7])
            g[3] += int(r[8])
        for k, (n, b, c, ch) in sorted(groups.items()):
            print(f"{k}: runs {n}, set blocks {b}, cannot lines {c}, chain lines {ch}")
        return 0
    want = {}
    for line in open(a.manifest):
        if line.startswith("#"):
            continue
        r = line.rstrip("\n").split("\t")
        want[(r[1], r[2])] = r
    got = rows(a.binary, parts, a.smt2, a.jobs, env, only=[(w[0], w[1], w[2]) for w in want.values()])
    diffs = []
    seen = set()
    for r in got:
        key = (r[1], r[2])
        seen.add(key)
        w = want.get(key)
        if w is None:
            continue
        if w[3:6] != list(r[3:6]):
            diffs.append((w, r))
    if a.stores and a.reference:
        with cf.ThreadPoolExecutor(a.jobs) as ex:
            lost = list(ex.map(lambda d: only_orphans(a.reference, a.binary, env, d[0][1], d[0][2]), diffs))
        print(f"rows that only lose the OrphanComponent warning of a store: {sum(lost)}")
        diffs = [d for d, l in zip(diffs, lost) if not l]
    missing = [k for k in want if k not in seen and want[k][0] in parts and (a.smt2 or k[1] != "smt2")]
    by_group = {}
    for w, r in diffs:
        by_group.setdefault((w[0], w[2]), 0)
        by_group[(w[0], w[2])] += 1
    print(f"rows compared {len(seen & set(want))}, differing {len(diffs)}, missing {len(missing)}")
    for (g, c), n in sorted(by_group.items()):
        print(f"  {g} {c}: {n} differ")
    for w, r in diffs[:5]:
        print(f"--- {w[1]} {w[2]}: stdout {w[3]} -> {r[3]}, stderr {w[4]} -> {r[4]}, exit {w[5]} -> {r[5]}")
        if a.reference:
            print("reference:\n" + show(a.reference, {}, w[1], w[2]))
            print("binary:\n" + show(a.binary, env, w[1], w[2]))
    return 1 if diffs or missing else 0


if __name__ == "__main__":
    sys.exit(main())
