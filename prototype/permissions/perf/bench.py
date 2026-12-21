"""P49 benchmark of the permission checks (docs/sat-performance.md, Measurements).

Times `verify` and `compromise` of a binary, serially, on generated models (gen.py's shapes and the
audit's `chain` and `sparse`, verbatim from prototype/permissions/audit/perf/gen.py) at 10 to 400 sets
and on the largest real states, and reads the work done from the instrumented binary (instrument.sh).

Rigor (pstack:benchmark-checklist):
- one run at a time, nothing else of ours running; wall and child CPU time are both recorded, so a
  run limited by something other than one core shows as CPU well below wall;
- one untimed warm-up run, then `--repeats` timed runs (fewer when a run is long: 3 over 5 s, 1 over
  60 s), reported as median, min, max and the relative spread (max-min)/median;
- every timed run's stdout must hash the same (the work is deterministic) and must contain the
  set blocks and `cannot` lines the model asks for (the work happened);
- a run over `--cap` seconds is stopped and reported as `>cap`; larger sizes of that shape and
  command are skipped.

Run from the repository root:

  python3 prototype/permissions/perf/bench.py B [--inst I] [--sizes 10,25,...] [--shapes ...]
      [--commands verify,compromise] [--repeats 5] [--cap 300] [--out FILE.tsv] [--env NAME=VALUE]
"""

import argparse
import hashlib
import os
import resource
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen  # noqa: E402

AUDIT_GEN = os.path.join(HERE, "..", "audit", "perf", "gen.py")
OUT = os.path.join("prototype", "permissions", "perf", "out", "bench")
REAL = [
    "samples/terraform-pubsub-secure",
    "samples/terraform-queue-secure",
    "prototype/permissions/p47/core.infra",
    "prototype/permissions/p47/out/aws.probe.infra",
]


def model(shape, n):
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, f"{shape}-{n:03}.infra")
    if shape.startswith("audit-"):
        text = subprocess.run([sys.executable, AUDIT_GEN, str(n), shape[6:]], capture_output=True,
                              text=True, check=True).stdout
    else:
        text = gen.gen(n, shape, 1)
    if not (os.path.exists(path) and open(path).read() == text):
        with open(path, "w") as f:
            f.write(text)
    return path


def once(binary, command, path, cap, env=None):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    try:
        r = subprocess.run([binary, command, path], capture_output=True, timeout=cap,
                           env=dict(os.environ, **(env or {})))
    except subprocess.TimeoutExpired:
        return None
    wall = time.perf_counter() - t0
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    return wall, cpu, r


def work_done(stdout, command):
    text = stdout.decode(errors="replace")
    blocks = sum(l.startswith("permission set ") for l in text.splitlines())
    cannot = sum(l.startswith("cannot(") for l in text.splitlines())
    return blocks, cannot


def perf(inst, command, path, cap, mode="1", env=None):
    try:
        r = subprocess.run([inst, command, path], capture_output=True, timeout=cap * 2,
                           env=dict(os.environ, INFRACLE_PERF=mode, **(env or {})))
    except subprocess.TimeoutExpired:
        return None
    tot = {}
    extra = {}
    subjects = 0
    for line in r.stderr.decode().splitlines():
        parts = line.split("\t")
        if parts[0] == "perf":
            subjects += 1
            for kv in parts[3:]:
                k, v = kv.split("=")
                tot[k] = tot.get(k, 0.0) + float(v)
                tot["max_" + k] = max(tot.get("max_" + k, 0.0), float(v))
        elif parts[0] == "extra":
            for kv in parts[1:]:
                k, v = kv.split("=")
                if k == "agree":
                    extra["disagree"] = extra.get("disagree", 0) + (v != "true")
                else:
                    extra[k] = extra.get(k, 0.0) + float(v)
    tot["subjects"] = subjects
    tot.update({"x_" + k: v for k, v in extra.items()})
    return tot


def bench(binary, command, path, repeats, cap, env=None):
    first = once(binary, command, path, cap, env)  # warm-up, also the check that it runs
    if first is None:
        return {"status": f">{cap}s"}
    w0 = first[0]
    reps = 1 if w0 > 60 else 3 if w0 > 5 else repeats
    runs = [first] if reps == 1 else []
    while len(runs) < reps:
        r = once(binary, command, path, cap, env)
        if r is None:
            return {"status": f">{cap}s"}
        runs.append(r)
    walls = [r[0] for r in runs]
    cpus = [r[1] for r in runs]
    hashes = {hashlib.sha256(r[2].stdout).hexdigest() for r in runs}
    blocks, cannot = work_done(runs[0][2].stdout, command)
    med = statistics.median(walls)
    return {
        "status": "ok" if len(hashes) == 1 else "NONDETERMINISTIC",
        "runs": len(runs),
        "median": med,
        "min": min(walls),
        "max": max(walls),
        "spread": (max(walls) - min(walls)) / med if med > 0 else 0.0,
        "cpu": statistics.median(cpus),
        "blocks": blocks,
        "cannot": cannot,
        "exit": runs[0][2].returncode,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--inst")
    ap.add_argument("--sizes", default="10,25,50,100,200,400")
    ap.add_argument("--shapes", default="audit-chain,audit-sparse,chain,sparse,dense,guarded")
    ap.add_argument("--commands", default="verify,compromise")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--cap", type=float, default=300)
    ap.add_argument("--real", action="store_true", help="also the largest real states")
    ap.add_argument("--perf-mode", default="1")
    ap.add_argument("--out")
    ap.add_argument("--env", action="append", default=[],
                    help="NAME=VALUE for the binary and the instrumented binary (a variant's switch)")
    a = ap.parse_args()
    env = dict(x.split("=", 1) for x in a.env)
    cols = ["model", "sets", "command", "status", "runs", "median", "min", "max", "spread", "cpu",
            "blocks", "cannot", "exit", "subjects", "asked", "queries", "rounds", "bound",
            "max_rounds", "vars", "clauses", "encode_ms", "rest_ms", "solve_ms",
            "x_semantic_round", "x_built_rounds", "x_reuse_solves", "x_disagree"]
    out = open(a.out, "w") if a.out else None
    print("\t".join(cols))
    if out:
        out.write("\t".join(cols) + "\n")

    def emit(row):
        line = "\t".join(fmt(row.get(c, "")) for c in cols)
        print(line, flush=True)
        if out:
            out.write(line + "\n")
            out.flush()

    targets = []
    if a.real:
        targets += [(p, None) for p in REAL if os.path.exists(p)]
    for shape in a.shapes.split(","):
        if shape:
            for n in map(int, a.sizes.split(",")):
                targets.append((shape, n))
    skipped = set()
    for shape, n in targets:
        path = shape if n is None else model(shape, n)
        for command in a.commands.split(","):
            if (shape, command) in skipped:
                emit({"model": shape, "sets": n, "command": command, "status": "skipped"})
                continue
            row = {"model": shape, "sets": n if n is not None else "", "command": command}
            row.update(bench(a.binary, command, path, a.repeats, a.cap, env))
            if row["status"].startswith(">"):
                skipped.add((shape, command))
            elif a.inst:
                p = perf(a.inst, command, path, a.cap, a.perf_mode, env)
                if p:
                    row.update(p)
            emit(row)
    return 0


def fmt(v):
    if isinstance(v, float):
        return f"{v:.4g}"
    return str(v)


if __name__ == "__main__":
    sys.exit(main())
