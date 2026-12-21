"""P49 targets as a check (docs/sat-performance.md, Targets).

Times each (shape, sets, command) of BUDGET with bench.py's method (warm-up, repeats, median, same
bytes every repeat) and fails when a median is over its budget or the run stops at the cap. The
budgets are for one core of the machine the memo measured on (Apple M5 Max); on another machine,
scale them by the ratio of `audit-chain 100 verify` on the reference binary (0.45 s there).

Run from the repository root:  python3 prototype/permissions/perf/targets.py B [--scale X] [--env NAME=VALUE]
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench  # noqa: E402

# (shape, sets, command): seconds. Shapes as in bench.py; audit-* are the audit's generator.
BUDGET = {
    ("audit-chain", 100, "compromise"): 2.0,
    ("audit-chain", 200, "compromise"): 20.0,
    ("audit-chain", 400, "verify"): 2.0,
    ("chain", 400, "verify"): 6.0,
    ("audit-sparse", 100, "compromise"): 3.0,
    ("audit-sparse", 200, "compromise"): 35.0,
    ("sparse", 400, "compromise"): 4.0,
    ("dense", 100, "compromise"): 4.0,
    ("dense", 200, "compromise"): 50.0,
    ("guarded", 400, "compromise"): 8.0,
    ("guarded", 400, "verify"): 0.1,
}
# The largest real states, each command: 50 ms.
REAL_BUDGET = 0.05


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--env", action="append", default=[])
    a = ap.parse_args()
    env = dict(x.split("=", 1) for x in a.env)
    failures = 0
    for (shape, n, command), budget in BUDGET.items():
        budget *= a.scale
        path = bench.model(shape, n)
        r = bench.bench(a.binary, command, path, a.repeats, cap=max(budget * 4, 10), env=env)
        if r["status"] != "ok":
            ok, got = False, r["status"]
        else:
            ok, got = r["median"] <= budget, f"{r['median']:.3f}s (spread {r['spread']:.0%})"
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {shape:13} {n:4} {command:10} budget {budget:7.2f}s  got {got}")
    for path in bench.REAL:
        if not os.path.exists(path):
            continue
        for command in ("verify", "compromise"):
            budget = REAL_BUDGET * a.scale
            r = bench.bench(a.binary, command, path, a.repeats, cap=10, env=env)
            ok = r["status"] == "ok" and r["median"] <= budget
            failures += not ok
            got = f"{r['median']:.3f}s" if r["status"] == "ok" else r["status"]
            print(f"{'ok  ' if ok else 'FAIL'} {path} {command} budget {budget:.2f}s  got {got}")
    print(f"targets: {len(BUDGET)} and the real states, failures {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
