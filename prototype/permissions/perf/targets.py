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
    ("audit-chain", 50, "compromise"): 0.5,
    ("audit-chain", 100, "compromise"): 2.0,
    ("audit-chain", 200, "compromise"): 15.0,
    ("audit-chain", 400, "verify"): 10.0,
    ("audit-sparse", 50, "compromise"): 1.0,
    ("audit-sparse", 100, "compromise"): 5.0,
    ("audit-sparse", 200, "compromise"): 30.0,
    ("audit-sparse", 400, "verify"): 10.0,
    ("sparse", 400, "compromise"): 30.0,
    ("dense", 200, "compromise"): 30.0,
    ("guarded", 400, "compromise"): 30.0,
    ("guarded", 400, "verify"): 10.0,
}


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
    print(f"targets: {len(BUDGET)}, failures {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
