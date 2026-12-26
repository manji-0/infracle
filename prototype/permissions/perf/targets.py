"""P49 targets as a check (docs/sat-performance.md, Targets), and P51's rows with compute
(docs/compute-roles.md, Decision 9).

Times each (shape, sets, command) of BUDGET with bench.py's method (warm-up, repeats, median, same
bytes every repeat) and fails when a median is over its budget or the run stops at the cap. The
budgets are for one core of the machine the memo measured on (Apple M5 Max); on another machine,
scale them by the ratio of `audit-chain 100 verify` on the reference binary (0.45 s there).

Each model is also grown with one compute per four sets (../compute/perf.py): `idle`, which nobody
writes, and `deploy`, which two sets write all of, have the budget of the model they grow. So have
`source` and `line` (P51g): the two sets write one bucket, and every compute takes its code from it, or
each from the one before, in a chain as long as the number of compute. They reach what they reach in
`deploy`, so they get no more time, but for one row of `line` (`LINE`). `written` and `shared` are timed on the rows with a budget of 10 s
or less and have none.

`each` (P52a, docs/permission-questions.md, Decision 6) grows each model by one machine per four sets that
runs as two or three of them, and by one check in each form whose subject is `"*"`: `.except`, `both`,
`.besides`, and a pattern as the target from one network. It has budgets of its own, in EACH.

Run from the repository root:  python3 prototype/permissions/perf/targets.py B [--scale X] [--env NAME=VALUE] [--only COLUMN,COLUMN]
Columns: base (P49's rows and the real states), idle, deploy, source, line, each, written, shared.
"""

import argparse
import importlib.util
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench  # noqa: E402

COMPUTE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "compute")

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
# In `line` the first of the 100 compute of `guarded` 400 has 1 source and the last has 100, so a round asks for
# 5,050 writes, where `deploy` asks for 100. `verify` took 0.083 s for `deploy` and 0.175 s for `line`. No real
# chain is near that long, so the row has three times the budget and not a formula of its own.
LINE = {("guarded", 400, "verify"): 0.3}
# (shape, sets, command): seconds, for the column `each`: two to three times the time of the first
# implementation. `audit-sparse` at 400 sets has none: it takes over a minute, and so do its set blocks.
EACH = {
    ("audit-chain", 200, "verify"): 1.0,
    ("audit-chain", 400, "verify"): 6.0,
    ("chain", 400, "verify"): 6.0,
    ("audit-sparse", 100, "verify"): 1.5,
    ("audit-sparse", 200, "verify"): 12.0,
    ("sparse", 400, "verify"): 0.5,
    ("dense", 100, "verify"): 0.6,
    ("dense", 200, "verify"): 3.0,
    ("dense", 400, "verify"): 20.0,
    ("guarded", 400, "verify"): 0.5,
    ("chain", 400, "compromise"): 8.0,
    ("audit-sparse", 200, "compromise"): 15.0,
    ("dense", 200, "compromise"): 4.0,
    ("guarded", 400, "compromise"): 1.0,
}
# The largest real states, each command: 50 ms.
REAL_BUDGET = 0.05


COLUMNS = ("base", "idle", "deploy", "source", "line", "each", "written", "shared")
NO_BUDGET = ("written", "shared")


def each(text):
    """The model with machines that run as several sets, and a check in each form with `"*"`."""
    sets = re.findall(r"^const (\w+): PermissionSet", text, re.M)
    comps = re.findall(r"^const (\w+): Component", text, re.M)
    zone = re.search(r"^const (\w+): Zone", text, re.M).group(1)
    net = re.search(r"^const (\w+): Network", text, re.M).group(1)
    out = []
    for i in range(len(sets) // 4):
        runs = dict.fromkeys(sets[(i * 4 + k * 17) % len(sets)] for k in range(2 + i % 2))
        out.append(f'const Box{i:03}: Component = {{ label: "box {i}", type: "vm", in: {zone}, runsAs: [{", ".join(runs)}] }}')
    out += [f'cannot("*", "delete", {comps[0]}).except({sets[-1]}, "{sets[1]}")',
            f'cannot("*", both(write({comps[1]}), read({comps[-1]})))',
            f'cannot("*", "hold", "*").besides({sets[1]}, {sets[2]})',
            f'cannot("*", "any", "{comps[0][:3]}*").from({net})']
    return text + "\n".join(out) + "\n"


def grown(shape, n, column):
    """The path of a budgeted model with the compute of `column`."""
    path = bench.model(shape, n)
    if column == "base":
        return path
    out = path.replace(".infra", f"-{column}.infra")
    if column == "each":
        with open(out, "w") as f:
            f.write(each(open(path).read()))
        return out
    spec = importlib.util.spec_from_file_location("compute_perf", os.path.join(COMPUTE, "perf.py"))
    perf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(perf)
    with open(out, "w") as f:
        f.write(perf.grown(open(path).read(), column))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--env", action="append", default=[])
    ap.add_argument("--only", default=",".join(COLUMNS))
    a = ap.parse_args()
    env = dict(x.split("=", 1) for x in a.env)
    columns = a.only.split(",")
    if not set(columns) <= set(COLUMNS):
        ap.error(f"columns are {', '.join(COLUMNS)}")
    failures = rows = 0
    for column in columns:
        for (shape, n, command), budget in (EACH if column == "each" else BUDGET).items():
            free = column in NO_BUDGET
            if free and budget > 10:
                continue
            budget = LINE.get((shape, n, command), budget) if column == "line" else budget
            budget *= a.scale
            path = grown(shape, n, column)
            r = bench.bench(a.binary, command, path, a.repeats, cap=max(budget * 4, 10), env=env)
            if r["status"] != "ok":
                ok, got = False, r["status"]
            else:
                ok, got = r["median"] <= budget, f"{r['median']:.3f}s (min {r['min']:.3f}s, cpu {r['cpu']:.3f}s, spread {r['spread']:.0%})"
            rows += not free
            failures += not ok and not free
            word = "    " if free else "ok  " if ok else "FAIL"
            limit = "no budget      " if free else f"budget {budget:7.2f}s"
            print(f"{word} {column:7} {shape:13} {n:4} {command:10} {limit}  got {got}", flush=True)
    for path in bench.REAL if "base" in columns else ():
        if not os.path.exists(path):
            continue
        for command in ("verify", "compromise"):
            budget = REAL_BUDGET * a.scale
            r = bench.bench(a.binary, command, path, a.repeats, cap=10, env=env)
            ok = r["status"] == "ok" and r["median"] <= budget
            failures += not ok
            got = f"{r['median']:.3f}s" if r["status"] == "ok" else r["status"]
            print(f"{'ok  ' if ok else 'FAIL'} {path} {command} budget {budget:.2f}s  got {got}")
    print(f"targets: {rows} rows with a budget and the real states, failures {failures}, load {os.getloadavg()[0]:.1f}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
