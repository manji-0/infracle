"""What compute costs the permission checks (docs/compute-roles.md, Decision 9).

Takes the models of ../perf/gen.py and the audit's generator at the sizes ../perf/targets.py budgets,
adds what an import would add, and times today's binary:

  idle    one compute per four sets, which runs as one set, and which nobody may write: a state whose
          sets hold no action of the new rows.
  deploy  `idle`, and two sets write every compute, as a pipeline and an administrator do.
  written `idle`, and each compute is written by one set of its own, spread over the model: 25 more
          edges between unrelated sets for 100 sets. No tracked state looks so.
  pass    the edges of `written` as `pass` between the sets, with no compute: what the edges alone cost.
  hub     the edges of `deploy` as `pass` between the sets, with no compute.
  source  `idle`, every compute takes its code from one bucket (`codeFrom`, P51g), and two sets write that
          bucket: what they reach is what they reach in `deploy`, by one write and not by many.
  line    the same, but only the first compute takes its code from the bucket, and each other one from the
          compute before it: a chain as long as the number of compute.
  shared  `written`, and one compute in five is a cluster: it runs as six sets, and three sets write it.

Every written compute is an escalation the base model does not have, so the sets reached grow too.
Method as ../perf/bench.py: a warm-up, three runs, the median, equal output each time, one at a time.

Run from the repository root:  python3 prototype/permissions/compute/perf.py B [--sizes | --budget [--all] [--only COLUMN,COLUMN]]
  default   `deploy` and `hub` on models of 50 to 200 sets, with one compute per four sets, one run each:
            from which size the hub is felt. Leaves out the audit shapes at 200 sets. Under a minute
  --sizes   the same up to 400 sets with every shape, each run stopped at 40 s: about 8 minutes
  --budget  every column at the rows of ../perf/targets.py whose budget is 10 s or less, each run stopped
            at six times its budget: about 10 minutes, alone on the machine. --all adds the other rows
"""
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "perf"))
import bench  # noqa: E402
import targets  # noqa: E402

OUT = os.path.join("prototype", "permissions", "compute", "out", "perf")
NAMES = ("base", "idle", "deploy", "source", "line", "hub", "written", "pass", "shared")


def grown(text, name):
    if name == "base":
        return text
    sets = re.findall(r"^const (\w+): PermissionSet", text, re.M)
    zone = re.search(r"^const (\w+): Zone", text, re.M).group(1)
    gives, new = {s: [] for s in sets}, []
    by_code = name in ("source", "line")
    if by_code:
        new.append(f'const Code: Component = {{ label: "code", type: "s3", in: {zone} }}')
        for s in {sets[1], sets[len(sets) // 2]}:
            gives[s].append("write(Code)")
    for i in range(max(1, len(sets) // 4)):
        cluster = name == "shared" and i % 5 == 0
        runs = [sets[(i * 4 + 2 + k * 11) % len(sets)] for k in range(6 if cluster else 1)]
        if name == "hub":
            for s in {sets[1], sets[len(sets) // 2]}:
                gives[s].append(f"pass({runs[0]})")
            continue
        if name == "pass":
            gives[sets[(i * 4 + 1) % len(sets)]].append(f"pass({runs[0]})")
            continue
        source = "Code" if name == "source" or i == 0 else f"Compute{i - 1:03}"
        code = f", codeFrom: [{source}]" if by_code else ""
        new.append(f'const Compute{i:03}: Component = {{ label: "compute {i}", type: "container", in: {zone}, runsAs: [{", ".join(dict.fromkeys(runs))}]{code} }}')
        if name == "deploy":
            for s in {sets[1], sets[len(sets) // 2]}:
                gives[s].append(f"write(Compute{i:03})")
            continue
        for k in range(0 if name == "idle" or by_code else 3 if cluster else 1):
            gives[sets[(i * 4 + 1 + k * 13) % len(sets)]].append(f"write(Compute{i:03})")
    out = []
    for line in text.splitlines():
        m = re.match(r"^const (\w+): PermissionSet", line)
        if m and gives[m.group(1)]:
            add = ", ".join(gives[m.group(1)])
            if "allow: []" in line:
                line = line.replace("allow: []", f"allow: [{add}]", 1)
            elif "allow: [" in line:
                line = line.replace("allow: [", f"allow: [{add}, ", 1)
            else:
                line = line.replace("{ ", "{ " + f"allow: [{add}], ", 1)
        out.append(line)
    return "\n".join(out + new) + "\n"


def sizes(binary, full):
    print(f"{'shape':13} {'sets':>4} {'command':10} " + " ".join(f"{n:>8}" for n in ("base", "deploy", "hub")))
    for shape, command in (("audit-chain", "compromise"), ("audit-sparse", "compromise"), ("sparse", "compromise"), ("guarded", "verify")):
        for n in (50, 100, 200, 400):
            if not full and (n == 400 or (n == 200 and shape.startswith("audit"))):
                continue
            text, cells = open(bench.model(shape, n)).read(), []
            for name in ("base", "deploy", "hub"):
                path = os.path.join(OUT, "size.infra")
                open(path, "w").write(grown(text, name))
                begin = time.monotonic()
                try:
                    subprocess.run([binary, command, path], capture_output=True, timeout=40)
                    cells.append(f"{time.monotonic() - begin:7.2f}s")
                except subprocess.TimeoutExpired:
                    cells.append("  > 40 s")
            print(f"{shape:13} {n:4} {command:10} " + " ".join(cells), flush=True)


def main():
    binary = os.path.abspath(sys.argv[1])
    os.makedirs(OUT, exist_ok=True)
    if "--budget" not in sys.argv:
        return sizes(binary, "--sizes" in sys.argv)
    over = skipped = 0
    names = [n for n in NAMES if "--only" not in sys.argv or n in sys.argv[sys.argv.index("--only") + 1].split(",")]
    print(f"{'shape':13} {'sets':>4} {'command':10} {'budget':>7} " + " ".join(f"{n:>8}" for n in names))
    for (shape, n, command), budget in targets.BUDGET.items():
        if budget > 10 and "--all" not in sys.argv:
            skipped += 1
            continue
        text, cells = open(bench.model(shape, n)).read(), []
        for name in names:
            path = os.path.join(OUT, f"{shape}-{n}-{name}.infra")
            open(path, "w").write(grown(text, name))
            r = bench.bench(binary, command, path, 3, cap=max(budget * 6, 10))
            cells.append(r["median"] if r["status"] == "ok" else None)
        bad = any(c is None or c > budget for c in cells)
        over += bad
        print(f"{shape:13} {n:4} {command:10} {budget:6.1f}s " + " ".join(f"{c:7.2f}s" if c is not None else "   > cap" for c in cells) +
              ("  over the budget" if bad else ""), flush=True)
    print(f"perf.py: rows over the P49 budget {over}, rows not run {skipped}")


if __name__ == "__main__":
    main()
