"""What data stores cost the permission checks (docs/data-policies.md, Decision 14).

Takes the models of ../perf/gen.py and the audit's generator at the sizes ../perf/targets.py budgets,
adds what an import would add, and times today's binary:

  stores   one store per two sets (no `runsAs`), read by three sets each. This is measured as it
           would be: a store is a component, whatever its type.
  secrets  `stores`, and one secret per eight sets that holds the login of a component. Today's
           binary has no `unlocks`, so a secret is written as a function that runs as the login and is
           written instead of read: the same edge from a deed on a component to a held set. The new
           rule's own cost is therefore a stand-in, not a measurement of an implementation.

  policies `stores`, each `shareable`, and one set per eight that may rewrite the policy of one
           (P50b). Needs a binary that knows the field; `--only policies` runs this column alone.

`admits` and `encryptedWith` have no stand-in in today's syntax and are not measured. Method as
bench.py: a warm-up, three runs, the median, equal output each time.

Run from the repository root:  python3 prototype/permissions/datastores/perf.py B [--quick] [--only COLUMN]
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "perf"))
import bench  # noqa: E402
import targets  # noqa: E402

OUT = os.path.join("prototype", "permissions", "datastores", "out", "perf")


def grown(text, secrets, policies=False):
    sets = re.findall(r"^const (\w+): PermissionSet", text, re.M)
    zone = re.search(r"^const (\w+): Zone", text, re.M).group(1)
    comps = re.findall(r"^const (\w+): (?:Component|Ec2Instance|Lambda)", text, re.M)
    gives, new = {s: [] for s in sets}, []
    for i in range(len(sets) // 2):
        shared = ", shareable: true" if policies else ""
        new.append(f'const Store{i:03}: Component = {{ label: "store {i}", type: "s3", in: {zone}{shared} }}')
        for k in range(3):
            gives[sets[(i * 2 + k * 7) % len(sets)]].append(f"read(Store{i:03})")
    if policies:
        for i in range(max(1, len(sets) // 8)):
            gives[sets[(i * 8 + 5) % len(sets)]].append(f"grant(Store{(i * 3) % (len(sets) // 2):03})")
    if secrets:
        for i in range(max(1, len(sets) // 8)):
            new.append(f'const Login{i:03}: PermissionSet = {{ label: "login {i}", allow: [read({comps[(i * 11) % len(comps)]})], trusts: [] }}')
            new.append(f'const Secret{i:03}: Component = {{ label: "secret {i}", type: "function", in: {zone}, runsAs: [Login{i:03}] }}')
            for k in range(2):
                gives[sets[(i * 8 + 3 + k * 5) % len(sets)]].append(f"write(Secret{i:03})")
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


def main():
    binary = os.path.abspath(sys.argv[1])
    quick = "--quick" in sys.argv
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
    os.makedirs(OUT, exist_ok=True)
    over = 0
    names = [n for n in ("base", "stores", "secrets", "policies") if only in (None, n)]
    print(f"{'shape':13} {'sets':>4} {'command':10} {'budget':>7} " + " ".join(f"{n:>8}" for n in names))
    for (shape, n, command), budget in targets.BUDGET.items():
        if quick and budget > 10:
            continue
        base, cells = bench.model(shape, n), []
        text = open(base).read()
        for name in names:
            body = text if name == "base" else grown(text, name == "secrets", name == "policies")
            path = os.path.join(OUT, f"{shape}-{n}-{name}.infra")
            open(path, "w").write(body)
            r = bench.bench(binary, command, path, 3, cap=max(budget * 6, 10))
            cells.append(r["median"] if r["status"] == "ok" else None)
        over += any(c is None or c > budget for c in cells)
        print(f"{shape:13} {n:4} {command:10} {budget:6.1f}s " +
              " ".join(f"{c:7.2f}s" if c is not None else "    fail" for c in cells) +
              ("  over the budget" if any(c is None or c > budget for c in cells) else ""), flush=True)
    print(f"perf.py: rows over the P49 budget {over}")


if __name__ == "__main__":
    main()
