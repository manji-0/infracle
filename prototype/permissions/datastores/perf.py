"""What data stores cost the permission checks (docs/data-policies.md, Decision 14).

Takes the models of ../perf/gen.py and the audit's generator at the sizes ../perf/targets.py budgets,
adds what an import would add, and times today's binary:

  stores   one store per two sets (no `runsAs`), read by three sets each. This is measured as it
           would be: a store is a component, whatever its type.
  secrets  `stores`, and one secret per eight sets that `unlocks` the login of a database, which reads and
           writes it, as an import writes them (P50d). A database runs as no set. A login that wrote a
           component that does would be a new escalation, and those cost the same by `runsAs`: 45 s
           against 49 s for `audit-sparse` 100. Two sets read each secret; every fourth is under a key as `caller(K)`, which
           one of the two reads. Needs a binary that knows the field.
  policies `stores`, each `shareable`, and one set per eight that may rewrite the policy of one
           (P50b). Needs a binary that knows the field; `--only policies` runs this column alone.
  keys     `stores`, and one key per eight sets (P50c), as an import writes a state of one account:
           every set lives in the account, each key is `shareable` and its `admits` holds the account
           and two sets by name; each store is under a key, every fourth under `caller(K)`. Of each
           key three sets may read, one delete and one rewrite the policy. Needs a binary that knows
           the fields.

Method as bench.py: a warm-up, three runs, the median, equal output each time.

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


def grown(text, secrets, policies=False, keys=False):
    sets = re.findall(r"^const (\w+): PermissionSet", text, re.M)
    zone = re.search(r"^const (\w+): Zone", text, re.M).group(1)
    gives, new = {s: [] for s in sets}, []
    for i in range(len(sets) // 2):
        shared = ", shareable: true" if policies else ""
        if keys:
            key = f"Key{i % max(1, len(sets) // 8):03}"
            shared = f", encryptedWith: [{f'caller({key})' if i % 4 == 0 else key}]"
        new.append(f'const Store{i:03}: Component = {{ label: "store {i}", type: "s3", in: {zone}{shared} }}')
        for k in range(3):
            gives[sets[(i * 2 + k * 7) % len(sets)]].append(f"read(Store{i:03})")
    if policies:
        for i in range(max(1, len(sets) // 8)):
            gives[sets[(i * 8 + 5) % len(sets)]].append(f"grant(Store{(i * 3) % (len(sets) // 2):03})")
    if secrets:
        for i in range(max(1, len(sets) // 8)):
            at = f"Database{i:03}"
            new.append(f'const {at}: Component = {{ label: "database {i}", type: "rds", in: {zone} }}')
            new.append(f'const Login{i:03}: PermissionSet = {{ label: "login {i}", allow: [read({at}), write({at})], trusts: [] }}')
            sealed = f", encryptedWith: [caller(SecretKey{i:03})]" if i % 4 == 0 else ""
            new.append(f'const Secret{i:03}: Component = {{ label: "secret {i}", type: "secret", in: {zone}, unlocks: [Login{i:03}]{sealed} }}')
            for k in range(2):
                gives[sets[(i * 8 + 3 + k * 5) % len(sets)]].append(f"read(Secret{i:03})")
            if sealed:
                new.append(f'const SecretKey{i:03}: Component = {{ label: "key of secret {i}", type: "key", in: {zone} }}')
                gives[sets[(i * 8 + 3) % len(sets)]].append(f"read(SecretKey{i:03})")
    if keys:
        new.append('const KeyHome: Account = { label: "the account of the keys" }')
        for i in range(max(1, len(sets) // 8)):
            by = [sets[(i * 8 + k) % len(sets)] for k in (1, 6)]
            new.append(f'const Key{i:03}: Component = {{ label: "key {i}", type: "key", in: {zone}, account: KeyHome, '
                       f"shareable: true, admits: [read(KeyHome, {', '.join(by)}), delete(KeyHome), grant(KeyHome)] }}")
            for k in range(3):
                gives[sets[(i * 8 + k * 7) % len(sets)]].append(f"read(Key{i:03})")
            gives[sets[(i * 8 + 3) % len(sets)]].append(f"delete(Key{i:03})")
            gives[sets[(i * 8 + 5) % len(sets)]].append(f"grant(Key{i:03})")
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
        if keys and m and "account:" not in line:
            line = line.replace("{ ", "{ account: KeyHome, ", 1)
        out.append(line)
    return "\n".join(out + new) + "\n"


def main():
    binary = os.path.abspath(sys.argv[1])
    quick = "--quick" in sys.argv
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
    os.makedirs(OUT, exist_ok=True)
    over = 0
    names = [n for n in ("base", "stores", "secrets", "policies", "keys") if only in (None, n)]
    print(f"{'shape':13} {'sets':>4} {'command':10} {'budget':>7} " + " ".join(f"{n:>8}" for n in names))
    for (shape, n, command), budget in targets.BUDGET.items():
        if quick and budget > 10:
            continue
        base, cells = bench.model(shape, n), []
        text = open(base).read()
        for name in names:
            body = text if name == "base" else grown(text, name == "secrets", name == "policies", name == "keys")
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
