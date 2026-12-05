#!/usr/bin/env python3
"""Compares the cut sets and `tolerates` verdicts of two infracle binaries, byte for byte.

Runs `cuts --max-cut K` (K = 1..5) and `verify` on both bases, with each binary, on random
models and on every sample, and compares stdout, stderr and the exit code. The random models
have zones, a region now and then, k-of-n and failover roles with `degradedBelow`, `soft(...)`
dependencies, contracts (`sla`) that the `sla` basis folds, and `tolerates` assertions with
`.over("zone")`, `.over("region")` and `.fullyUp()`. Flows come only from the samples.

usage: python3 scripts/sweep-cutsets.py OLD_BIN NEW_BIN [MODELS] [SEED]   (from the repository root)
Exit code: 0 when every run agrees, 1 otherwise.
"""

import os
import random
import subprocess
import sys
import tempfile


def random_model(rng):
    zones = rng.randint(2, 4)
    region = rng.random() < 0.4
    comps = rng.randint(3, 14)
    nroles = rng.randint(1, 4)
    out = []
    parent = ", in: Reg" if region else ""
    if region:
        out.append('const Reg: Region = { label: "r", estimate: 99.99 }')
    for z in range(zones):
        out.append(f'const Z{z}: Zone = {{ label: "z", estimate: 99.95{parent} }}')
    roles = []
    for r in range(nroles):
        members = rng.sample(range(comps), rng.randint(1, min(comps, 5)))
        failover = len(members) >= 2 and rng.random() < 0.4
        needs = 1 if failover else rng.randint(1, len(members))
        degraded = rng.randint(needs, len(members)) if rng.random() < 0.5 else None
        requires = []
        for lower in rng.sample(range(r), min(r, rng.randint(0, 2))):
            requires.append(f"soft(R{lower})" if rng.random() < 0.3 else f"R{lower}")
        roles.append((members, failover, needs, degraded, requires, rng.random() < 0.2))
    for c in range(comps):
        placed = [rng.randrange(zones)]
        if rng.random() < 0.15:
            placed.append(rng.randrange(zones))
        placed = sorted(set(placed))
        fulfils = []
        for r, (members, failover, *_rest) in enumerate(roles):
            if c in members:
                fulfils.append(f"primary(R{r})" if failover and members[0] == c else f"R{r}")
        fields = [f'label: "c{c}"', 'type: "vm"', "estimate: 99.5"]
        if rng.random() < 0.3:
            fields.append("sla: 99.9")
        fields.append("in: [" + ", ".join(f"Z{z}" for z in placed) + "]")
        if fulfils:
            fields.append("fulfils: [" + ", ".join(fulfils) + "]")
        out.append(f"const C{c}: Component = {{ {', '.join(fields)} }}")
    for r, (members, failover, needs, degraded, requires, sla) in enumerate(roles):
        fields = [f'label: "r{r}"', f"needs: {needs}"]
        if degraded is not None:
            fields.append(f"degradedBelow: {degraded}")
        if failover:
            fields += ['mode: "failover"', "switchover: 1m"]
        if sla:
            fields.append("sla: 99.95")
        if requires:
            fields.append("requires: [" + ", ".join(requires) + "]")
        out.append(f"const R{r}: Role = {{ {', '.join(fields)} }}")
    for s in range(rng.randint(1, 2)):
        picked = rng.sample(range(nroles), rng.randint(1, nroles))
        deps = [f"soft(R{r})" if rng.random() < 0.2 else f"R{r}" for r in picked]
        out.append(
            f'const S{s}: Service = {{ label: "s{s}", slo: 99.0, window: 30d, '
            f'requires: [{", ".join(deps)}] }}'
        )
        for _ in range(3):
            text = f"tolerates(S{s}, {rng.randint(0, 4)})"
            text += rng.choice(["", '.over("zone")'] + ['.over("region")'] * region)
            if rng.random() < 0.4:
                text += ".fullyUp()"
            out.append(text)
    return "\n".join(out) + "\n"


def samples():
    """Every sample model, as scripts/snap.sh finds them."""
    targets = set()
    for root, _dirs, files in os.walk("samples"):
        if "MODEL" in files:
            targets.add(root)
            continue
        targets.update(os.path.join(root, f) for f in files if f.endswith(".infra"))
    return sorted(targets)


def run(binary, args):
    p = subprocess.run([binary, *args], capture_output=True)
    return p.returncode, p.stdout, p.stderr


def main():
    old, new = sys.argv[1], sys.argv[2]
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 300
    rng = random.Random(int(sys.argv[4]) if len(sys.argv) > 4 else 13)
    runs = diffs = loaded = 0
    verdicts = {}
    with tempfile.TemporaryDirectory() as tmp:
        models = []
        for i in range(count):
            path = os.path.join(tmp, f"m{i}.infra")
            with open(path, "w") as f:
                f.write(random_model(rng))
            models.append(path)
        for model in models + samples():
            for basis in ["estimate", "sla"]:
                commands = [["cuts", "--max-cut", str(k)] for k in range(1, 6)] + [["verify"]]
                for command in commands:
                    args = [*command, "--basis", basis, model]
                    a, b = run(old, args), run(new, args)
                    runs += 1
                    if a != b:
                        diffs += 1
                        print("DIFF", " ".join(args), file=sys.stderr)
                    if command == ["verify"] and b"error[" not in a[1] + a[2]:
                        loaded += 1
                        for line in a[1].decode().splitlines():
                            if line.startswith("tolerates("):
                                check, verdict = line.split("): ", 1)
                                kind = ".fullyUp()" if check.endswith(".fullyUp(") else "plain"
                                kind += " .over()" if ".over(" in check else ""
                                key = (kind, verdict.split("  ")[0].split(" (")[0])
                                verdicts[key] = verdicts.get(key, 0) + 1
    print(f"{runs} runs, {diffs} differ; {loaded} verify runs without errors")
    for (kind, verdict), n in sorted(verdicts.items()):
        print(f"  tolerates {kind}: {verdict} {n}")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
