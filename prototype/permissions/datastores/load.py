"""The P47 loader (../p47/load.py) with the component fields of docs/data-policies.md, evaluated by
oracle.py of this directory.

Run: python3 prototype/permissions/datastores/load.py FILE.infra
     python3 prototype/permissions/datastores/load.py --core    checks core.infra against its first line
Prints the `holds:` line of every set and every `cannot` verdict.
"""
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


O = _module("p50_oracle", os.path.join(HERE, "oracle.py"))
L = _module("p47_load", os.path.join(HERE, "..", "p47", "load.py"))


def key(text):
    mm = re.fullmatch(r"caller\((\w+)\)", text)
    return (mm.group(1), True) if mm else (text, False)


def load(path):
    m = L.load(path)
    for it in L.decls(path):
        if it[0] not in ("const", "override"):
            continue
        name, f = it[1], it[-1]
        if name not in m.components:
            continue
        comp = m.components[name]
        if "unlocks" in f:
            comp["unlocks"] = L.lst(f["unlocks"])
        if "encryptedWith" in f:
            comp["encrypted_with"] = [key(k) for k in L.lst(f["encryptedWith"])]
        if "admits" in f:
            comp["admits"] = L.stmts(f, "admits")
        if "shareable" in f:
            comp["shareable"] = f["shareable"] == "true"
        if "createdBy" in f:
            comp["created_by"] = L.lst(f["createdBy"])
    for name, comp in m.components.items():
        for s in comp.get("unlocks") or []:
            assert s in m.sets, f"{name} unlocks {s}, which is not declared"
        for k, _ in comp.get("encrypted_with") or []:
            assert k in m.components, f"{name} is encrypted with {k}, which is not declared"
    return m


def evaluate(path, mutant=None):
    m = load(path)
    sem = O.Semantics(m, mutant)
    lines = []
    for s in m.sets:
        held, _, _ = sem.damage(sem.start(s) | {s}, m.positions(None))
        lines.append(f"{s} holds: {', '.join(held)}")
    out = ["## holds"] + sorted(lines) + ["## verdicts"]
    out += [f"{O.P.check_line(ch)}: {sem.verdict(ch)}" for ch in m.checks]
    return "\n".join(out)


def core():
    path = os.path.join(HERE, "core.infra")
    first = open(path).readline()
    want = dict(re.findall(r"(cannot\([^;]*\)) (met|unmet)", first))
    got = dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", evaluate(path), re.M))
    bad = [c for c in set(want) | set(got) if want.get(c) != got.get(c)]
    for c in bad:
        print(f"  FAIL {c}: want {want.get(c)}, got {got.get(c)}")
    killed = {}
    for mutant in O.MUTANTS:
        other = dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", evaluate(path, mutant), re.M))
        killed[mutant] = [c for c in got if other.get(c) != got[c]]
        if not killed[mutant]:
            print(f"  FAIL no check of core.infra catches the mutant {mutant}")
            bad.append(mutant)
    print(f"load.py --core: {len(want)} checks, {len(O.MUTANTS)} mutants, failures {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    if "--core" in sys.argv:
        sys.exit(core())
    print(evaluate(sys.argv[1]))
