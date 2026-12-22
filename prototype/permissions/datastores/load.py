"""The P47 loader (../p47/load.py) with the component fields of docs/data-policies.md, evaluated by
oracle.py of this directory.

Run: python3 prototype/permissions/datastores/load.py FILE.infra
     python3 prototype/permissions/datastores/load.py --core    checks core.infra against its first line
     python3 prototype/permissions/datastores/load.py --core BINARY   the Decision 5 part of core.infra,
           which carries no field of a later stage, against its first line, by oracle.py and by BINARY
Prints the `holds:` line of every set and every `cannot` verdict.
"""
import importlib.util
import os
import re
import subprocess
import sys
import tempfile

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


def core_p50b(binary):
    """The declarations of core.infra before `Decision 9`, and the paragraph of Decision 5."""
    parts = open(os.path.join(HERE, "core.infra")).read().split("\n\n")
    first = parts[0].splitlines()[0]
    text = "\n\n".join([parts[0]] + [p for p in parts if p.startswith("// Decision 5")])
    assert not re.search(r"unlocks|admits|encryptedWith", text.split("\n", 1)[1]), text
    path = os.path.join(tempfile.mkdtemp(), "core-p50b.infra")
    open(path, "w").write(text)
    want = {c: v for c, v in re.findall(r"(cannot\([^;]*\)) (met|unmet)", first)
            if f"\n{c}\n" in text + "\n"}
    run = subprocess.run([os.path.abspath(binary), "verify", path], capture_output=True, text=True)
    verdicts = r"^(cannot\(.*\)): (met|unmet)$"
    bad = 0
    for who, out in (("oracle.py", evaluate(path)), ("the binary", run.stdout)):
        got = dict(re.findall(verdicts, out, re.M))
        for c in sorted(set(want) | set(got)):
            if want.get(c) != got.get(c):
                bad += 1
                print(f"  FAIL {c}: want {want.get(c)}, {who} gives {got.get(c)}")
    for mutant in O.P50B_MUTANTS:
        if dict(re.findall(verdicts, evaluate(path, mutant), re.M)) == want and mutant != "any-misses-grant":
            bad += 1
            print(f"  FAIL no check catches the mutant {mutant}")
    print(f"load.py --core BINARY: {len(want)} checks, failures {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    if "--core" in sys.argv and len(sys.argv) == 3:
        sys.exit(core_p50b(sys.argv[-1]))
    if "--core" in sys.argv:
        sys.exit(core())
    print(evaluate(sys.argv[1]))
