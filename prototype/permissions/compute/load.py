"""The P50 loader (../datastores/load.py) with `codeFrom`, evaluated by oracle.py of this directory.

Run: python3 prototype/permissions/compute/load.py FILE.infra
     python3 prototype/permissions/compute/load.py --core [BINARY]   core.infra against its first line, by
           oracle.py and by BINARY; each mutant of oracle.py must change a check
"""
import importlib.util
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


O = _module("p51_oracle", os.path.join(HERE, "oracle.py"))
P50 = _module("p50_load", os.path.join(HERE, "..", "datastores", "load.py"))


def load(path):
    m = P50.load(path)
    for it in P50.L.decls(path):
        if it[0] in ("const", "override") and it[1] in m.components and "codeFrom" in it[-1]:
            m.components[it[1]]["code_from"] = P50.L.lst(it[-1]["codeFrom"])
            for s in m.components[it[1]]["code_from"]:
                assert s in m.components, f"{it[1]} takes code from {s}, which is not declared"
    return m


def evaluate(path, mutant=None):
    m = load(path)
    sem = O.Semantics(m, mutant)
    return "\n".join(f"{O.D.P.check_line(ch)}: {sem.verdict(ch)}" for ch in m.checks)


VERDICTS = r"(cannot\([^;:]*\)(?: from \w+)?):? (met|unmet)"


def core(binary=None):
    path = os.path.join(HERE, "core.infra")
    first = open(path).readline()
    want = dict(re.findall(VERDICTS, first))
    assert len(want) == first.count("cannot("), "a check of the first line has no verdict"

    def verdicts(out):
        return dict(re.findall(f"^{VERDICTS}$", out, re.M))
    runs = [("oracle.py", evaluate(path))]
    if binary:
        run = subprocess.run([os.path.abspath(binary), "verify", path], capture_output=True, text=True)
        runs.append(("the binary", run.stdout))
    bad = []
    for who, out in runs:
        got = verdicts(out)
        bad += [f"{c}: want {want.get(c)}, {who} gives {got.get(c)}"
                for c in sorted(set(want) | set(got)) if want.get(c) != got.get(c)]
    bad += [f"no check catches the mutant {m}" for m in O.MUTANTS if verdicts(evaluate(path, m)) == want]
    for b in bad:
        print(f"  FAIL {b}")
    print(f"load.py --core: {len(want)} checks by {' and '.join(w for w, _ in runs)}, {len(O.MUTANTS)} mutants, "
          f"failures {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    if "--core" in sys.argv:
        sys.exit(core(*[a for a in sys.argv[1:] if a != "--core"]))
    print(evaluate(sys.argv[1]))
