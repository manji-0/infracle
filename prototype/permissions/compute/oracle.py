"""P51 oracle: the P50 oracle (../datastores/oracle.py) with the one rule docs/compute-roles.md adds.

- `codeFrom: [C, ...]` on a component: it runs what those components hold, so whoever reaches the
  damage `write` on one of them reaches it on this one (Decision 7).

Run: python3 prototype/permissions/compute/oracle.py BINARY [count] [seed] [--smt2 Z3]
  Random models of the P50 oracle with `codeFrom` on some components, in chains and cycles, and one
  planted corner in most models. The binary must give the same blocks and verdicts, and each mutant of
  the rule must change some model. With `--smt2`, Z3 must also give every answer that the binary writes
  into its formula files.
"""
import importlib.util
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("p50_oracle", os.path.join(HERE, "..", "datastores", "oracle.py"))
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)
MUTANTS = ["code-from-ignored", "code-from-by-read", "code-from-one-hop", "code-from-deny-stops",
           "code-from-for-delete", "code-from-of-compute-only"]


class Semantics(D.Semantics):
    def can(self, held, action, c, positions, state, seen=()):
        if super().can(held, action, c, positions, state, seen):
            return True
        deeds = ("write", "delete") if self.x == "code-from-for-delete" else ("write",)
        if action not in deeds or self.x == "code-from-ignored":
            return False
        if self.x == "code-from-one-hop" and seen:
            return False
        if self.x == "code-from-deny-stops" and self.denied(held, c):
            return False
        deed = "read" if self.x == "code-from-by-read" else action
        return any(self.can(held, deed, s, positions, state, seen + (c,))
                   for s in self.m.components[c].get("code_from", ())
                   if s not in seen and not (self.x == "code-from-of-compute-only" and not self.m.compute(s)))

    def denied(self, held, c):
        """A held set denies `write` on `c` itself."""
        return any(st["action"] in ("write", "any") and (c, False) in st["targets"]
                   for s in held for st in self.m.sets[s]["deny"])


def allow(m, s, action, x, conds=()):
    m.sets[s]["allow"].append({"action": action, "targets": [(x, False)], "conds": list(conds)})


def deny(m, s, action, x):
    m.sets[s]["deny"].append({"action": action, "targets": [(x, False)], "conds": []})


def decorate(rng, m):
    """`codeFrom` on some components, each entry any other one, so there are chains and cycles; then one
    corner that the draws rarely reach."""
    comps = sorted(m.components)
    sets = [s for s in sorted(m.sets) if not m.sets[s]["created_by"]]
    for c in comps:
        others = [x for x in comps if x != c]
        if others and rng.random() < 0.4:
            m.components[c]["code_from"] = rng.sample(others, rng.randint(1, min(2, len(others))))
    if len(comps) < 3 or len(sets) < 3:
        return "none"
    corner = rng.choice(["none", "chain", "cycle", "opened", "admits", "accounts", "wall-target", "wall-source",
                         "relay", "conditions", "key", "reopened"])
    a, b, c = rng.sample(comps, 3)
    s, t, u = rng.sample(sets, 3)
    comp = m.components
    run = lambda x, who: comp[x].update(type="container", compromisable=None, runs_as=[who])
    if corner == "chain":  # the source at the far end, and a component between that is no compute
        comp[a]["code_from"], comp[b]["code_from"], comp[b]["type"] = [b], [c], "s3"
        run(a, t)
        allow(m, s, "write", c)
        if rng.random() < 0.5:
            deny(m, s, "write", rng.choice([a, b, c]))
    elif corner == "cycle":
        comp[a]["code_from"], comp[b]["code_from"], comp[c]["code_from"] = [b], [c], [a]
        run(rng.choice([a, b, c]), t)
        allow(m, s, "write", rng.choice([a, b, c]))
    elif corner == "opened":  # a set on the way rewrites the source's policy
        comp[a]["code_from"], comp[b]["shareable"] = [b], True
        run(a, u)
        allow(m, s, "pass", t)
        allow(m, t, "grant", b)
        if rng.random() < 0.5:
            deny(m, t, "write", b)
    elif corner == "admits":
        comp[a]["code_from"] = [b]
        run(a, t)
        comp[b]["admits"] = [{"action": rng.choice(["write", "read", "any"]), "targets": [(rng.choice([s, t]), False)],
                              "conds": []}]
        if rng.random() < 0.5:
            allow(m, s, "write", b)
    elif corner == "accounts" and len(m.accounts) >= 2:  # a pattern reaches the source and not the compute
        x, y = rng.sample(sorted(m.accounts), 2)
        comp[a]["code_from"], comp[a]["account"], comp[b]["account"] = [b], y, x
        run(a, t)
        m.sets[s]["account"] = x
        # A policy is attached only to sets of its own account.
        m.sets[s]["policies"] = [p for p in m.sets[s].get("policies", []) if m.policies[p].get("account") in (None, x)]
        m.sets[s]["allow"].append({"action": "write", "targets": [("*", True)], "conds": []})
    elif corner in ("wall-target", "wall-source"):  # a guardrail on everyone denies one of the two
        comp[a]["code_from"] = [b]
        run(a, t)
        allow(m, s, "write", b)
        x = a if corner == "wall-target" else b
        m.guardrails["Fence"] = {"deny": [{"action": "write", "targets": [(x, False)], "conds": []}],
                                 "ceiling": None, "bounds": [("*", True)], "over": None, "account": None,
                                 "managed_from": None}
    elif corner == "relay":  # what one source gives writes the next one
        comp[c]["unlocks"] = [t]
        comp[a]["code_from"] = [b]
        run(a, u)
        allow(m, s, "read", c)
        allow(m, t, "write", b)
    elif corner == "conditions" and m.networks:  # two ways in, each under a condition
        nets = sorted(m.networks)
        comp[a]["code_from"], comp[b]["code_from"] = [b, c], []
        run(a, t)
        allow(m, s, "write", b, [("from", [rng.choice(nets)])])
        allow(m, s, "write", c, [("notFrom", [rng.choice(nets)])])
    elif corner == "reopened":  # who writes the source once its policy is rewritten is held before that
        comp[a]["code_from"], comp[b]["admits"] = [b], []
        run(a, t)
        allow(m, s, "write", b)
        allow(m, s, "pass", u)
        allow(m, u, "grant", b)
    elif corner == "key":  # the key of a source is no way to write it
        comp[a]["code_from"], comp[b]["encrypted_with"] = [b], [(c, True)]
        comp[c].pop("encrypted_with", None)
        run(a, t)
        allow(m, s, rng.choice(["read", "write", "delete"]), rng.choice([b, c]))
    return corner


def acyclic_keys(m):
    """The binary refuses a cycle of keys, which a planted corner may have closed."""
    keys = lambda c: [k for k, _ in m.components[c].get("encrypted_with") or []]

    def back(c, at, seen=()):
        return any(k == c or (k not in seen and back(c, k, seen + (k,))) for k in keys(at))
    return not any(back(c, c) for c in m.components)


def text(m):
    lines = []
    for line in D.text(m).splitlines():
        mm = re.match(r"^const (\w+): Component = ", line)
        sources = m.components[mm.group(1)].get("code_from") if mm else None
        if sources:
            line = f"{line[:-2]}, codeFrom: [{', '.join(sources)}] }}"
        lines.append(line)
    return "\n".join(lines) + "\n"


def expected(m, mutant=None):
    sem = Semantics(m, mutant)
    blocks = {}
    for s in m.sets:
        held, dmg, _ = sem.damage(sem.start(s) | {s}, m.positions(None))
        blocks[s] = {"holds": held, **dmg}
    return blocks, [(D.P.check_line(ch), sem.verdict(ch)) for ch in m.checks]


QUERY = re.compile(r"^; (.*): (sat|unsat)\n\(push 1\)\n", re.M)


def z3_agrees(z3, d):
    """The formula files of `d`, and how many answers in them Z3 does not give."""
    files = bad = 0
    for n in sorted(os.listdir(d)):
        path = os.path.join(d, n)
        t = open(path).read()
        want = [x.group(2) for x in QUERY.finditer(t)]
        r = subprocess.run([z3, "-smt2", path], capture_output=True, text=True)
        got = [x for x in r.stdout.split() if x in ("sat", "unsat", "unknown")]
        files += 1
        bad += want != got or len(want) != t.count("(check-sat)")
    return files, bad


def main():
    z3 = sys.argv[sys.argv.index("--smt2") + 1] if "--smt2" in sys.argv else None
    args = [a for a in sys.argv[1:] if not a.startswith("--") and a != z3]
    binary = os.path.abspath(args[0])
    count = int(args[1]) if len(args) > 1 else 400
    seed = int(args[2]) if len(args) > 2 else 4242
    rng = random.Random(seed)
    got, corners, decides, files, wrong, shown = Counter(), Counter(), Counter(), 0, 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(count):
            while True:
                m = D.P.random_model(rng, legacy=False)
                D.decorate(rng, m)
                D.plant_unlocks(rng, m)
                corner = decorate(rng, m)
                if acyclic_keys(m) and any(x.get("code_from") for x in m.components.values()):
                    break
            corners[corner] += 1
            path, d = os.path.join(tmp, f"{i}.infra"), os.path.join(tmp, "smt2")
            open(path, "w").write(text(m))
            r = subprocess.run([binary, "compromise", path] + (["--smt2", d] if z3 else []), capture_output=True, text=True)
            want = expected(m)
            if any("error[" in line for line in (r.stdout + r.stderr).splitlines()):
                verdict = "rejected"
            else:
                out = D.P.parse(r.stdout)
                code = 1 if any(v == "unmet" for _, v in want[1]) else 0
                verdict = "agrees" if (want[0], want[1], code) == (out[0], out[1], r.returncode) else "differs"
            got[verdict] += 1
            if verdict != "agrees" and shown < 2:
                shown += 1
                print(f"--- model {i} ({corner}): {verdict}\n{text(m)}want {want}\n{r.stderr}")
            if z3:
                n, bad = z3_agrees(z3, d)
                files, wrong = files + n, wrong + bad
                shutil.rmtree(d, ignore_errors=True)
            for mutant in MUTANTS:
                decides[mutant] += expected(m, mutant) != want
    print(f"oracle.py: {count} states (seed {seed}): {dict(got)}")
    print("corners: " + ", ".join(f"{k} {v}" for k, v in sorted(corners.items())))
    print("models a mutant changes: " + ", ".join(f"{k} {decides[k]}" for k in MUTANTS))
    if z3:
        print(f"formula files {files}, with an answer that Z3 does not give {wrong}")
    ok = got["agrees"] == count and all(decides[k] for k in MUTANTS) and not wrong and (not z3 or files > count)
    print(f"oracle.py: {'ok' if ok else 'FAIL'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
