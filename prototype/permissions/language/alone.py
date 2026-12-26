"""A pattern against each of its subjects asked alone, by the binary only (docs/permission-questions.md,
Decision 6).

Run: python3 prototype/permissions/language/alone.py BINARY [count] [seed]

`oracle.py` takes the subjects of a pattern from semantics.py, so a rule that is wrong there is wrong
unseen. This asks every permission set and every component with a `runsAs`, and reads no rule for who is a
subject: `cannot("*", ...)` is `met` only when each of them is, but for a created set on its own and for who
is or runs as an excepted set. Whom the list leaves out runs as a set that is in it.
"""
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import semantics as S  # noqa: E402

O = S.module("p52_oracle", "oracle.py")


def one(args):
    binary, seed = args
    rng = random.Random(seed)
    m = O.base(rng)
    O.together(rng, m)
    m.firewalls, m.needs, m.scenarios = {}, {}, {}
    sets, comps = sorted(m.sets), sorted(m.components)
    created = [s for s in sets if m.sets[s]["created_by"]]
    for c in rng.sample(comps, min(2, len(comps))) if created else ():
        others = [s for s in sets if s not in created]
        m.components[c]["runs_as"] = [rng.choice(created)] + rng.sample(others, min(len(others), rng.randint(0, 1)))
    runs = {c: set(m.components[c]["runs_as"]) for c in comps if m.components[c]["runs_as"]}
    deed, target = rng.choice(S.DATA), rng.choice(comps)
    out = set(rng.sample(sets, rng.choice([0, 0, 1])))
    who = [s for s in sets if s not in created and s not in out] + [c for c in runs if not runs[c] & out]
    except_ = f".except({', '.join(out)})" if out else ""
    lines = [f'cannot("*", "{deed}", {target}){except_}'] + [f'cannot({x}, "{deed}", {target})' for x in who]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "m.infra")
        with open(path, "w") as f:
            f.write(O.text(S.Language(m).wide(), lines))
        r = subprocess.run([binary, "verify", path], capture_output=True, text=True)
    got = re.findall(r'^cannot\((.*?), "\w+", \w+\)[^:]*: (met|unmet)$', r.stdout, re.M)
    if len(got) != len(lines):
        raise AssertionError(f"model seed {seed}: {(r.stdout + r.stderr)[-600:]}")
    verdict = got[0][1]
    unmet = {x for x, v in got[1:] if v == "unmet"}
    listed = re.search(r"^  reached by (.*)$", r.stdout, re.M)
    listed = set(listed[1].split(", ")) if listed else set()
    ok = (verdict == "unmet") == bool(unmet) and listed <= unmet and all(runs.get(x, set()) & listed for x in unmet - listed)
    on_created = any(x in runs and runs[x] & set(created) for x in listed)
    return seed, ok, verdict, on_created, (lines[0], verdict, sorted(unmet), sorted(listed))


def main():
    binary = os.path.abspath(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 800
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 4242
    with ProcessPoolExecutor(4) as pool:
        found = list(pool.map(one, [(binary, seed * 100003 + i) for i in range(n)], chunksize=5))
    wrong = [f for f in found if not f[1]]
    for s, _, _, _, why in wrong[:5]:
        print(f"  FAIL model seed {s}: {why}")
    verdicts = Counter(f[2] for f in found)
    created = sum(f[3] for f in found)
    print(f"alone.py: {n} models (seed {seed}), {dict(verdicts)}, a component on a created set listed in {created}, differences {len(wrong)}")
    sys.exit(1 if wrong or len(verdicts) < 2 or not created else 0)


if __name__ == "__main__":
    main()
