"""How much `can` would decide of the tracked Terraform states (docs/permission-questions.md, Implemented (P52b)).

Imports each state and asks every set of a resource whether it can `read`, `write` and `delete` each component of a resource,
by the binary and by semantics.py, which have to agree. It asks three times: of the import as it is; with the guardrails of the organization and the
policies of functions settled by `noUnseenDenials` of every account, as a user may do who knows them; and with the policies that another
state attaches to a set settled as well. An `unmet` is no failing: nobody may do most things.

Run from the repository root: python3 prototype/permissions/language/share.py BINARY [STATE ...]
"""
import collections
import concurrent.futures as cf
import itertools
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import load as N  # noqa: E402

SETTLED = ("as imported", "guardrails and function policies settled", "attached policies settled too")


def settled(text, how):
    lines = text.splitlines()
    if how:  # Decision 12
        lines = [re.sub(r"(^const \w+: Account = \{)", r"\1 noUnseenDenials: true,", x) for x in lines]
    if how == 2:
        lines = [x for x in lines if not x.startswith("const UnreadAttachmentsOf")]
    return "\n".join(lines) + "\n"


def one(job):
    binary, text, how = job
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "m.infra")
        with open(path, "w") as f:
            f.write(settled(text, how))
        m = N.load(path)
        links = set(re.findall(r"^const (\w+): \w+ = \{.* between: \[", text, re.M))
        asks = [f'can({s}, "{deed}", {c})' for s in sorted(m.sets) if m.sets[s].get("terraform")
                for c in sorted(m.components) if m.components[c].get("terraform") and c not in links for deed in ("read", "write", "delete")]
        with open(path, "a") as f:
            f.write("\n".join(asks) + "\n")
        start = time.monotonic()
        said = dict(zip(asks, (v for v, _ in N.binary_can(binary, path)))) if asks else {}
        took = time.monotonic() - start
    lang, out = N.S.Language(m), collections.Counter()
    out["ms"] = round(1000 * took)
    sets = [s for s, d in m.sets.items() if d.get("terraform")]
    things = [c for c, d in m.components.items() if d.get("terraform") and c not in links]
    marks = lang.marks()
    worlds = [lang.world({i for i, side in marks if side == x}) for x in ("may", "deny")]
    for s, c in itertools.product(sets, things):
        for deed in ("read", "write", "delete"):
            check = {"kind": "can", "subject": s, "subject_is_pattern": False, "action": deed, "target": c, "target_is_pattern": False, "origin": None}
            # The rule of Language.can, with the worlds made once.
            if all(lang.able(v, check, True, set()) for w in worlds for v in lang.homes(w, check)):
                v = "met"
            elif any(lang.able(v, check, False, set()) for w in worlds for v in lang.homes(w, check, False)):
                v = "not decided"
            else:
                v = "unmet"
            out[v] += 1
            text = f'can({s}, "{deed}", {c})'
            if said[text] != v:
                raise AssertionError(f"{text}: the binary says {said[text]}, semantics.py {v}")
    return out


def main():
    binary, given = os.path.abspath(sys.argv[1]), sys.argv[2:]
    tracked = subprocess.run(["git", "ls-files", "*state*.json"], capture_output=True, text=True).stdout.split()
    texts = {}
    for path in given or tracked:
        r = subprocess.run([binary, "import", "terraform", path], capture_output=True, text=True)
        if r.returncode == 0 and re.search(r"^const \w+: PermissionSet = .*terraform", r.stdout, re.M):
            texts[path] = r.stdout
    jobs = [(p, h) for p in texts for h in range(3)]
    with cf.ProcessPoolExecutor(12) as ex:
        rows = dict(zip(jobs, ex.map(one, [(binary, texts[p], h) for p, h in jobs])))
    total = [sum((rows[p, h] for p in texts), collections.Counter()) for h in range(3)]
    for p in texts:
        print(p, *(f"{rows[p, h]['met']}/{rows[p, h]['met'] + rows[p, h]['not decided']}" for h in range(3)))
    for h, t in enumerate(total):
        ms = t.pop("ms")
        may = t["met"] + t["not decided"]
        print(f"{SETTLED[h]}: of {sum(t.values())} questions unmet {t['unmet']}; of the other {may}, met {t['met']} ({t['met'] / max(may, 1):.0%}); the binary took {ms} ms, reasons included")


if __name__ == "__main__":
    main()
