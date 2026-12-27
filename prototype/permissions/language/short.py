"""Is the claim of an account the same as an `override` for each guardrail it settles (docs/permission-questions.md,
Decision 12)?

Run from the repository root: python3 prototype/permissions/language/short.py BINARY [--seeds N] [--first N]

Imports random states of sound.py, claims a random part of the accounts, and compares two variants of the import:

- A: `override AwsAccount... { noUnseenDenials: true }` for each account claimed;
- B: `override UnreadGuardrails { deny: [] }` and so on, for each guardrail that lies in them. Which ones that are is
  read from the labels here, and not from `unseenIn`, so that a wrong field of the import is seen.

Every `can` and `cannot` of a set of a resource on a component has the same verdict in both, and the same lines, in any order, but for
those that say whose word it takes; `drift` says the same, and `import --check` passes on
the generated file, which neither form touches. A verdict takes an account at its word
only where the import without the claim does not give it.
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import load as N  # noqa: E402
import sound as W  # noqa: E402

LABEL = re.compile(r"(?:service|resource) control policies of (\d{12}), not in the state|deny policies and access boundaries of (\S+) and what is above it, not in the state")


def run(binary, *args):
    r = subprocess.run([binary, *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def verdicts(binary, path):
    code, out = run(binary, "verify", path)
    assert "error[" not in out, out[:600]
    return code, N.answers(out)


def one(job):
    binary, cloud, seed = job
    rng = random.Random(seed)
    resources, _, sc = (W.aws if cloud == "aws" else W.gcp)(seed)
    if cloud == "aws":  # a policy that no state shows, in one account or the other
        for r in resources:
            if r["type"] == "aws_sqs_queue" and rng.random() < 0.3:
                r["values"].pop("policy", None)
    count, wrong = Counter(), []
    with tempfile.TemporaryDirectory(prefix="p52c-short") as d:
        at = lambda name: os.path.join(d, name)
        with open(at("state.json"), "w") as f:
            json.dump(W.state(resources), f)
        code, text = run(binary, "import", "terraform", at("state.json"), "-o", at("base.infra"))
        assert code == 0, text
        text = open(at("base.infra")).read()
        accounts = dict(re.findall(r'^const (\w+): Account = \{ label: "([^"]*)"', text, re.M))
        claimed = {a for a in accounts if rng.random() < 0.6}
        above = dict(re.findall(r"^const (\w+): Account = .*partOf: (\w+)", text, re.M))

        def said(a):  # of the account, or of what it is part of
            while a is not None and a not in claimed:
                a = above.get(a)
            return a is not None
        numbers = {accounts[a] for a in accounts if said(a)}
        each = []
        for name, label, rest in re.findall(r'^const (\w+): Guardrail = \{ label: "([^"]*)"(.*)$', text, re.M):
            mm = LABEL.fullmatch(label)
            if mm and (mm[1] or mm[2]) in numbers:
                each.append(name)
            elif label == "resource policies that the state does not show":
                homes = {dict(re.findall(r"^const (\w+): \w+ = \{.* account: (\w+)", text, re.M)).get(c)
                         for c in re.findall(r"\b([A-Z]\w+)\b(?=[,)])", rest.split(", bounds")[0])}
                if all(map(said, homes)):
                    each.append(name)
        sets = re.findall(r"^const (\w+): PermissionSet = .*terraform", text, re.M)
        comps = re.findall(r"^const (\w+): Component = .*account.*terraform", text, re.M)
        asks = [f'{kind}({s}, "{deed}", {c})' for s in sets for c in comps for deed in ("read", "write", "delete") for kind in ("can", "cannot")]
        if not asks:
            return Counter(), []
        body = "\n".join(asks) + "\n"
        for name, over in (("a", [f"{a} {{ noUnseenDenials: true }}" for a in sorted(claimed)]), ("b", [f"{g} {{ deny: [] }}" for g in each]), ("0", [])):
            with open(at(name + ".infra"), "w") as f:
                f.write('extends "./base.infra"\n' + "".join(f"override {x}\n" for x in over) + body)
        (code_a, a), (code_b, b), (_, plain) = (verdicts(binary, at(x + ".infra")) for x in "ab0")
        says = lambda x: x.strip().startswith("takes ") and "noUnseenDenials" in x
        takes = lambda why: any(map(says, why))
        for ask in asks:
            va, vb, v0 = a[ask], b[ask], plain[ask]
            count[f"{cloud}: {va[0]}"] += ask.startswith("can(")
            count[f"{cloud}: settled by the claim"] += va[0] != v0[0]
            count[f"{cloud}: takes an account at its word"] += takes(va[2])
            same = va[0] == vb[0] and sorted(x for x in va[2] if not says(x)) == sorted(vb[2])
            if not same or (takes(va[2]) and va[0] == "met") != (va[0] == "met" and v0[0] != "met"):
                wrong.append((seed, ask, va, vb, v0[0]))
        if code_a != code_b:
            wrong.append((seed, "exit code", code_a, code_b))
        drifts = [run(binary, "drift", at(x + ".infra"), at("state.json")) for x in "ab"]
        # The claim has a warning of its own, where it settles nothing.
        clean = [(c, re.sub(r".*warning\[VacuousClaim\].*\n", "", o.replace("/b.infra", "/a.infra"))) for c, o in drifts]
        checks = run(binary, "import", "terraform", at("state.json"), "-o", at("base.infra"), "--check")
        if clean[0] != clean[1] or checks[0] != 0:
            wrong.append((seed, "drift or --check", clean, checks))
        count[f"{cloud}: drift exits {drifts[0][0]}"] += 1
        count[f"{cloud}: guardrails settled"] += len(each)
        count[f"{cloud}: said of an account above"] += any(a not in claimed and said(a) for a in accounts)
        count[f"{cloud}: of more than one account"] += len(accounts) > 1 and 0 < len(claimed) < len(accounts)
    return count, wrong


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--seeds", type=int, default=600)
    ap.add_argument("--first", type=int, default=0)
    a = ap.parse_args()
    binary, count, wrong = os.path.abspath(a.binary), Counter(), []
    jobs = [(binary, cloud, a.first + i) for i in range(a.seeds) for cloud in ("aws", "gcp")]
    with ProcessPoolExecutor(12) as ex:
        for c, w in ex.map(one, jobs, chunksize=4):
            count += c
            wrong += w
    for k in sorted(count):
        print(f"  {k}: {count[k]}")
    for w in wrong[:4]:
        print(f"  FAIL {w}")
    print(f"short.py: {len(jobs)} states, differences {len(wrong)}")
    sys.exit(1 if wrong or not count["aws: settled by the claim"] or not count["gcp: settled by the claim"] else 0)


if __name__ == "__main__":
    main()
