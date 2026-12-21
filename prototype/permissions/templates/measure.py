#!/usr/bin/env python3
"""Measures what the generated AWS managed-policy table changes in the tracked states
(docs/managed-templates.md, Pinned outputs). Not a check: it shows the classes of change.

For each state, every managed policy ARN that an attachment names, that today's 14-document table
does not hold and that data/aws-managed-policies.tsv does, is added to the state as an
`aws_iam_policy` whose `arn` is that ARN and whose `policy` is the generated document. The import
reads such a resource as a customer policy, whole, with the same statement reader it uses for the
managed table, so its permission sets read the documents as the generated table would. Names of
`Policy` declarations and the notes differ from what the implementation would write; the deeds do
not. The script prints, per state, the ARNs substituted and a diff of the `PermissionSet` and
`Policy` lines, and of the `holds:` lines and verdicts of `compromise` when a probe file is given.

usage: measure.py [path/to/infracle]
"""
import copy
import difflib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
B = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(REPO, "target/release/infracle")
OUT = os.path.join(HERE, "out")
os.makedirs(OUT, exist_ok=True)

TODAY = set(re.findall(r'"(arn:aws:iam::aws:policy/[^"]+)",\s*"v\d+"',
                       open(os.path.join(REPO, "crates/infracle-core/src/terraform/iam.rs")).read()))
TABLE = {}
for line in open(os.path.join(HERE, "../../../crates/infracle-core/src/terraform/aws_managed_policies.tsv"), encoding="utf-8"):
    if line.startswith("#"):
        continue
    arn, version, edited, type_, sha, doc = line.rstrip("\n").split("\t")
    TABLE[arn] = doc

STATES = [
    ("prototype/terraform/patterns/aws-iam-escalation/state.json", "prototype/terraform/patterns/p45-checks/aws.probe.infra"),
    ("prototype/terraform/patterns/aws-eks/state.json", None),
    ("prototype/distributed/loki-aws/state.json", None),
    ("prototype/terraform/qsecure.tfstate.json", None),
    ("prototype/terraform/patterns/aws-serverless/state.json", None),
]


def resources(state):
    def walk(module):
        yield from module.get("resources", [])
        for child in module.get("child_modules", []):
            yield from walk(child)
    if "values" in state:
        return list(walk(state["values"]["root_module"]))
    out = []
    for r in state.get("resources", []):
        for inst in r.get("instances", []):
            out.append({"type": r["type"], "values": inst.get("attributes", {})})
    return out


def attached(state):
    arns = set()
    for r in resources(state):
        v = r.get("values") or {}
        if r["type"].endswith("_policy_attachment") and isinstance(v.get("policy_arn"), str):
            arns.add(v["policy_arn"])
        for a in v.get("managed_policy_arns") or []:
            arns.add(a)
    return arns


def substitute(state, arns):
    s = copy.deepcopy(state)
    for i, arn in enumerate(sorted(arns)):
        name = arn.rsplit("/", 1)[-1]
        res = {"address": f"aws_iam_policy.p48_{i}", "mode": "managed", "type": "aws_iam_policy",
               "name": f"p48_{i}", "provider_name": "registry.terraform.io/hashicorp/aws",
               "schema_version": 0, "sensitive_values": {},
               "values": {"arn": arn, "id": arn, "name": name, "path": "/", "policy": TABLE[arn]}}
        if "values" in s:
            s["values"]["root_module"].setdefault("resources", []).append(res)
        else:
            s["resources"].append({"mode": "managed", "type": "aws_iam_policy", "name": f"p48_{i}",
                                   "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
                                   "instances": [{"schema_version": 0, "attributes": res["values"]}]})
    return s


def run(*args):
    return subprocess.run([B, *args], capture_output=True, text=True).stdout


def lines(infra):
    return [l for l in infra.splitlines() if re.match(r"^const \w+: (PermissionSet|Policy) = ", l)
            or l.startswith("// note:")]


for path, probe in STATES:
    full = os.path.join(REPO, path)
    state = json.load(open(full))
    arns = {a for a in attached(state) if a not in TODAY and a in TABLE}
    unknown = {a for a in attached(state) if a not in TODAY and a not in TABLE}
    print(f"=== {path}\n  substituted: {sorted(arns) or 'none'}\n  in neither table: {sorted(unknown) or 'none'}")
    if not arns:
        continue
    tag = os.path.basename(os.path.dirname(full)) if path.endswith("state.json") else os.path.basename(full)
    after_state = os.path.join(OUT, f"{tag}.p48.json")
    json.dump(substitute(state, arns), open(after_state, "w"))
    before, after = run("import", "terraform", full), run("import", "terraform", after_state)
    open(os.path.join(OUT, f"{tag}.before.infra"), "w").write(before)
    open(os.path.join(OUT, f"{tag}.after.infra"), "w").write(after)
    for d in difflib.unified_diff(lines(before), lines(after), "today", "generated table", n=0, lineterm=""):
        print("  " + d[:400])
    if probe:
        body = open(os.path.join(REPO, probe)).read().split("\n", 1)[1]
        for when, gen in (("before", before), ("after", after)):
            p = os.path.join(OUT, f"{tag}.{when}.probe.infra")
            open(p, "w").write(gen + "\n" + body)
        vb = [l for l in run("verify", os.path.join(OUT, f"{tag}.before.probe.infra")).splitlines() if l.startswith("cannot(")]
        va = [l for l in run("verify", os.path.join(OUT, f"{tag}.after.probe.infra")).splitlines() if l.startswith("cannot(")]
        for d in difflib.unified_diff(vb, va, "verdicts today", "verdicts with the generated table", n=0, lineterm=""):
            print("  " + d)
