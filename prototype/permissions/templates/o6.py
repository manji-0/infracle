#!/usr/bin/env python3
"""The O6 inventory (docs/managed-templates.md, O6): every row of the action table, its tag today
and after, and whether its action exists.

usage: python3 -I o6.py SREF_DIR

SREF_DIR holds the service reference JSON of each AWS service the rows name, as
https://servicereference.us-east-1.amazonaws.com/v1/<service>/<service>.json serves it, saved as
<service>.json. The GCP permissions are looked up in data/gcp-predefined-roles.tsv.

Reads the rows from the crate's sources (iam_actions.rs, iam_gcp.rs, and the role projection
gcp_predefined_roles.tsv, which replaced gcp_roles.rs's HOLDERS in P48), the tags after P48 from
the memo's AWS rows table (a bold **page** in the last column moves a row to page; a row whose last
column starts with "inference" is an inference after) and, for the rows P48 adds, from Decision
11's table (a tag that is exactly "page" is page; any other, a chain with an inferred step, is an
inference, Decision 10); for the rows of P50, from the tag column of
../datastores/data/rows.tsv, and for those of P51 from ../compute/data/rows.tsv, both of which the
crate must carry as they are, and prints:
  - each AWS row: action, deed, target, tag today, tag after, exists, resource types;
  - each GCP permission of the rows and of gcp_roles.rs, and whether the data lists it;
  - the new rows of Decisions 11 and 12 and whether they exist;
  - the counts the memo states.
Exits 1 if an action or permission does not exist, if a row of the crate is missing from both, or if a
row of P50 has another tag in the crate.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
SRC = os.path.join(REPO, "crates/infracle-core/src/terraform")
MEMO = os.path.join(REPO, "docs/managed-templates.md")
P50_ROWS = os.path.join(HERE, "../datastores/data/rows.tsv")
P51_ROWS = os.path.join(HERE, "../compute/data/rows.tsv")
ROLES = os.path.join(HERE, "data/gcp-predefined-roles.tsv")

NEW_AWS = ["ssm:CreateAssociation", "ssm:UpdateAssociation", "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
           "rds:RestoreDBInstanceFromDBSnapshot", "rds:RestoreDBInstanceToPointInTime",
           "rds:RestoreDBClusterFromSnapshot", "rds:RestoreDBClusterToPointInTime",
           "rds:ModifyDBSnapshotAttribute", "rds:ModifyDBClusterSnapshotAttribute", "rds:CopyDBSnapshot",
           "rds-data:ExecuteStatement", "ec2:CreateSnapshot", "ec2:ModifySnapshotAttribute"]
NEW_NOTHING = ["ssm:StartAutomationExecution"]
NEW_GCP = ["iam.roles.update", "iam.roles.undelete", "cloudbuild.builds.create",
           "deploymentmanager.deployments.create", "deploymentmanager.deployments.update",
           "cloudsql.instances.login"]


def aws_rows():
    src = open(os.path.join(SRC, "iam_actions.rs")).read()
    body = src[src.index("pub(super) const ROWS"):src.index("pub(super) const NOTHING")]
    body = re.sub(r"//[^\n]*", "", body)
    rows = []
    for m in re.finditer(r'row\(\s*"([^"]+)",\s*(\w+),\s*(\w+),\s*(\w+),?\s*\)', body):
        rows.append((m.group(1), m.group(2), m.group(3), m.group(4), "row"))
    for m in re.finditer(r'indirect\(\s*"([^"]+)",\s*(\w+),\s*(\w+),?\s*\)', body):
        rows.append((m.group(1), m.group(2), m.group(3), "Inference", "indirect"))
    for m in re.finditer(r'Row \{\s*action: "([^"]+)",\s*deed: (\w+),\s*target: (\w+),\s*source: (\w+),\s*reading: Reading::(\w+)', body):
        rows.append((m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)))
    nothing = re.findall(r'"([^"]+)"', src[src.index("pub(super) const NOTHING"):src.index("pub(super) fn cluster_only")])
    return rows, [n for n in nothing if ":" in n]


def gcp_perms():
    src = open(os.path.join(SRC, "iam_gcp.rs")).read()
    rows_src = src[src.index("const ROWS"):src.index("fn rows()") + 400]
    rows = set(re.findall(r'"([a-z]+\.[A-Za-z]+\.[A-Za-z]+)"', rows_src))
    rows.add(re.search(r'const CREATE: &str = "([^"]+)"', src).group(1))
    holders = {}
    projection = open(os.path.join(SRC, "gcp_predefined_roles.tsv")).read().splitlines()
    read = next(l for l in projection if l.startswith("# Permissions read: ")).split(": ", 1)[1].split()
    for p in read:
        holders[p] = set()
    for line in projection:
        if line.startswith("#"):
            continue
        role, _, _, held = line.split("\t")
        for p in held.split():
            holders[p].add(role)
    return rows, holders


def memo_aws_tags():
    """action -> tag after, from the memo's AWS rows table (one table row may hold several actions)."""
    memo = open(MEMO).read()
    sec = memo[memo.index("### AWS rows"):memo.index("### GCP rows")]
    tags = {}
    new = memo[memo.index("### Decision 11: new AWS rows"):memo.index("**The restore rows.**")]
    for line in new.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if cells[1].startswith("nothing"):
            continue
        tag = "Page" if cells[2] == "page" else "Inference"
        service = None
        for tok in re.findall(r"`([^`]+)`", cells[0]):
            for part in re.split(r",\s*", tok):
                if ":" in part:
                    service = part.split(":")[0]
                    tags.setdefault(part, set()).add(("new", tag))
                elif service:
                    tags.setdefault(f"{service}:{part}", set()).add(("new", tag))
    for line in sec.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        after = cells[-1]
        tag = "Page" if after.startswith("**page**") or after.startswith("page") else "Inference"
        before = cells[-2]
        first = cells[0]
        service = re.match(r"`([a-z0-9-]+):", first)
        acts = []
        for tok in re.findall(r"`([^`]+)`", first.split("→")[0]):
            for part in re.split(r",\s*", tok):
                part = part.strip()
                if ":" in part:
                    service = part.split(":")[0]
                    acts += expand(part)
                elif service and re.match(r"^[A-Z][A-Za-z/]+$", part):
                    acts += expand(f"{service if isinstance(service, str) else service.group(1)}:{part}")
        for a in acts:
            tags.setdefault(a, set()).add((before, tag))
    return tags


def p50_aws_tags():
    """action -> its tags in P50's rows table."""
    tags = {}
    for line in open(P50_ROWS):
        if line.strip() and not line.startswith("#"):
            f = line.rstrip("\n").split("\t")
            tags.setdefault(f[0], set()).add(f[4].capitalize())
    return tags


def expand(action):
    """iam:Put/DeleteUserPermissionsBoundary -> both."""
    m = re.match(r"^([a-z0-9-]+):(\w+)/(\w+?)(User\w+|Role\w+|Group\w+)$", action)
    if m:
        return [f"{m.group(1)}:{m.group(2)}{m.group(4)}", f"{m.group(1)}:{m.group(3)}{m.group(4)}"]
    return [action]


def sref(dirpath, action):
    service, name = action.split(":")
    p = os.path.join(dirpath, f"{service}.json")
    if not os.path.exists(p):
        return None
    for a in json.load(open(p)).get("Actions", []):
        if a["Name"].lower() == name.lower():
            return sorted(r["Name"] for r in a.get("Resources", []))
    return False


def p51_aws_tags():
    """action -> its tags in P51's rows table, for the kinds the import declares."""
    tags = {}
    for line in open(P51_ROWS):
        if line.strip() and not line.startswith("#"):
            f = line.rstrip("\n").split("\t")
            if f[2] in ("instance", "function"):
                tags.setdefault(f[0], set()).add(f[4].capitalize())
    return tags


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sdir = sys.argv[1]
    bad = 0
    rows, nothing = aws_rows()
    tags, p50 = memo_aws_tags(), {**p50_aws_tags(), **p51_aws_tags()}
    print(f"AWS rows in iam_actions.rs: {len(rows)} ({len({r[0] for r in rows})} actions); known nothing: {', '.join(nothing)}")
    moved_up = moved_down = 0
    for action, deed, target, src, reading in rows:
        t = tags.get(action)
        if t:
            after = sorted({x[1] for x in t})[0]
        elif action in p50:
            after = src if src in p50[action] else sorted(p50[action])[0]
            bad += after != src
        else:
            after = "MISSING"
            bad += 1
        res = sref(sdir, action)
        exists = "permission only" if res is False and reading in ("PassRole", "DbUser") else (
            "no file" if res is None else ("NO" if res is False else "yes"))
        if exists in ("NO", "no file"):
            bad += exists == "NO"
        up = src == "Inference" and after == "Page"
        down = src == "Page" and after == "Inference"
        moved_up += up
        moved_down += down
        print(f"  {action:45} {deed:7} {target:14} {src:9} -> {after:9} {'UP  ' if up else 'DOWN' if down else '    '} exists {exists:15} {','.join(res or [])}")
    print(f"AWS rows moving inference -> page: {moved_up}; page -> inference: {moved_down}")
    print("New AWS rows (Decision 11):")
    for a in NEW_AWS + NEW_NOTHING:
        res = sref(sdir, a)
        ok = res not in (None, False)
        bad += not ok
        print(f"  {a:55} exists {'yes' if ok else 'NO'} {','.join(res or [])}")
    print(f"  {len(NEW_AWS)} new actions with deeds, {len(NEW_NOTHING)} known to give nothing")
    gperms, holders = gcp_perms()
    roles = {}
    for line in open(ROLES):
        if line.startswith("#"):
            continue
        f = line.rstrip("\n").split("\t")
        roles[f[0]] = set(f[4].split())
    every = set().union(*roles.values())
    print(f"GCP permissions of the rows (iam_gcp.rs ROWS and CREATE): {len(gperms)}; projected holder lists (gcp_predefined_roles.tsv): {len(holders)}")
    for p in sorted(gperms | set(holders)):
        gen = {r for r, ps in roles.items() if p in ps}
        same = holders.get(p) == gen
        bad += p not in every or (p in holders and not same)
        print(f"  {p:45} in rows {'yes' if p in gperms else 'no ':3} in HOLDERS {'yes' if p in holders else 'no ':3} "
              f"listed {'yes' if p in every else 'NO'} holders equal {'yes' if same else 'NO'}")
    print("New GCP rows (Decision 12, 13):")
    for p in NEW_GCP:
        n = sum(p in ps for ps in roles.values())
        bad += not n
        print(f"  {p:45} held by {n} roles")
    print(f"o6.py: problems {bad}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
