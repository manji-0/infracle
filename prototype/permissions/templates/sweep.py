#!/usr/bin/env python3
"""Which tracked states the new rows of docs/managed-templates.md (Decisions 11 to 13) reach.

usage: python3 sweep.py

For every Terraform state in the repository (*.json with `values` or `resources`, not under an
untracked out/ directory), lists
each GCP role granted that holds one of the six new permissions (data/gcp-predefined-roles.tsv), and
each AWS Allow (inline, or an attached managed policy of data/aws-managed-policies.tsv) whose
Action or NotAction matches one of the thirteen new actions. A hit is not a change of output: the
memo's Pinned outputs say which hits change a set.
"""
import fnmatch
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
roles = {}
for line in open(HERE + "/data/gcp-predefined-roles.tsv"):
    if line.startswith("#"):
        continue
    f = line.rstrip("\n").split("\t")
    roles[f[0]] = set(f[4].split())
mp = {}
for line in open(HERE + "/../../../crates/infracle-core/src/terraform/aws_managed_policies.tsv"):
    if line.startswith("#"):
        continue
    f = line.rstrip("\n").split("\t")
    mp[f[0]] = json.loads(f[5])
NEW_GCP = ["iam.roles.update", "iam.roles.undelete", "cloudbuild.builds.create",
           "deploymentmanager.deployments.create", "deploymentmanager.deployments.update", "cloudsql.instances.login"]
NEW_AWS = ["ssm:CreateAssociation", "ssm:UpdateAssociation", "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
           "rds:RestoreDBInstanceFromDBSnapshot", "rds:RestoreDBInstanceToPointInTime",
           "rds:RestoreDBClusterFromSnapshot", "rds:RestoreDBClusterToPointInTime",
           "rds:ModifyDBSnapshotAttribute", "rds:ModifyDBClusterSnapshotAttribute", "rds:CopyDBSnapshot",
           "rds-data:ExecuteStatement", "ec2:CreateSnapshot", "ec2:ModifySnapshotAttribute"]


def walk(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v)


def actions_of(doc):
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except Exception:
            return []
    out = []
    for st in walk(doc):
        if "Effect" in st and st.get("Effect") == "Allow":
            for k in ("Action", "NotAction"):
                a = st.get(k)
                if a is None:
                    continue
                for x in ([a] if isinstance(a, str) else a):
                    out.append((k, x))
    return out


def hits_aws(acts):
    h = set()
    for k, pat in acts:
        for n in NEW_AWS:
            m = fnmatch.fnmatchcase(n.lower(), pat.lower())
            if (k == "Action" and m) or (k == "NotAction" and not m):
                h.add(n)
    return h


files = sorted(set(glob.glob(REPO + "/**/*.json", recursive=True)))
files = [f for f in files if "/target/" not in f and "/node_modules/" not in f and "/templates/" not in f and "/out/" not in f]
for f in files:
    try:
        s = json.load(open(f))
    except Exception:
        continue
    if not isinstance(s, dict) or not ("values" in s or "resources" in s):
        continue
    found = []
    for o in walk(s):
        role = o.get("role") if isinstance(o.get("role"), str) else None
        if role and role.startswith(("roles/", "projects/", "organizations/")):
            hold = [p for p in NEW_GCP if p in roles.get(role, set())]
            if hold:
                found.append(f"gcp {role}: {','.join(hold)}")
        for key in ("policy", "inline_policy", "assume_role_policy"):
            v = o.get(key)
            if isinstance(v, (str, list, dict)):
                docs = v if isinstance(v, list) else [v]
                for d in docs:
                    d2 = d.get("policy") if isinstance(d, dict) and "policy" in d else d
                    h = hits_aws(actions_of(d2))
                    if h:
                        found.append(f"aws {key}: {','.join(sorted(h))}")
        arn = o.get("policy_arn")
        if isinstance(arn, str) and arn in mp:
            h = hits_aws(actions_of(mp[arn]))
            if h:
                found.append(f"aws managed {arn.rsplit('/', 1)[1]}: {','.join(sorted(h))}")
        for a in (o.get("managed_policy_arns") or []) if isinstance(o.get("managed_policy_arns"), list) else []:
            if a in mp:
                h = hits_aws(actions_of(mp[a]))
                if h:
                    found.append(f"aws managed {a.rsplit('/', 1)[1]}: {','.join(sorted(h))}")
    if found:
        print(os.path.relpath(f, REPO))
        for x in sorted(set(found)):
            print("   ", x[:220])
