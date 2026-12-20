#!/usr/bin/env python3
"""Table-driven AWS probes: build a Terraform-state JSON from the P45 fixture's non-IAM
resources plus the IAM of one case, import it, append `cannot` checks, run `verify`.

usage: awslab.py [case-substring]     (writes out/aws-<case>.{json,infra,probe.infra})
"""
import copy, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
B = os.environ.get("INFRACLE", os.path.join(REPO, "target/release/infracle"))
ACCT = "111111111111"
FIX = json.load(open(os.path.join(REPO, "prototype/terraform/patterns/aws-iam-escalation/state.json")))
BASE = [r for r in FIX["values"]["root_module"]["resources"]
        if not r["type"].startswith("aws_iam_") and r["type"] != "aws_lambda_event_source_mapping"]
VPC = "vpc-00000000000000004"
INSTANCE = f"arn:aws:ec2:ap-northeast-1:{ACCT}:instance/i-00000000000000001"
FN = f"arn:aws:lambda:ap-northeast-1:{ACCT}:function:worker"
DB = f"arn:aws:rds:ap-northeast-1:{ACCT}:db:orders"
QUEUE = f"arn:aws:sqs:ap-northeast-1:{ACCT}:jobs"


def res(type_, tfname, **values):
    return {"address": f"{type_}.{tfname}", "mode": "managed", "type": type_, "name": tfname,
            "provider_name": "registry.terraform.io/hashicorp/aws", "schema_version": 0,
            "sensitive_values": {}, "values": values}


def doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def allow(action, resource="*", **kw):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **kw}


def deny(action, resource="*", **kw):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **kw}


def trust(principal, **kw):
    return doc({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **kw})


SVC_EC2 = {"Service": "ec2.amazonaws.com"}
SVC_LAMBDA = {"Service": "lambda.amazonaws.com"}
ROOT = {"AWS": f"arn:aws:iam::{ACCT}:root"}


def rarn(name):
    return f"arn:aws:iam::{ACCT}:role/{name}"


def uarn(name):
    return f"arn:aws:iam::{ACCT}:user/{name}"


def role(name, trust_doc, *statements, managed=(), **extra):
    out = [res("aws_iam_role", name, arn=rarn(name), id=name, name=name,
               assume_role_policy=trust_doc, **extra)]
    if statements:
        out.append(res("aws_iam_role_policy", name, id=name + "-p", name=name, role=name,
                       policy=doc(*statements)))
    for i, arn in enumerate(managed):
        out.append(res("aws_iam_role_policy_attachment", f"{name}_{i}", id=f"{name}-{i}",
                       policy_arn=arn, role=name))
    return out


def user(name, *statements, managed=()):
    out = [res("aws_iam_user", name, arn=uarn(name), id=name, name=name)]
    if statements:
        out.append(res("aws_iam_user_policy", name, id=name + "-p", name=name, user=name,
                       policy=doc(*statements)))
    for i, arn in enumerate(managed):
        out.append(res("aws_iam_user_policy_attachment", f"{name}_{i}", id=f"{name}-{i}",
                       policy_arn=arn, user=name))
    return out


ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
PROFILE = res("aws_iam_instance_profile", "app", arn=f"arn:aws:iam::{ACCT}:instance-profile/app",
              id="app", name="app", role="app")


def standard(*atk_statements, admin_trust=None, extra=(), atk_kind="role"):
    """The common scene: `atk` (the stolen credential), `admin` (AdministratorAccess, trusted
    by EC2 only unless given), `app` (instance profile of the instance, no rights), `worker`
    (the Lambda function's role, no rights)."""
    rs = []
    if atk_kind == "role":
        rs += role("atk", trust(SVC_EC2), *atk_statements)
    else:
        rs += user("atk", *atk_statements)
    rs += role("admin", admin_trust or trust(SVC_EC2), managed=[ADMIN_POLICY])
    rs += role("app", trust(SVC_EC2))
    rs += role("worker", trust(SVC_LAMBDA))
    rs.append(PROFILE)
    rs += list(extra)
    return rs


def run(name, resources, checks, base=BASE, show=False):
    """checks: list of (cannot-line, real-world verdict 'unmet'/'met', remark)."""
    os.makedirs(os.path.join(HERE, "out"), exist_ok=True)
    state = {"format_version": "1.0", "terraform_version": "1.9.0",
             "values": {"root_module": {"resources": copy.deepcopy(list(base)) + resources}}}
    sp = os.path.join(HERE, "out", f"aws-{name}.json")
    json.dump(state, open(sp, "w"), indent=1)
    gen = subprocess.run([B, "import", "terraform", sp], capture_output=True, text=True)
    gp = os.path.join(HERE, "out", f"aws-{name}.infra")
    open(gp, "w").write(gen.stdout)
    if gen.returncode != 0:
        print(f"!! {name}: import failed: {gen.stderr.strip()[:300]}")
        return []
    pp = os.path.join(HERE, "out", f"aws-{name}.probe.infra")
    with open(pp, "w") as f:
        f.write(f'extends "./aws-{name}.infra"\n')
        for c, _, _ in checks:
            f.write(c + "\n")
    v = subprocess.run([B, "verify", pp], capture_output=True, text=True)
    lines = [l for l in (v.stdout + v.stderr).splitlines()]
    verdicts = [l for l in lines if l.startswith("cannot(")]
    errs = [l for l in lines if "error" in l.lower() or "Unknown" in l]
    rows = []
    print(f"=== {name}")
    if show:
        for l in gen.stdout.splitlines():
            if "PermissionSet" in l or "runsAs" in l or (l.startswith("// note") and "iam" in l.lower()):
                print("   " + l)
    for e in errs:
        print("   !! " + e)
    for (c, real, remark), got in zip(checks, verdicts):
        tool = got.rsplit(": ", 1)[1]
        kind = "ok" if tool == real else ("OPTIMISTIC" if tool == "met" else "pessimistic")
        rows.append((name, c, real, tool, kind, remark))
        print(f"   {kind:11} real={real:5} tool={tool:5} {c}   # {remark}")
    if len(verdicts) != len(checks):
        print(f"   !! {len(verdicts)} verdicts for {len(checks)} checks")
    return rows


HOLD_ADMIN = 'cannot(IamRoleAtk, "hold", IamRoleAdmin)'
