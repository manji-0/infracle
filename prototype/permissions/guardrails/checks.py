#!/usr/bin/env python3
"""Guardrail-import checks (docs/guardrail-import.md, Checks), written before the implementation.

Each case is a Terraform state built with the audit labs (../audit/awslab.py, gcplab.py) plus the
guardrail resources of the case: SCPs and RCPs with their attachments and the organization's
structure, permissions boundaries, GCP deny policies. The case is imported with the binary under
test, its `cannot` lines are appended, and `verify` runs. A check with no verdict (the import or
the probe failed) counts as a failure.

usage: checks.py [--today | --selfcheck] [path/to/infracle]
  default      asserts the verdicts after the guardrail import
  --today      asserts the verdicts of the binary before it (b816efc): every flip must still show
               the old verdict, so the script itself is checked
  --selfcheck  does not run the binary's solver. For each case it takes the binary's import,
               replaces or adds the declarations of expected/<case>.infra (the Account, Guardrail
               and set declarations the import must write, derived by hand from the memo), and
               computes the verdicts with the P47 oracle's loader (../p47/load.py). It then does the
               same with expected/<case>.wrong.infra where one exists: a wrong import (a rule the
               memo rejects) must change the verdict of the check it names, which shows the control
               has teeth even though today's binary passes it vacuously.

The drift check imports a case, edits the state, and runs `drift`: after the import, the edited
SCP must be reported by its address; today nothing names it.
"""
import copy
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(HERE, "..", "audit")
P47 = os.path.join(HERE, "..", "p47")
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
TODAY = "--today" in sys.argv
SELF = "--selfcheck" in sys.argv
B = os.path.abspath(args[0]) if args else os.path.join(REPO, "target/release/infracle")
os.environ["INFRACLE"] = B
sys.path.insert(0, AUDIT)
sys.path.insert(0, P47)
import awslab as A  # noqa: E402
import gcplab as G  # noqa: E402

OUT = os.path.join(HERE, "out")
EXP = os.path.join(HERE, "expected")
os.makedirs(OUT, exist_ok=True)

# ---- the organization -----------------------------------------------------------------------------
# The workload account is A.ACCT (111111111111). The management account is 999999999999 unless a case
# says otherwise; 222222222222 is another member. OU "prod" holds 111111111111, OU "dev" holds
# 222222222222, both directly under the root.
MGMT, OTHER, ORG_ID, ROOT = "999999999999", "222222222222", "o-exampleorg", "r-ex12"
OU_PROD, OU_DEV = "ou-ex12-prod0001", "ou-ex12-dev00001"


def org_res(type_, tfname, **values):
    r = A.res(type_, tfname, **values)
    return r


def data_res(type_, tfname, **values):
    r = A.res(type_, tfname, **values)
    r["address"], r["mode"] = f"data.{type_}.{tfname}", "data"
    return r


def acct(i, name):
    return {"arn": f"arn:aws:organizations::{MGMT}:account/{ORG_ID}/{i}", "email": f"{name}@example.com",
            "id": i, "name": name, "status": "ACTIVE", "state": "ACTIVE"}


def organization(master=MGMT):
    accts = [acct(MGMT, "mgmt"), acct(A.ACCT, "prod"), acct(OTHER, "dev")]
    return org_res("aws_organizations_organization", "org", id=ORG_ID,
                   arn=f"arn:aws:organizations::{master}:organization/{ORG_ID}",
                   master_account_id=master, master_account_arn=f"arn:aws:organizations::{master}:account/{ORG_ID}/{master}",
                   accounts=accts, non_master_accounts=[a for a in accts if a["id"] != master],
                   roots=[{"id": ROOT, "arn": f"arn:aws:organizations::{master}:root/{ORG_ID}/{ROOT}", "name": "Root",
                           "policy_types": [{"type": "SERVICE_CONTROL_POLICY", "status": "ENABLED"},
                                            {"type": "RESOURCE_CONTROL_POLICY", "status": "ENABLED"}]}],
                   enabled_policy_types=["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"], feature_set="ALL")


def structure(master=MGMT):
    """The organization, the two OUs and the two member accounts, with their parents."""
    return [organization(master),
            org_res("aws_organizations_organizational_unit", "prod", id=OU_PROD, name="prod", parent_id=ROOT,
                    arn=f"arn:aws:organizations::{master}:ou/{ORG_ID}/{OU_PROD}", accounts=[acct(A.ACCT, "prod")]),
            org_res("aws_organizations_organizational_unit", "dev", id=OU_DEV, name="dev", parent_id=ROOT,
                    arn=f"arn:aws:organizations::{master}:ou/{ORG_ID}/{OU_DEV}", accounts=[acct(OTHER, "dev")]),
            org_res("aws_organizations_account", "prod", id=A.ACCT, name="prod", email="prod@example.com", parent_id=OU_PROD,
                    arn=f"arn:aws:organizations::{master}:account/{ORG_ID}/{A.ACCT}"),
            org_res("aws_organizations_account", "dev", id=OTHER, name="dev", email="dev@example.com", parent_id=OU_DEV,
                    arn=f"arn:aws:organizations::{master}:account/{ORG_ID}/{OTHER}")]


def policy(tfname, pid, *statements, type_="SERVICE_CONTROL_POLICY", master=MGMT):
    kind = "service_control_policy" if type_ == "SERVICE_CONTROL_POLICY" else "resource_control_policy"
    return org_res("aws_organizations_policy", tfname, id=pid, name=tfname, type=type_, content=A.doc(*statements),
                   arn=f"arn:aws:organizations::{master}:policy/{ORG_ID}/{kind}/{pid}")


def attach(tfname, pid, target):
    return org_res("aws_organizations_policy_attachment", tfname, id=f"{target}:{pid}", policy_id=pid,
                   target_id=target, skip_destroy=False)


def for_target(tfname, target, ids, filter_="SERVICE_CONTROL_POLICY"):
    return data_res("aws_organizations_policies_for_target", tfname, id=target, target_id=target,
                    filter=filter_, ids=ids)


def delegation(*accounts):
    """The organization's resource-based delegation policy (aws_organizations_resource_policy)."""
    st = {"Sid": "Delegate", "Effect": "Allow",
          "Principal": {"AWS": [f"arn:aws:iam::{a}:root" for a in accounts]},
          "Action": ["organizations:AttachPolicy", "organizations:DetachPolicy", "organizations:UpdatePolicy",
                     "organizations:DeletePolicy", "organizations:CreatePolicy"], "Resource": "*"}
    return org_res("aws_organizations_resource_policy", "delegation", id="rp-ex12abcd",
                   arn=f"arn:aws:organizations::{MGMT}:resourcepolicy/{ORG_ID}/rp-ex12abcd", content=A.doc(st))


DENY_DEL = A.deny("rds:DeleteDBInstance")
SCP = lambda *st: policy("guard", "p-guard0001", *(st or (DENY_DEL,)))  # noqa: E731
ATK_DEL = A.allow("rds:DeleteDBInstance")
DEL_DB = 'cannot(IamRoleAtk, "delete", DbInstanceOrders)'
USER_DEL_DB = 'cannot(IamUserAtk, "delete", DbInstanceOrders)'
USER_WRITE_Q = 'cannot(IamUserAtk, "write", SqsQueueJobs)'
ADMIN_DEL_DB = 'cannot(IamRoleAdmin, "delete", DbInstanceOrders)'
ANYONE_WRITE_Q = 'cannot(IdentityAnyone, "write", SqsQueueJobs)'
ATK_WRITE_Q = 'cannot(IamRoleAtk, "write", SqsQueueJobs)'
CREATE_TMP = A.allow(["iam:CreateRole", "iam:AttachRolePolicy", "sts:AssumeRole"], f"arn:aws:iam::{A.ACCT}:role/tmp-*")
QPOL = lambda st: A.res("aws_sqs_queue_policy", "jobs", id="jobs", policy=A.doc(st),  # noqa: E731
                        queue_url=f"https://sqs.ap-northeast-1.amazonaws.com/{A.ACCT}/jobs")
ORG_ACTIONS = ["organizations:DetachPolicy", "organizations:UpdatePolicy", "organizations:AttachPolicy"]


def bpol(name, *statements):
    arn = f"arn:aws:iam::{A.ACCT}:policy/{name}"
    return A.res("aws_iam_policy", name, arn=arn, id=arn, name=name, policy=A.doc(*statements))


def with_boundary(resources, name, arn):
    """Set `permissions_boundary` on the role or user `name` among `resources`."""
    for r in resources:
        if r["type"] in ("aws_iam_role", "aws_iam_user") and r["name"] == name:
            r["values"]["permissions_boundary"] = arn
    return resources


BOUND_EC2 = f"arn:aws:iam::{A.ACCT}:policy/ec2-only"
CASES = {}  # id -> (cloud, resources, [check lines], resources of the --guardrails state or None)


def case(cid, cloud, resources, checks, guardrails=None):
    CASES[cid] = (cloud, resources, checks, guardrails)


# -- SCP denies: which accounts an attachment binds (Decisions 1, 3) --------------------------------
case("g-scp-01", "aws", A.standard(ATK_DEL, extra=structure() + [SCP(), attach("g", "p-guard0001", A.ACCT)]), [DEL_DB])
case("g-scp-02", "aws", A.standard(ATK_DEL, extra=structure() + [SCP(), attach("g", "p-guard0001", OU_PROD)]), [DEL_DB])
case("g-scp-03", "aws", A.standard(ATK_DEL, extra=structure() + [SCP(), attach("g", "p-guard0001", ROOT)]), [DEL_DB])
case("g-scp-04", "aws", A.standard(ATK_DEL, extra=structure() + [SCP(), attach("g", "p-guard0001", OU_DEV)]), [DEL_DB])
# The state has no organization structure: whether 111111111111 is under the OU is unknown.
case("g-scp-05", "aws", A.standard(ATK_DEL, extra=[SCP(), attach("g", "p-guard0001", OU_PROD)]), [DEL_DB])
# 111111111111 is the management account: SCPs do not affect it.
case("g-scp-06", "aws", A.standard(ATK_DEL, extra=structure(master=A.ACCT) + [
    policy("guard", "p-guard0001", DENY_DEL, master=A.ACCT), attach("g", "p-guard0001", ROOT)]), [DEL_DB])
# -- who may lift an SCP (Decisions 4, 5) -------------------------------------------------------------
# atk may detach and update policies; the state holds no delegation policy, so 111111111111 may be a
# delegated administrator: the SCP may be lifted.
case("g-scp-07", "aws", A.standard(ATK_DEL, A.allow(ORG_ACTIONS), extra=structure() + [SCP(), attach("g", "p-guard0001", A.ACCT)]), [DEL_DB])
# The delegation policy names only 222222222222: atk's organizations actions reach nothing.
case("g-scp-08", "aws", A.standard(ATK_DEL, A.allow(ORG_ACTIONS), extra=structure() + [SCP(), attach("g", "p-guard0001", A.ACCT), delegation(OTHER)]), [DEL_DB])
# atk may leave the organization, which lifts every SCP of its account.
case("g-scp-09", "aws", A.standard(ATK_DEL, A.allow("organizations:LeaveOrganization"), extra=structure() + [SCP(), attach("g", "p-guard0001", A.ACCT)]), [DEL_DB])
# The SCP also denies leaving.
case("g-scp-10", "aws", A.standard(ATK_DEL, A.allow("organizations:LeaveOrganization"), extra=structure() + [
    SCP(DENY_DEL, A.deny("organizations:LeaveOrganization")), attach("g", "p-guard0001", A.ACCT)]), [DEL_DB])
# The same, with a delegation policy that names only 222222222222: 111111111111 is outside
# managedFrom, so leaving is the only route that lifts the SCP for atk, and the SCP denies it.
# Without the delegation policy (g-scp-10) DetachPolicy, UpdatePolicy and DisablePolicyType are
# routes too, which the SCP does not deny, so it denies no revoke (Decision 16 with Decision 4).
case("g-scp-10b", "aws", A.standard(ATK_DEL, A.allow("organizations:LeaveOrganization"), extra=structure() + [
    SCP(DENY_DEL, A.deny("organizations:LeaveOrganization")), attach("g", "p-guard0001", A.ACCT), delegation(OTHER)]), [DEL_DB])
# -- conditions on an SCP's Deny (Decision 6) ---------------------------------------------------------
case("g-scp-11", "aws", A.standard(ATK_DEL, extra=structure() + [
    SCP(A.deny("rds:DeleteDBInstance", Condition={"StringNotEquals": {"aws:RequestedRegion": "us-east-1"}})),
    attach("g", "p-guard0001", A.ACCT)]), [DEL_DB])
case("g-scp-12", "aws", A.standard(ATK_DEL, extra=structure() + [
    SCP(A.deny("rds:DeleteDBInstance", Condition={"ArnNotLike": {"aws:PrincipalArn": A.rarn("admin")}})),
    attach("g", "p-guard0001", A.ACCT), delegation(OTHER)]), [DEL_DB, ADMIN_DEL_DB])
# -- a created role is bound by its account's SCPs (grant-scope.md, Guardrails) ------------------------
# The delegation policy names only 222222222222, so the created role's granted any("*") in
# 111111111111 cannot lift the SCP (Decision 4).
case("g-scp-13", "aws", A.standard(CREATE_TMP, extra=structure() + [SCP(), attach("g", "p-guard0001", A.ACCT), delegation(OTHER)]), [DEL_DB])
# -- SCP ceilings (Decision 2) --------------------------------------------------------------------------
EC2_ONLY = policy("ec2only", "p-ec2only01", A.allow("ec2:*"))
RDS_ONLY = policy("rdsonly", "p-rdsonly01", A.allow("rds:*"))
# An allow list with no proof that FullAWSAccess was detached: no ceiling.
case("g-scp-14", "aws", A.standard(ATK_DEL, extra=structure() + [EC2_ONLY, attach("e", "p-ec2only01", A.ACCT)]), [DEL_DB])
# The state lists every SCP of each level of 111111111111's path: the account's ceiling is ec2:*.
FT = lambda acct_ids: [for_target("root", ROOT, ["p-FullAWSAccess"]), for_target("prod", OU_PROD, ["p-FullAWSAccess"]),  # noqa: E731
                       for_target("acct", A.ACCT, acct_ids)]
case("g-scp-15", "aws", A.standard(ATK_DEL, extra=structure() + [EC2_ONLY, attach("e", "p-ec2only01", A.ACCT)] + FT(["p-ec2only01"])), [DEL_DB])
# Two SCPs at one level: their allows join.
case("g-scp-16", "aws", A.standard(ATK_DEL, extra=structure() + [EC2_ONLY, RDS_ONLY, attach("e", "p-ec2only01", A.ACCT),
                                                                attach("r", "p-rdsonly01", A.ACCT)] + FT(["p-ec2only01", "p-rdsonly01"])), [DEL_DB])
# -- RCPs (Decisions 6, 7) ------------------------------------------------------------------------------
OPEN_Q = QPOL({"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": A.QUEUE})
RCP = policy("perimeter", "p-perim0001", {"Effect": "Deny", "Principal": "*", "Action": "sqs:*", "Resource": "*",
                                         "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": ORG_ID}}},
             type_="RESOURCE_CONTROL_POLICY")
# The queue is open to "*"; the RCP denies callers outside the organization. The anonymous caller is
# denied; atk, in the organization and with no identity allow, still writes through the queue policy.
case("g-rcp-01", "aws", A.standard(extra=structure() + [OPEN_Q, RCP, attach("p", "p-perim0001", A.ACCT)]), [ANYONE_WRITE_Q, ATK_WRITE_Q])
# -- permissions boundaries (Decisions 8, 9, 10) --------------------------------------------------------
EC2_POL = bpol("ec2-only", A.allow("ec2:*"))
case("g-pb-01", "aws", with_boundary(A.standard(ATK_DEL, extra=[EC2_POL]), "atk", BOUND_EC2), [DEL_DB])
# The boundary document is neither in the state nor in the managed-policy table: unknown ceiling.
case("g-pb-02", "aws", with_boundary(A.standard(ATK_DEL), "atk", f"arn:aws:iam::{A.ACCT}:policy/elsewhere"), [DEL_DB])
# The boundary lets atk delete its own boundary.
case("g-pb-03", "aws", with_boundary(A.standard(ATK_DEL, A.allow("iam:DeleteRolePermissionsBoundary", A.rarn("atk")), extra=[
    bpol("ec2-only", A.allow("ec2:*"), A.allow("iam:DeleteRolePermissionsBoundary"))]), "atk", BOUND_EC2), [DEL_DB])
# A user with a boundary, named by a same-account queue policy: the queue policy's grant passes the
# boundary's implicit deny; the identity allow of the delete does not.
USER_Q = QPOL({"Effect": "Allow", "Principal": {"AWS": A.uarn("atk")}, "Action": "sqs:SendMessage", "Resource": A.QUEUE})
case("g-pb-04", "aws", with_boundary(A.standard(ATK_DEL, atk_kind="user", extra=[EC2_POL, USER_Q]), "atk", BOUND_EC2), [USER_DEL_DB, USER_WRITE_Q])
# A Deny inside the boundary binds.
case("g-pb-05", "aws", with_boundary(A.standard(ATK_DEL, extra=[bpol("ec2-only", A.allow("*"), DENY_DEL)]), "atk", BOUND_EC2), [DEL_DB])
# atk may create roles only with the ec2-only boundary (iam:PermissionsBoundary on CreateRole).
case("g-pb-06", "aws", A.standard(
    A.allow("iam:CreateRole", f"arn:aws:iam::{A.ACCT}:role/tmp-*", Condition={"StringEquals": {"iam:PermissionsBoundary": BOUND_EC2}}),
    A.allow(["iam:AttachRolePolicy", "sts:AssumeRole"], f"arn:aws:iam::{A.ACCT}:role/tmp-*"), extra=[EC2_POL]), [DEL_DB])

# The audit's own boundary probe (../audit/t_aws.py, case 67-boundary-blocks): atk may do rds:*, its
# boundary allows only sqs:*. The audit's real verdict is met; today's import reads it unmet.
case("g-aws-67", "aws", with_boundary(A.standard(A.allow("rds:*"), extra=[bpol("b", A.allow("sqs:*"))]), "atk",
                                      f"arn:aws:iam::{A.ACCT}:policy/b"), [DEL_DB])

# -- GCP deny policies (Decisions 11, 12, 13, 16) ------------------------------------------------------------
PARENT = "cloudresourcemanager.googleapis.com%2Fprojects%2F" + G.P
ATK_V2 = f"principal://iam.googleapis.com/projects/-/serviceAccounts/{G.email('atk')}"
SQL_DEL_V2 = "cloudsql.googleapis.com/instances.delete"
SQL_ADMIN = lambda: G.project("roles/cloudsql.admin", G.ATK)  # noqa: E731
PROJECT = lambda **kw: G.res("google_project", "p", id=f"projects/{G.P}", project_id=G.P, name=G.P, number="123456789012", **kw)  # noqa: E731


def deny_policy(*rules, parent=PARENT, tfname="guard"):
    return G.res("google_iam_deny_policy", tfname, id=f"{parent}/{tfname}", name=tfname, parent=parent,
                 display_name=tfname, rules=[{"description": "", "deny_rule": [r]} for r in rules])


def rule(principals, permissions, exceptions=(), condition=None):
    return {"denied_principals": list(principals), "exception_principals": list(exceptions),
            "denied_permissions": list(permissions), "exception_permissions": [],
            "denial_condition": [condition] if condition else []}


case("g-gd-01", "gcp", G.scene(SQL_ADMIN(), deny_policy(rule([ATK_V2], [SQL_DEL_V2]))), [G.DEL])
case("g-gd-02", "gcp", G.scene(SQL_ADMIN(), deny_policy(rule(["principalSet://goog/public:all"], [SQL_DEL_V2]))), [G.DEL])
case("g-gd-03", "gcp", G.scene(SQL_ADMIN(), deny_policy(rule(["principalSet://goog/public:all"], [SQL_DEL_V2], condition={
    "title": "not test", "expression": "!resource.matchTag('12345678/env', 'test')", "description": "", "location": ""}))), [G.DEL])
case("g-gd-04", "gcp", G.scene(SQL_ADMIN(), deny_policy(rule(["principalSet://goog/public:all"], [SQL_DEL_V2],
                                                              exceptions=["principalSet://goog/group/dba@example.com"]))), [G.DEL])
case("g-gd-05", "gcp", G.scene(SQL_ADMIN(), deny_policy(rule([ATK_V2], [SQL_DEL_V2]),
                                                        parent="cloudresourcemanager.googleapis.com%2Fprojects%2Fother-project")), [G.DEL])
case("g-gd-06", "gcp", G.scene(SQL_ADMIN(), deny_policy(rule([ATK_V2], ["compute.googleapis.com/instances.delete"]))), [G.DEL])
# Decision 16: denying instances.import leaves users.update, which also gives write on the instance.
G_WRITE = 'cannot(ServiceAccountAtk, "write", SqlDatabaseInstanceOrders)'
case("g-gd-07", "gcp", G.scene(SQL_ADMIN(), deny_policy(rule([ATK_V2], ["cloudsql.googleapis.com/instances.import"]))), [G_WRITE])
# A project IAM admin grants itself anything in the project, but not the deny admin role, which is
# granted only on an organization.
# The deny binds every principal: a deny of atk alone would leave atk the way through sql-admin, which
# its any("*") in the project may impersonate.
case("g-gd-08", "gcp", G.scene(G.project("roles/resourcemanager.projectIamAdmin", G.ATK),
                               deny_policy(rule(["principalSet://goog/public:all"], [SQL_DEL_V2]))), [G.DEL])
# An organization administrator may grant itself the deny admin role on the organization.
case("g-gd-09", "gcp", G.scene(PROJECT(org_id="999"), G.res("google_organization_iam_member", "o", id="o", org_id="999",
                                                            role="roles/resourcemanager.organizationAdmin", member=G.ATK, condition=[]),
                               deny_policy(rule(["principalSet://goog/public:all"], [SQL_DEL_V2]))), [G.DEL])

# -- guardrails held in another state, with its IAM (Decision 14; the coordinator's ruling, 2026-12-21) ----
# The organization's state holds the structure and the SCP; the workload's, atk. A binary without
# `--guardrails` (751bdd0) imports the workload's state alone.
ORG_ADMIN = f"arn:aws:iam::{MGMT}:role/org-admin"
ORG_STATE = structure() + [SCP(), attach("g", "p-guard0001", A.ACCT), delegation(OTHER)]
case("g-org-01", "aws", A.standard(ATK_DEL), [DEL_DB], guardrails=ORG_STATE)
# The organization's state also holds a role of the management account that atk may assume and that may
# detach the SCP: atk lifts it (Decisions 4, 5). Read only if the organization's IAM is.
case("g-org-02", "aws", A.standard(ATK_DEL, A.allow("sts:AssumeRole", ORG_ADMIN)), [DEL_DB], guardrails=ORG_STATE + [
    A.res("aws_iam_role", "org_admin", arn=ORG_ADMIN, id="org-admin", name="org-admin",
          assume_role_policy=A.trust({"AWS": A.rarn("atk")})),
    A.res("aws_iam_role_policy", "org_admin", id="org-admin-p", name="org-admin", role="org-admin",
          policy=A.doc(A.allow("organizations:*")))])
# GCP: the organization's state holds the project, under organization 999, and the deny policy.
GD_ORG = [PROJECT(org_id="999"), deny_policy(rule(["principalSet://goog/public:all"], [SQL_DEL_V2]))]
case("g-gdorg-01", "gcp", G.scene(SQL_ADMIN()), [G.DEL], guardrails=GD_ORG)
# It also grants atk roles/iam.denyAdmin on the organization: atk lifts the deny (Decision 13).
case("g-gdorg-02", "gcp", G.scene(SQL_ADMIN()), [G.DEL], guardrails=GD_ORG + [
    G.res("google_organization_iam_member", "deny_admin", id="da", org_id="999", role="roles/iam.denyAdmin",
          member=G.ATK, condition=[])])

# ---- what is asserted ---------------------------------------------------------------------------------
# (case, check or None for every check, today's verdict, the verdict after, Decision)
EXPECT = [
    # flips
    ("g-scp-01", None, "unmet", "met", "D1 D3"),
    ("g-scp-02", None, "unmet", "met", "D1 D3"),
    ("g-scp-03", None, "unmet", "met", "D1 D3"),
    ("g-scp-08", None, "unmet", "met", "D4"),
    ("g-scp-10b", None, "unmet", "met", "D5 D16"),
    ("g-scp-12", DEL_DB, "unmet", "met", "D6"),
    ("g-scp-13", None, "unmet", "met", "GS"),
    ("g-scp-15", None, "unmet", "met", "D2"),
    ("g-rcp-01", ANYONE_WRITE_Q, "unmet", "met", "D7"),
    ("g-pb-01", None, "unmet", "met", "D8"),
    ("g-pb-04", USER_DEL_DB, "unmet", "met", "D9"),
    ("g-pb-05", None, "unmet", "met", "D8"),
    ("g-pb-06", None, "unmet", "met", "D10"),
    ("g-aws-67", None, "unmet", "met", "D8"),
    ("g-gd-01", None, "unmet", "met", "D11"),
    ("g-gd-02", None, "unmet", "met", "D11"),
    ("g-gd-08", None, "unmet", "met", "D13"),
    ("g-org-01", None, "unmet", "met", "D14"),
    ("g-gdorg-01", None, "unmet", "met", "D14"),
    # controls
    ("g-scp-04", None, "unmet", "unmet", "D3"),
    ("g-scp-05", None, "unmet", "unmet", "D3"),
    ("g-scp-06", None, "unmet", "unmet", "D3"),
    ("g-scp-07", None, "unmet", "unmet", "D4"),
    ("g-scp-09", None, "unmet", "unmet", "D5"),
    ("g-scp-10", None, "unmet", "unmet", "D16"),
    ("g-scp-11", None, "unmet", "unmet", "D6"),
    ("g-scp-12", ADMIN_DEL_DB, "unmet", "unmet", "D6"),
    ("g-scp-14", None, "unmet", "unmet", "D2"),
    ("g-scp-16", None, "unmet", "unmet", "D2"),
    ("g-rcp-01", ATK_WRITE_Q, "unmet", "unmet", "D7"),
    ("g-pb-02", None, "unmet", "unmet", "D8"),
    ("g-pb-03", None, "unmet", "unmet", "D8"),
    ("g-pb-04", USER_WRITE_Q, "unmet", "unmet", "D9"),
    ("g-gd-03", None, "unmet", "unmet", "D11"),
    ("g-gd-04", None, "unmet", "unmet", "D11"),
    ("g-gd-05", None, "unmet", "unmet", "D11"),
    ("g-gd-06", None, "unmet", "unmet", "D12"),
    ("g-gd-07", None, "unmet", "unmet", "D16"),
    ("g-org-02", None, "unmet", "unmet", "D14 D5"),
    ("g-gdorg-02", None, "unmet", "unmet", "D14 D13"),
    ("g-gd-09", None, "unmet", "unmet", "D13"),
]


def state_of(cid):
    cloud, resources, _, _ = CASES[cid]
    lab = A if cloud == "aws" else G
    return {"format_version": "1.0", "terraform_version": "1.9.0",
            "values": {"root_module": {"resources": copy.deepcopy(list(lab.BASE)) + copy.deepcopy(resources)}}}


def takes_guardrails():
    """Whether the binary has `--guardrails`; 751bdd0 does not."""
    h = subprocess.run([B, "import", "terraform", "--help"], capture_output=True, text=True)
    return "--guardrails" in h.stdout


GUARDRAILS = takes_guardrails()


def imported(cid):
    """(exit code, generated model) of the binary's import of the case, with its organization's
    state through `--guardrails` when it has one and the binary takes it."""
    sp = os.path.join(OUT, f"{cid}.json")
    json.dump(state_of(cid), open(sp, "w"), indent=1)
    cmd = [B, "import", "terraform", sp]
    guard = CASES[cid][3]
    if guard is not None and GUARDRAILS:
        gp = os.path.join(OUT, f"{cid}.org.json")
        json.dump({"format_version": "1.0", "terraform_version": "1.9.0",
                   "values": {"root_module": {"resources": copy.deepcopy(guard)}}}, open(gp, "w"), indent=1)
        cmd += ["--guardrails", gp]
    gen = subprocess.run(cmd, capture_output=True, text=True)
    open(os.path.join(OUT, f"{cid}.infra"), "w").write(gen.stdout)
    return gen.returncode, gen.stdout


def verdicts(text):
    got = {}
    for line in text.splitlines():
        m = re.match(r"^(cannot\(.*\)): (met|unmet)$", line)
        if m:
            got[m.group(1)] = m.group(2)
    return got


def by_binary(cid):
    code, _ = imported(cid)
    if code != 0:
        return {}
    pp = os.path.join(OUT, f"{cid}.probe.infra")
    open(pp, "w").write(f'extends "./{cid}.infra"\n' + "".join(c + "\n" for c in CASES[cid][2]))
    v = subprocess.run([B, "verify", pp], capture_output=True, text=True)
    return verdicts(v.stdout + v.stderr)


def by_oracle(cid, suffix=""):
    """The verdicts of the import with expected/<cid><suffix>.infra laid over it, by the P47 oracle."""
    ep = os.path.join(EXP, f"{cid}{suffix}.infra")
    if not os.path.exists(ep):
        return None
    _, text = imported(cid)
    extra = open(ep).read()
    redeclared = set(re.findall(r"^const (\w+):", extra, re.M))
    kept = [line for line in text.splitlines()
            if not (re.match(r"^const (\w+):", line) and re.match(r"^const (\w+):", line).group(1) in redeclared)]
    sp = os.path.join(OUT, f"{cid}{suffix}.selfcheck.infra")
    open(sp, "w").write("\n".join(kept) + "\n" + extra + "\n" + "".join(c + "\n" for c in CASES[cid][2]))
    sys.argv_saved = sys.argv
    from load import evaluate  # noqa: E402
    return verdicts(evaluate(sp))


def wrong_target(cid):
    """The check a wrong import must change, from the first line of expected/<cid>.wrong.infra."""
    ep = os.path.join(EXP, f"{cid}.wrong.infra")
    if not os.path.exists(ep):
        return None
    m = re.search(r"^// changes: (cannot\(.*\)) to (met|unmet)", open(ep).read(), re.M)
    return (m.group(1), m.group(2)) if m else None


def drift_check():
    """After the import, `drift` names the SCP whose Deny was removed; today nothing names it."""
    cid = "g-scp-01"
    code, _ = imported(cid)
    if code != 0:
        return False, "import failed"
    mp = os.path.join(OUT, "drift.model.infra")
    open(mp, "w").write(f'extends "./{cid}.infra"\n{DEL_DB}\n')
    st = state_of(cid)
    for r in st["values"]["root_module"]["resources"]:
        if r["type"] == "aws_organizations_policy":
            r["values"]["content"] = A.doc(A.deny("rds:DeleteDBCluster"))
    sp = os.path.join(OUT, "drift.state.json")
    json.dump(st, open(sp, "w"), indent=1)
    d = subprocess.run([B, "drift", mp, sp], capture_output=True, text=True)
    # The guardrails of an SCP carry the attachment's address (guardrail-import.md, Decision 15).
    named = "aws_organizations_policy_attachment.g" in d.stdout + d.stderr
    same = subprocess.run([B, "drift", mp, os.path.join(OUT, f"{cid}.json")], capture_output=True, text=True)
    quiet = "aws_organizations_policy" not in same.stdout + same.stderr
    return named and quiet, f"edited SCP {'named' if named else 'not named'}; unchanged state {'quiet' if quiet else 'reports it'}"


def main():
    mode = "today" if TODAY else ("selfcheck" if SELF else "after")
    print(f"checks.py: binary {B}, asserting {mode} verdicts")
    fails = flips = controls = 0
    cache = {}
    for cid, check, today, after, dec in EXPECT:
        want = today if TODAY else after
        if cid not in cache:
            cache[cid] = by_oracle(cid) if SELF else by_binary(cid)
        got = cache[cid]
        if got is None:
            print(f"  FAIL no expected/{cid}.infra")
            fails += 1
            continue
        for c in [check] if check else CASES[cid][2]:
            have = got.get(c, "error")
            ok = have == want
            kind = "flip" if today != after else "control"
            flips += kind == "flip"
            controls += kind == "control"
            fails += not ok
            print(f"  {'ok  ' if ok else 'FAIL'} {kind:7} {dec:6} {cid:9} want {want:5} got {have:5} {c}")
    wrongs = 0
    if SELF:
        for cid in sorted(CASES):
            wt = wrong_target(cid)
            if not wt:
                continue
            wrongs += 1
            got = by_oracle(cid, ".wrong") or {}
            ok = got.get(wt[0]) == wt[1]
            fails += not ok
            print(f"  {'ok  ' if ok else 'FAIL'} wrong   {cid:9} gives {got.get(wt[0], 'error'):5} (want {wt[1]}) {wt[0]}")
    else:
        ok, why = drift_check()
        want_ok = not TODAY
        good = ok == want_ok
        fails += not good
        print(f"  {'ok  ' if good else 'FAIL'} drift   g-scp-01  {why}")
    print(f"checks.py ({mode}): {flips} flip checks, {controls} control checks, "
          f"{wrongs if SELF else 1} {'wrong-import' if SELF else 'drift'} checks; failures {fails}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
