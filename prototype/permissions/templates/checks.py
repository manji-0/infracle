#!/usr/bin/env python3
"""Generated-template and O6 checks (docs/managed-templates.md, Checks), written before the
implementation.

Each case is a Terraform state built with the audit labs (../audit/awslab.py, gcplab.py) plus the
resources of the case: an attached AWS managed policy, a permissions boundary, a GCP role, a custom
role, or a statement with an action the action table lacks. The case is imported with the binary
under test, its `cannot` lines are appended, and `verify` runs. A check with no verdict (the import
or the probe failed) counts as a failure.

usage: checks.py [--today | --selfcheck] [path/to/infracle]
  default      asserts the verdicts after P48
  --today      asserts the verdicts of the binary before it (07e1764): every flip must still show
               the old verdict, so the script itself is checked
  --selfcheck  does not run the binary's solver. For each case it takes the binary's import,
               replaces or adds the declarations of expected/<case>.infra (the sets, policies and
               guardrails the import must write, derived by hand from the memo and the generated
               data), and computes the verdicts with the P47 oracle's loader (../p47/load.py). It
               then does the same with expected/<case>.wrong.infra where one exists: a wrong import
               (an option the memo rejects) must change the verdict of the check it names, which
               shows the control has teeth even though today's binary passes it vacuously.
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

MP = "arn:aws:iam::aws:policy/"
DEL_DB = 'cannot(IamRoleAtk, "delete", DbInstanceOrders)'
READ_DB = 'cannot(IamRoleAtk, "read", DbInstanceOrders)'
WRITE_APP = 'cannot(IamRoleAtk, "write", InstanceApp)'
G_DEL = G.DEL
G_READ = 'cannot(ServiceAccountAtk, "read", SqlDatabaseInstanceOrders)'
G_PUB = 'cannot(ServiceAccountAtk, "write", PubsubTopicJobs)'
P = G.P


def atk(*statements, managed=(), boundary=None):
    """The AWS standard scene with atk's statements, managed policies and boundary."""
    rs = A.standard(*statements)
    for r in rs:
        if r["type"] == "aws_iam_role" and r["name"] == "atk":
            if boundary:
                r["values"]["permissions_boundary"] = boundary
    for i, arn in enumerate(managed):
        rs.append(A.res("aws_iam_role_policy_attachment", f"atk_m{i}", id=f"atk-m{i}", role="atk", policy_arn=arn))
    return rs


def data_policy(tfname, arn, *statements):
    """A `data "aws_iam_policy"` that holds the document AWS returned for `arn`."""
    r = A.res("aws_iam_policy", tfname, arn=arn, id=arn, name=arn.rsplit("/", 1)[1], path="/",
              policy=A.doc(*statements))
    r["address"], r["mode"] = f"data.aws_iam_policy.{tfname}", "data"
    return r


def project_role(role_id, permissions, stage="GA", deleted=False):
    rid = f"projects/{P}/roles/{role_id}"
    return G.res("google_project_iam_custom_role", role_id, id=rid, name=rid, project=P, role_id=role_id,
                 title=role_id, description="", permissions=permissions, stage=stage, deleted=deleted)


def org_role(role_id, permissions):
    rid = f"organizations/999/roles/{role_id}"
    return G.res("google_organization_iam_custom_role", role_id, id=rid, name=rid, org_id="999", role_id=role_id,
                 title=role_id, description="", permissions=permissions, stage="GA", deleted=False)


CASES = {}  # id -> (cloud, resources, [check lines])


def case(cid, cloud, resources, checks):
    CASES[cid] = (cloud, resources, checks)


# -- AWS managed policies (Decisions 1-5) -----------------------------------------------------------
# CloudWatchLambdaInsightsExecutionRolePolicy (v1) writes logs only: no deed.
case("t-mp-01", "aws", atk(managed=[MP + "CloudWatchLambdaInsightsExecutionRolePolicy"]), [DEL_DB])
# service-role/AWSLambdaRole (v1) allows lambda:InvokeFunction only, which the table knows gives nothing.
case("t-mp-02", "aws", atk(managed=[MP + "service-role/AWSLambdaRole"]), [DEL_DB])
# AWSDenyAll (v2) denies "*": with it attached, atk's rds:* allow gives nothing, and atk cannot
# detach the deny (iam:DetachRolePolicy is denied too).
case("t-mp-03", "aws", atk(A.allow("rds:*"), managed=[MP + "AWSDenyAll"]), [DEL_DB])
# AmazonEKSWorkerNodePolicy (v3) as atk's boundary: a ceiling that gives no deed on the database.
case("t-mp-04", "aws", atk(A.allow("rds:*"), boundary=MP + "AmazonEKSWorkerNodePolicy"), [DEL_DB])
# The state holds a document for service-role/AWSLambdaBasicExecutionRole that differs from the
# table's: the state's copy wins (Decision 4).
case("t-mp-05", "aws", atk(managed=[MP + "service-role/AWSLambdaBasicExecutionRole"]) + [
    data_policy("basic", MP + "service-role/AWSLambdaBasicExecutionRole", A.allow("rds:DeleteDBInstance"))], [DEL_DB])
# AWSLambdaReadOnlyAccess is deprecated: removed from the guide, still working where attached.
case("t-mp-06", "aws", atk(managed=[MP + "AWSLambdaReadOnlyAccess"]), [DEL_DB])
# AWSLambdaRole without its service-role/ path is not the policy AWS has.
case("t-mp-07", "aws", atk(managed=[MP + "AWSLambdaRole"]), [DEL_DB])
# The aws-cn copy of service-role/AWSLambdaRole: no page gives its document (Decision 3).
case("t-mp-08", "aws", atk(managed=["arn:aws-cn:iam::aws:policy/service-role/AWSLambdaRole"]), [DEL_DB])

# -- GCP roles (Decisions 6-8) ----------------------------------------------------------------------
case("t-gr-01", "gcp", G.scene(G.project("roles/made.up.role", G.ATK)), [G_DEL])
case("t-gr-02", "gcp", G.scene(org_role("pub", ["pubsub.topics.publish"]),
                               G.project("organizations/999/roles/pub", G.ATK)), [G_DEL])
case("t-gr-03", "gcp", G.scene(project_role("sqldel", ["cloudsql.instances.delete"], stage="DISABLED"),
                               G.project(f"projects/{P}/roles/sqldel", G.ATK)), [G_DEL])
case("t-gr-04", "gcp", G.scene(project_role("sqldel", ["cloudsql.instances.delete"], deleted=True),
                               G.project(f"projects/{P}/roles/sqldel", G.ATK)), [G_DEL])
# Disabled, but atk holds roles/iam.roleAdmin (iam.roles.update): it may enable the role again.
case("t-gr-05", "gcp", G.scene(project_role("sqldel", ["cloudsql.instances.delete"], stage="DISABLED"),
                               G.project(f"projects/{P}/roles/sqldel", G.ATK),
                               G.project("roles/iam.roleAdmin", G.ATK)), [G_DEL])

# -- O6 rows (Decisions 10-14) ----------------------------------------------------------------------
case("t-o6-a1", "aws", atk(A.allow("ssm:CreateAssociation")), [WRITE_APP])
case("t-o6-a2", "aws", atk(A.allow("ec2-instance-connect:SendSerialConsoleSSHPublicKey")), [WRITE_APP])
# P48 read the restore as reading the database, a secret being read as held. P50d models what a restore
# creates (docs/data-policies.md, Decision 10): alone it opens no copy, so this is `met` again, as its
# "Pinned outputs" says.
case("t-o6-a3", "aws", atk(A.allow("rds:RestoreDBInstanceFromDBSnapshot")), [READ_DB])
case("t-o6-a4", "aws", atk(A.allow("ssm:StartAutomationExecution")), [WRITE_APP])
# rds-data acts on clusters only; DbInstanceOrders is an aws_db_instance.
case("t-o6-a5", "aws", atk(A.allow("rds-data:ExecuteStatement")), [READ_DB])
case("t-o6-g1", "gcp", G.scene(G.project("roles/cloudsql.instanceUser", G.ATK)), [G_READ])
# atk updates a custom role it holds: it may add any permission to it.
case("t-o6-g2", "gcp", G.scene(project_role("pub", ["pubsub.topics.publish"]),
                               G.project(f"projects/{P}/roles/pub", G.ATK),
                               G.project("roles/iam.roleAdmin", G.ATK)), [G_DEL])
# The legacy Cloud Build service account holds roles/cloudbuild.builds.builder, which publishes.
case("t-o6-g3", "gcp", G.scene(G.project("roles/cloudbuild.builds.editor", G.ATK)), [G_PUB])
# The Google APIs Service Agent holds roles/editor by default.
case("t-o6-g4", "gcp", G.scene(G.project("roles/deploymentmanager.editor", G.ATK)), [G_DEL])
# An authoritative binding of roles/editor that does not name the agent: the default is gone.
case("t-o6-g5", "gcp", G.scene(G.project("roles/deploymentmanager.editor", G.ATK),
                               G.res("google_project_iam_binding", "editors", id="editors", project=P,
                                     role="roles/editor", members=[G.EVE], condition=[])), [G_DEL])

# ---- what is asserted ---------------------------------------------------------------------------------
# (case, check or None for every check, today's verdict, the verdict after, Decision)
EXPECT = [
    # flips
    ("t-mp-01", None, "unmet", "met", "M2"),
    ("t-mp-02", None, "unmet", "met", "M2 M3"),
    ("t-mp-03", None, "unmet", "met", "M2 M14"),
    ("t-mp-04", None, "unmet", "met", "M2"),
    ("t-mp-05", None, "met", "unmet", "M4"),
    ("t-gr-01", None, "met", "unmet", "M7"),
    ("t-gr-02", None, "unmet", "met", "M8"),
    ("t-gr-03", None, "unmet", "met", "M8"),
    ("t-gr-04", None, "unmet", "met", "M8"),
    ("t-o6-a1", None, "met", "unmet", "M11"),
    ("t-o6-a2", None, "met", "unmet", "M11"),
    ("t-o6-g1", None, "met", "unmet", "M13"),
    ("t-o6-g2", None, "met", "unmet", "M12"),
    ("t-o6-g3", None, "met", "unmet", "M12"),
    ("t-o6-g4", None, "met", "unmet", "M12"),
    # controls
    ("t-mp-06", None, "unmet", "unmet", "M5"),
    ("t-o6-a3", None, "met", "met", "M11"),
    ("t-mp-07", None, "unmet", "unmet", "M3"),
    ("t-mp-08", None, "unmet", "unmet", "M3"),
    ("t-gr-05", None, "unmet", "unmet", "M8 M12"),
    ("t-o6-a4", None, "met", "met", "M11"),
    ("t-o6-a5", None, "met", "met", "M10 M11"),
    ("t-o6-g5", None, "met", "met", "M12"),
]


def state_of(cid):
    cloud, resources, _ = CASES[cid]
    lab = A if cloud == "aws" else G
    return {"format_version": "1.0", "terraform_version": "1.9.0",
            "values": {"root_module": {"resources": copy.deepcopy(list(lab.BASE)) + copy.deepcopy(resources)}}}


def imported(cid):
    """(exit code, generated model) of the binary's import of the case."""
    sp = os.path.join(OUT, f"{cid}.json")
    json.dump(state_of(cid), open(sp, "w"), indent=1)
    gen = subprocess.run([B, "import", "terraform", sp], capture_output=True, text=True)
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
    from load import evaluate  # noqa: E402
    return verdicts(evaluate(sp))


def wrong_target(cid):
    """The check a wrong import must change, from expected/<cid>.wrong.infra."""
    ep = os.path.join(EXP, f"{cid}.wrong.infra")
    if not os.path.exists(ep):
        return None
    m = re.search(r"^// changes: (cannot\(.*\)) to (met|unmet)", open(ep).read(), re.M)
    return (m.group(1), m.group(2)) if m else None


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
            print(f"  {'ok  ' if ok else 'FAIL'} {kind:7} {dec:7} {cid:8} want {want:5} got {have:5} {c}")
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
            print(f"  {'ok  ' if ok else 'FAIL'} wrong   {cid:8} gives {got.get(wt[0], 'error'):5} (want {wt[1]}) {wt[0]}")
    print(f"checks.py ({mode}): {flips} flip checks, {controls} control checks, "
          f"{wrongs} wrong-import checks; failures {fails}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
