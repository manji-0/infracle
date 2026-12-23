#!/usr/bin/env python3
"""P47 checks over the audit probes (docs/grant-scope.md, Fixes written against these semantics).

Builds each case with the audit labs (../audit/awslab.py, gcplab.py): the existing cases are taken
from ../audit/t_aws.py, t_aws2.py and t_gcp.py, and the new ones are defined below. Each case is
imported with the binary under test, its `cannot` lines are appended, and `verify` runs. Verdicts are
matched by the text of the check; a check with no verdict (the binary rejected the probe) fails.

usage: checks.py [--today] [path/to/infracle]
  default   asserts the P47 verdicts: every case that must flip, and every control that must stay
  --today   asserts today's verdicts, which checks the script itself against the current binary

It also checks the agreement of O8: every external sender of a channel runs as a set that writes the
channel, and a channel with `sendersAll` is written by a set with `anyone: true`.

The cases of P46 (aws-27, 40, 70, 94, gcp-23) are not asserted.
"""
import contextlib
import io
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(HERE, "..", "audit")
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
TODAY = "--today" in sys.argv
B = os.path.abspath(args[0]) if args else os.path.join(REPO, "target/release/infracle")
os.environ["INFRACLE"] = B
sys.path.insert(0, AUDIT)
import awslab  # noqa: E402
import gcplab  # noqa: E402

OUT = os.path.join(HERE, "out")
os.makedirs(OUT, exist_ok=True)

# ---- collect the audit's cases without running them --------------------------------------------
CASES = {}  # id -> (cloud, resources, [check lines])


def collector(cloud):
    def run(name, resources, checks, **kw):
        CASES[f"{cloud}-{name.split('-')[0]}"] = (cloud, resources, [c for c, _, _ in checks])
        return []
    return run


def load_audit(script, cloud):
    lab = awslab if cloud == "aws" else gcplab
    saved, lab.run = lab.run, collector(cloud)
    argv, cwd = sys.argv, os.getcwd()
    try:
        sys.argv = [script]
        os.chdir(OUT)
        os.makedirs("out", exist_ok=True)
        with contextlib.redirect_stdout(io.StringIO()):
            exec(compile(open(os.path.join(AUDIT, script)).read(), script, "exec"), {"__name__": "audit"})
    finally:
        lab.run, sys.argv = saved, argv
        os.chdir(cwd)


load_audit("t_aws.py", "aws")
load_audit("t_aws2.py", "aws")
load_audit("t_gcp.py", "gcp")

# ---- the new cases ------------------------------------------------------------------------------
A, G = awslab, gcplab
DEL_DB = 'cannot(IamRoleAtk, "delete", DbInstanceOrders)'
HOLD_ADMIN = 'cannot(IamRoleAtk, "hold", IamRoleAdmin)'
parn = lambda n: f"arn:aws:iam::{A.ACCT}:policy/{n}"  # noqa: E731
pol = lambda n, *st: A.res("aws_iam_policy", n, arn=parn(n), id=parn(n), name=n, policy=A.doc(*st))  # noqa: E731
att_r = lambda n, r, arn: A.res("aws_iam_role_policy_attachment", n, id=n, role=r, policy_arn=arn)  # noqa: E731
qp = lambda st: A.res("aws_sqs_queue_policy", "jobs", id="jobs", policy=A.doc(st),  # noqa: E731
                      queue_url=f"https://sqs.ap-northeast-1.amazonaws.com/{A.ACCT}/jobs")


def new(case_id, resources, checks):
    CASES[case_id] = (case_id.split("-")[0], resources, checks)


# P2: the allow in an attached policy, the deny in the inline one; deleting the inline one lifts it.
new("aws-93b", A.standard(A.deny("rds:DeleteDBInstance"), extra=[
    pol("p93", A.allow("rds:DeleteDBInstance"), A.allow("iam:DeleteRolePolicy", A.rarn("atk"))),
    att_r("a93", "atk", parn("p93"))]), [DEL_DB])
# P2: allow and deny in one inline document; deleting it removes the allow too.
new("aws-93c", A.standard(A.allow("rds:DeleteDBInstance"), A.allow("iam:DeleteRolePolicy", A.rarn("atk")),
                          A.deny("rds:DeleteDBInstance")), [DEL_DB])
# P2, Decision 2: the deny in an attached policy, the allow in another attached one; deleting the
# inline policy (which holds only iam:DeleteRolePolicy) cannot remove the attached deny.
new("aws-93d", A.standard(A.allow("iam:DeleteRolePolicy", A.rarn("atk")), extra=[
    pol("guard", A.deny("rds:DeleteDBInstance")), att_r("ag", "atk", parn("guard")),
    pol("wide", A.allow("rds:DeleteDBInstance")), att_r("aw", "atk", parn("wide"))]), [DEL_DB])
# O10: aws-6b with the creator denied the delete; the created role is not bound by it.
new("aws-6e", A.standard(A.allow(["iam:CreateRole", "iam:AttachRolePolicy", "sts:AssumeRole"],
                                 f"arn:aws:iam::{A.ACCT}:role/tmp-*"), A.deny("rds:DeleteDBInstance")), [DEL_DB])
# O10, Decision 8: aws-6e whose creator is also denied removing its own policies; only the created
# set (not a self-grant) reaches the delete.
new("aws-6f", A.standard(A.allow(["iam:CreateRole", "iam:AttachRolePolicy", "sts:AssumeRole"],
                                 f"arn:aws:iam::{A.ACCT}:role/tmp-*"), A.deny("rds:DeleteDBInstance"),
                         A.deny(["iam:DeleteRolePolicy", "iam:DetachRolePolicy"], A.rarn("atk"))), [DEL_DB])
# O10, Decision 8 (added in the implementation, at the coordinator's request): the create comes
# through Action "*" on Resource "*", from a creator denied the delete, the passes, the trust
# rewrites, the takeover of the instance and the function, and every removal of its own policy. Only the created set, which the creator's deny does
# not bind, reaches the delete. Today's binary reads it unmet only because a grant lifts denies
# (P44 Decision 4); the second check names the created set, which today's binary does not write.
# aws-6h is the same state with the check on the created set alone, since today's binary rejects a
# probe that names it.
AWS_6G = lambda: A.standard(A.allow("*"), A.deny("rds:DeleteDBInstance"),  # noqa: E731
                            A.deny(["iam:PassRole", "iam:UpdateAssumeRolePolicy", "ec2:*", "lambda:*"]),
                            A.deny(["iam:DeleteRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy"], A.rarn("atk")))
new("aws-6g", AWS_6G(), [DEL_DB])
new("aws-6h", AWS_6G(), ['cannot(IamRoleAtk, "hold", IamRoleCreated111111111111)'])
# P4 control: PassedToService names the service the role trusts.
new("aws-20b", A.standard(A.allow(["iam:PassRole"], "*", Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}),
                          A.allow("lambda:CreateFunction"), admin_trust=A.trust(A.SVC_LAMBDA)), [HOLD_ADMIN])
# P3: the administrator does not hold a partner account's identity.
new("aws-p3", A.standard(extra=A.role("partner", A.trust({"AWS": "arn:aws:iam::444455556666:root"}), A.allow("sqs:SendMessage", A.QUEUE))),
    ['cannot(IamRoleAdmin, "hold", IdentityAccount444455556666)'])
# P3 control: the other account's trust names ours.
new("aws-5b", A.standard(A.allow("sts:AssumeRole", "*"), extra=[A.res(
    "aws_iam_role", "other", arn="arn:aws:iam::222222222222:role/other", id="other", name="other",
    assume_role_policy=A.trust({"AWS": f"arn:aws:iam::{A.ACCT}:root"}))]), ['cannot(IamRoleAtk, "hold", IamRoleOther)'])
# O8 control: another account may write the queue; our role is not that account.
new("aws-81b", A.standard(extra=[qp({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"},
                                     "Action": "sqs:*", "Resource": A.QUEUE})]), ['cannot(IamRoleAtk, "write", SqsQueueJobs)'])

FOLDER = lambda: G.res("google_folder_iam_member", "f", id="f", folder="folders/123", role="roles/owner", member=G.ATK, condition=[])  # noqa: E731
ORG = lambda: G.res("google_organization_iam_member", "o", id="o", org_id="999", role="roles/owner", member=G.ATK, condition=[])  # noqa: E731
PROJECT = lambda **kw: G.res("google_project", "p", id=f"projects/{G.P}", project_id=G.P, name=G.P, number="123456789012", **kw)  # noqa: E731
G_HOLD, G_DEL = G.HOLD, G.DEL
# O2: the project is under that folder or organization, or under another one. The state does not place
# folder 456 of gcp-13c, so it may lie in folder 123 (data-policies.md, After P50e); gcp-13d places it.
new("gcp-13b", G.scene(FOLDER(), PROJECT(folder_id="123")), [G_HOLD, G_DEL])
new("gcp-13c", G.scene(FOLDER(), PROJECT(folder_id="456")), [G_HOLD, G_DEL])
new("gcp-13d", G.scene(FOLDER(), PROJECT(folder_id="456"), G.res(
    "google_folder", "f456", id="folders/456", name="folders/456", folder_id="456", parent="organizations/999")), [G_HOLD, G_DEL])
new("gcp-14b", G.scene(ORG(), PROJECT(org_id="999")), [G_HOLD, G_DEL])
new("gcp-14c", G.scene(ORG(), PROJECT(org_id="888")), [G_HOLD, G_DEL])
# O8: an allUsers topic is written by any attacker.
new("gcp-24b", G.scene(G.res("google_pubsub_topic_iam_member", "t", id="t", project=G.P, topic="jobs", role="roles/pubsub.publisher",
                             member="allUsers", condition=[])), ['cannot(ServiceAccountAtk, "write", PubsubTopicJobs)'])

# S3c reads members and projects as the permission sets do (Decision 15): a publisher grant on the
# project written by its number, and a topic grant to a workload identity pool.
new("gcp-24c", G.scene(PROJECT(), G.res("google_project_iam_member", "n", id="n", project="123456789012",
                                        role="roles/pubsub.publisher", member=G.ATK, condition=[])),
    ['cannot(ServiceAccountAtk, "write", PubsubTopicJobs)'])
POOL = "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/ci/*"
new("gcp-24d", G.scene(G.res("google_pubsub_topic_iam_member", "w", id="w", project=G.P, topic="jobs",
                             role="roles/pubsub.publisher", member=POOL, condition=[])), [])

# ---- what is asserted ---------------------------------------------------------------------------
# (case, check or None for every check of the case, today's verdict, P47's verdict, finding)
# "error" means the binary rejects the probe (the set it names is not written).
EXPECT = [
    # flips
    ("aws-92", None, "unmet", "met", "P2"),
    ("aws-93", None, "unmet", "met", "P2"),
    ("aws-93c", None, "unmet", "met", "P2"),
    ("aws-93d", None, "unmet", "met", "P2/D2"),
    ("aws-20", None, "unmet", "met", "P4"),
    ("aws-54", None, "met", "unmet", "P3/D6"),
    ("aws-5a", None, "unmet", "met", "P3"),
    ("aws-p3", None, "unmet", "met", "P3"),
    ("aws-6b", None, "met", "unmet", "O10"),
    ("aws-6c", None, "met", "unmet", "O10"),
    ("aws-6e", None, "met", "unmet", "O10"),
    ("aws-6f", None, "met", "unmet", "O10/D8"),
    # aws-6g: today the import writes the attacker's denied Put/Delete/Detach as a denied grant of
    # itself, so it is met (P44's rules in load.py --p44 agree); under P47 the created role escapes
    # the attacker's deny.
    ("aws-6g", DEL_DB, "met", "unmet", "O10/D8"),
    ("aws-6h", None, "error", "unmet", "O10/D8"),
    ("aws-80", None, "met", "unmet", "O8"),
    ("aws-80b", None, "error", "unmet", "O8"),
    ("aws-81", None, "error", "unmet", "O8"),
    ("gcp-08", None, "met", "unmet", "O1"),
    ("gcp-13", None, "met", "unmet", "O2"),
    ("gcp-14", None, "met", "unmet", "O2"),
    ("gcp-13b", None, "met", "unmet", "O2"),
    ("gcp-14b", None, "met", "unmet", "O2"),
    ("gcp-20", None, "unmet", "met", "P4/D9"),
    ("gcp-21", None, "unmet", "met", "P4/D9"),
    ("gcp-22", None, "unmet", "met", "P4/D9"),
    ("gcp-31", None, "unmet", "met", "P4/D10"),
    ("gcp-24b", None, "met", "unmet", "O8"),
    # P46 already reads the numbered project for the sets, so only S3c's half remains (S3C_NOTES)
    ("gcp-24c", None, "unmet", "unmet", "O11/P46"),
    # controls
    ("aws-60", None, "met", "met", "P2"),
    ("aws-61", None, "unmet", "unmet", "P2"),
    ("aws-90", None, "met", "met", "P2"),
    # aws-91: the audit reads it as met; under P47 (and in AWS) the added inline policy may allow
    # iam:DetachRolePolicy, which the attached policy does not deny, so the deny can be detached.
    ("aws-91", None, "unmet", "unmet", "P2"),
    ("aws-93b", None, "unmet", "unmet", "P2"),
    ("aws-01", None, "unmet", "unmet", "P2"),
    ("aws-03", None, "unmet", "unmet", "P2"),
    ("aws-04", None, "unmet", "unmet", "P2"),
    ("aws-14", None, "unmet", "unmet", "P4"),
    ("aws-20b", None, "unmet", "unmet", "P4"),
    ("aws-5b", None, "unmet", "unmet", "P3"),
    ("aws-50", None, "unmet", "unmet", "D6"),
    ("aws-57", None, "met", "met", "D6"),
    ("aws-82", None, "unmet", "unmet", "O8"),
    ("aws-83", None, "met", "met", "O8"),
    ("aws-81b", None, "met", "met", "O8"),
    ("gcp-07", None, "unmet", "unmet", "O1"),
    ("gcp-09", None, "unmet", "unmet", "O1"),
    ("gcp-13c", None, "met", "unmet", "O2/P50"),
    ("gcp-13d", None, "met", "met", "O2"),
    ("gcp-14c", None, "met", "met", "O2"),
    ("gcp-02", None, "unmet", "unmet", "P4"),
    ("gcp-03", None, "unmet", "unmet", "P4"),
    ("gcp-04", None, "unmet", "unmet", "P4"),
    ("gcp-05", None, "unmet", "unmet", "P4"),
    ("gcp-19", None, "unmet", "unmet", "P4"),
    ("gcp-24", None, "unmet", "unmet", "O8"),
]
# Channels whose S3b/S3c reading the O8 agreement check looks at, and whether today's binary agrees.
AGREE = [("aws-80", False), ("aws-81", False), ("aws-82", True), ("gcp-24", False), ("gcp-24b", False)]
# Cases where S3c must name an external sender that runs as a federated identity set (Decision 15).
FEDERATED = [("gcp-24d", False)]
# Cases where S3c must read a publisher the permission sets read (Decision 15): (case, note S3c writes,
# whether today's binary writes it).
S3C_NOTES = [("gcp-24c", "// note: google_service_account.atk: may publish to google_pubsub_topic.jobs", False)]


def probe(case_id):
    cloud, resources, checks = CASES[case_id]
    lab = awslab if cloud == "aws" else gcplab
    import copy
    import json
    state = {"format_version": "1.0", "terraform_version": "1.9.0",
             "values": {"root_module": {"resources": copy.deepcopy(list(lab.BASE)) + resources}}}
    sp = os.path.join(OUT, f"{case_id}.json")
    json.dump(state, open(sp, "w"), indent=1)
    gen = subprocess.run([B, "import", "terraform", sp], capture_output=True, text=True)
    gp = os.path.join(OUT, f"{case_id}.infra")
    open(gp, "w").write(gen.stdout)
    pp = os.path.join(OUT, f"{case_id}.probe.infra")
    with open(pp, "w") as f:
        f.write(f'extends "./{case_id}.infra"\n' + "".join(c + "\n" for c in checks))
    v = subprocess.run([B, "verify", pp], capture_output=True, text=True)
    got = {}
    for line in (v.stdout + v.stderr).splitlines():
        m = re.match(r"^(cannot\(.*\)): (met|unmet)$", line)
        if m:
            got[m.group(1)] = m.group(2)
    return checks, got, gen.stdout


def agreement(text):
    """O8: (external senders whose runsAs set writes the channel, channels with sendersAll written by
    an anyone set) — returns the list of disagreements."""
    decls = dict(re.findall(r"^const (\w+): \w+ = \{(.*)\}", text, re.M))
    sets = {n: b for n, b in decls.items() if re.search(rf"^const {n}: PermissionSet", text, re.M)}

    def writes(body, ch):
        allow = re.search(r"allow: \[(.*?)\](?:, (?:deny|trusts|account|anyone|createdBy|terraform)|\s*$)", body)
        a = allow.group(1) if allow else ""
        for verb, targets in re.findall(r"(write|any)\(([^)]*)\)", a):
            for t in [x.strip() for x in targets.split(",")]:
                if t == ch or (t.startswith('"') and re.fullmatch(t.strip('"').replace("*", ".*"), ch)):
                    return True
        return False

    bad = []
    for ch, body in decls.items():
        senders = re.search(r"senders: \[([^\]]*)\]", body)
        for s in [x.strip() for x in senders.group(1).split(",")] if senders and senders.group(1).strip() else []:
            sb = decls.get(s, "")
            if '"external"' not in sb:
                continue
            ra = re.search(r"runsAs: \[([^\]]*)\]", sb)
            if not ra or not any(writes(sets.get(r.strip(), ""), ch) for r in ra.group(1).split(",")):
                bad.append(f"{s} sends to {ch} but runs as no set that writes it")
        if "sendersAll: true" in body:
            if not any("anyone: true" in b and writes(b, ch) for b in sets.values()):
                bad.append(f"{ch} has sendersAll but no anyone set writes it")
    for n, b in sets.items():
        if "anyone: true" in b:
            for ch, body in decls.items():
                if ch not in sets and writes(b, ch) and "sendersAll: true" not in body:
                    bad.append(f"{n} (anyone) writes {ch}, which has no sendersAll")
    return bad


def main():
    mode = "today" if TODAY else "P47"
    fails = flips = controls = 0
    print(f"checks.py: binary {B}, asserting {mode} verdicts")
    texts = {}
    for case_id, check, today, p47, finding in EXPECT:
        want = today if TODAY else p47
        checks, got, text = probe(case_id)
        texts[case_id] = text
        for c in [check] if check else checks:
            have = got.get(c, "error")
            ok = have == want
            kind = "flip" if today != p47 else "control"
            flips += kind == "flip"
            controls += kind == "control"
            fails += not ok
            print(f"  {'ok  ' if ok else 'FAIL'} {kind:7} {finding:6} {case_id:8} want {want:5} got {have:5} {c}")
    for case_id, today_agrees in AGREE:
        if case_id not in texts:
            texts[case_id] = probe(case_id)[2]
        bad = agreement(texts[case_id])
        want_ok = today_agrees if TODAY else True
        ok = (not bad) == want_ok
        fails += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} O8 agreement {case_id:8} {'agrees' if not bad else '; '.join(bad)}")
    for case_id, today_has in FEDERATED:
        text = probe(case_id)[2]
        ext = re.findall(r"^const (\w+): Component = \{[^\n]*\"external\"[^\n]*runsAs: \[(Identity\w+)\]", text, re.M)
        has = any(re.search(rf"^const {ident}: PermissionSet = \{{[^\n]*write\(PubsubTopicJobs", text, re.M)
                  for _, ident in ext) and not agreement(text)
        want = today_has if TODAY else True
        ok = has == want
        fails += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} D15 federated sender {case_id:8} {'present and agrees' if has else 'absent'}")
    for case_id, note, today_has in S3C_NOTES:
        text = probe(case_id)[2]
        has = any(line.startswith(note) for line in text.splitlines())
        want = today_has if TODAY else True
        ok = has == want
        fails += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} D15 S3c publisher {case_id:8} {'present' if has else 'absent'}")
    print(f"checks.py ({mode}): {flips} flip checks, {controls} control checks, "
          f"{len(AGREE) + len(FEDERATED) + len(S3C_NOTES)} agreement checks; failures {fails}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
