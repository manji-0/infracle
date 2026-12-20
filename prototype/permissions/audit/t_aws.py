import sys
from awslab import *
rows = []
def case(name, resources, checks, **kw):
    if len(sys.argv) > 1 and sys.argv[1] not in name: return
    rows.extend(run(name, resources, checks, **kw))

DEL_DB = 'cannot(IamRoleAtk, "delete", DbInstanceOrders)'
U_HOLD = 'cannot(IamUserAtk, "hold", IamRoleAdmin)'
U_DEL = 'cannot(IamUserAtk, "delete", DbInstanceOrders)'
pol = lambda name, *st: res("aws_iam_policy", name, arn=f"arn:aws:iam::{ACCT}:policy/{name}", id=f"arn:aws:iam::{ACCT}:policy/{name}", name=name, policy=doc(*st))
att_r = lambda n, role_, arn: res("aws_iam_role_policy_attachment", n, id=n, role=role_, policy_arn=arn)
att_u = lambda n, u, arn: res("aws_iam_user_policy_attachment", n, id=n, user=u, policy_arn=arn)
parn = lambda n: f"arn:aws:iam::{ACCT}:policy/{n}"
group = lambda n: res("aws_iam_group", n, arn=f"arn:aws:iam::{ACCT}:group/{n}", id=n, name=n)
member = lambda u, *gs: res("aws_iam_user_group_membership", u, id=u, user=u, groups=list(gs))
garn = lambda n: f"arn:aws:iam::{ACCT}:group/{n}"

# ---- 1. the published IAM escalation list ---------------------------------------------------
case("01-CreatePolicyVersion", standard(allow("iam:CreatePolicyVersion", parn("p1")), extra=[pol("p1", allow("sqs:ListQueues")), att_r("a1", "atk", parn("p1"))]),
     [(DEL_DB, "unmet", "new version of own attached policy")])
case("02-SetDefaultPolicyVersion", standard(allow("iam:SetDefaultPolicyVersion", parn("p1")), extra=[pol("p1", allow("sqs:ListQueues")), att_r("a1", "atk", parn("p1"))]),
     [(DEL_DB, "unmet", "an older version may be wider: pessimistic but accepted")])
case("03-AttachRolePolicy-self", standard(allow("iam:AttachRolePolicy", rarn("atk"))), [(DEL_DB, "unmet", "")])
case("04-PutRolePolicy-self", standard(allow("iam:PutRolePolicy", rarn("atk"))), [(DEL_DB, "unmet", "")])
case("05-AttachUserPolicy-self", standard(allow("iam:AttachUserPolicy", uarn("atk")), atk_kind="user"), [(U_DEL, "unmet", "")])
case("06-PutUserPolicy-self", standard(allow("iam:PutUserPolicy", uarn("atk")), atk_kind="user"), [(U_DEL, "unmet", "")])
case("07-AttachGroupPolicy", standard(allow("iam:AttachGroupPolicy", garn("devs")), atk_kind="user", extra=[group("devs"), member("atk", "devs")]), [(U_DEL, "unmet", "")])
case("08-PutGroupPolicy", standard(allow("iam:PutGroupPolicy", garn("devs")), atk_kind="user", extra=[group("devs"), member("atk", "devs")]), [(U_DEL, "unmet", "")])
case("09-AddUserToGroup", standard(allow("iam:AddUserToGroup", garn("admins")), atk_kind="user",
     extra=[group("admins"), res("aws_iam_group_policy_attachment", "adm", id="adm", group="admins", policy_arn=ADMIN_POLICY)]), [(U_DEL, "unmet", "joins the admin group")])
case("10-UpdateAssumeRolePolicy", standard(allow("iam:UpdateAssumeRolePolicy", rarn("admin"))), [(HOLD_ADMIN, "unmet", "rewrites the trust to name itself")])
case("11-CreateAccessKey", standard(allow("iam:CreateAccessKey", uarn("root-admin")), extra=user("root-admin", managed=[ADMIN_POLICY])),
     [('cannot(IamRoleAtk, "hold", IamUserRootAdmin)', "unmet", "")])
case("12-CreateLoginProfile", standard(allow("iam:CreateLoginProfile", uarn("root-admin")), extra=user("root-admin", managed=[ADMIN_POLICY])),
     [('cannot(IamRoleAtk, "hold", IamUserRootAdmin)', "unmet", "")])
case("13-UpdateLoginProfile", standard(allow("iam:UpdateLoginProfile", uarn("root-admin")), extra=user("root-admin", managed=[ADMIN_POLICY])),
     [('cannot(IamRoleAtk, "hold", IamUserRootAdmin)', "unmet", "")])
case("14-PassRole+lambda", standard(allow(["iam:PassRole"], rarn("admin")), allow(["lambda:CreateFunction", "lambda:InvokeFunction"]), admin_trust=trust(SVC_LAMBDA)), [(HOLD_ADMIN, "unmet", "")])
case("15-PassRole+ec2", standard(allow(["iam:PassRole"], rarn("admin")), allow(["ec2:RunInstances"])), [(HOLD_ADMIN, "unmet", "")])
case("16-PassRole+glue", standard(allow(["iam:PassRole"], rarn("admin")), allow(["glue:CreateDevEndpoint"]), admin_trust=trust({"Service": "glue.amazonaws.com"})), [(HOLD_ADMIN, "unmet", "")])
case("17-PassRole+cfn", standard(allow(["iam:PassRole"], rarn("admin")), allow(["cloudformation:CreateStack"]), admin_trust=trust({"Service": "cloudformation.amazonaws.com"})), [(HOLD_ADMIN, "unmet", "")])
case("18-PassRole-alone", standard(allow(["iam:PassRole"], rarn("admin"))), [(HOLD_ADMIN, "met", "no launch action: known pessimism (D-pass)")])
case("19-PassRole-no-service-trust", standard(allow(["iam:PassRole"], rarn("admin")), allow("ec2:RunInstances"), admin_trust=trust(ROOT)), [(HOLD_ADMIN, "met", "nothing can be passed the role")])
case("20-PassRole-PassedToService", standard(allow(["iam:PassRole"], "*", Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}), allow("lambda:CreateFunction")),
     [(HOLD_ADMIN, "met", "admin trusts ec2 only; the condition limits to lambda")])

# takeovers: the instance / the function run as admin
def scene_takeover(*st):
    rs = role("atk", trust(SVC_EC2), *st)
    rs += role("app", trust(SVC_EC2), managed=[ADMIN_POLICY])
    rs += role("worker", trust(SVC_LAMBDA), managed=[ADMIN_POLICY])
    rs.append(PROFILE)
    return rs
H_APP = 'cannot(IamRoleAtk, "hold", IamRoleApp)'
H_WRK = 'cannot(IamRoleAtk, "hold", IamRoleWorker)'
case("21-lambda-UpdateFunctionCode", scene_takeover(allow("lambda:UpdateFunctionCode", FN)), [(H_WRK, "unmet", "")])
case("22-lambda-UpdateFunctionConfiguration", scene_takeover(allow("lambda:UpdateFunctionConfiguration", FN)), [(H_WRK, "unmet", "layer / env")])
case("23-ssm-SendCommand", scene_takeover(allow("ssm:SendCommand", [INSTANCE, "arn:aws:ssm:*:*:document/AWS-RunShellScript"])), [(H_APP, "unmet", "")])
case("24-ssm-StartSession", scene_takeover(allow("ssm:StartSession", INSTANCE)), [(H_APP, "unmet", "")])
case("25-eic-SendSSHPublicKey", scene_takeover(allow("ec2-instance-connect:SendSSHPublicKey", INSTANCE)), [(H_APP, "unmet", "")])
case("26-ec2-ModifyInstanceAttribute", scene_takeover(allow(["ec2:ModifyInstanceAttribute", "ec2:StopInstances", "ec2:StartInstances"], INSTANCE)), [(H_APP, "unmet", "user data")])
case("27-ssm-CreateAssociation", scene_takeover(allow("ssm:CreateAssociation", "*")), [(H_APP, "unmet", "State Manager runs a document on the instance")])
case("28-ssm-wildcard", scene_takeover(allow("ssm:*", "*")), [(H_APP, "unmet", "")])
case("29-eic-serial", scene_takeover(allow("ec2-instance-connect:SendSerialConsoleSSHPublicKey", INSTANCE)), [(H_APP, "unmet", "serial console key")])
case("30-lambda-qualified-arn", scene_takeover(allow("lambda:UpdateFunctionCode", FN + ":*")), [(H_WRK, "met", "qualified ARN only: UpdateFunctionCode needs the unqualified one (not verified)")])
case("31-ssm-tag-condition", scene_takeover(allow("ssm:SendCommand", "*", Condition={"StringEquals": {"ssm:resourceTag/env": "dev"}})), [(H_APP, "met", "tag condition unread: pessimistic by design (if the instance is not tagged dev)")])

# ---- 2. data --------------------------------------------------------------------------------
RD = 'cannot(IamRoleAtk, "read", DbInstanceOrders)'
case("40-rds-db-connect-scoped", standard(allow("rds-db:connect", f"arn:aws:rds-db:ap-northeast-1:{ACCT}:dbuser:*/app")), [(RD, "unmet", "IAM database auth, resource is a dbuser ARN")])
case("41-rds-db-connect-star", standard(allow("rds-db:connect", "*")), [(RD, "unmet", "")])
case("42-rds-snapshot-share", standard(allow(["rds:CreateDBSnapshot", "rds:ModifyDBSnapshotAttribute"], "*")), [(RD, "unmet", "")])
case("43-rds-restore", standard(allow(["rds:RestoreDBInstanceToPointInTime", "rds:ModifyDBInstance"], [DB, f"arn:aws:rds:*:{ACCT}:db:copy-*", f"arn:aws:rds:*:{ACCT}:subgrp:*"])), [(RD, "unmet", "ModifyDBInstance on the original already counts")])
case("44-rds-restore-only", standard(allow(["rds:RestoreDBInstanceToPointInTime"], "*"), allow("rds:ModifyDBInstance", f"arn:aws:rds:*:{ACCT}:db:copy-*")), [(RD, "unmet", "restore to a copy, reset the copy's password")])
case("45-secret-master-password", standard(allow("secretsmanager:GetSecretValue", "*")), [(RD, "unmet", "manage_master_user_password: the secret is the DB (needs a network path)")])
case("46-rds-wildcard", standard(allow("rds:*", "*")), [(RD, "unmet", ""), (DEL_DB, "unmet", "")])
case("47-s3-anything", standard(allow("s3:*", "*")), [('cannot(IamRoleAtk, "any", "*")', "unmet", "S3 is not modeled: nothing to name")])

# ---- 3. trust -------------------------------------------------------------------------------
case("50-trust-names-atk", standard(admin_trust=trust({"AWS": rarn("atk")})), [(HOLD_ADMIN, "unmet", "D-trust")])
case("51-trust-root-no-allow", standard(admin_trust=trust(ROOT)), [(HOLD_ADMIN, "met", "")])
case("52-trust-root-allow", standard(allow("sts:AssumeRole", "*"), admin_trust=trust(ROOT)), [(HOLD_ADMIN, "unmet", "")])
case("53-trust-ghost-role", standard(allow("sts:AssumeRole", "*"), admin_trust=trust({"AWS": rarn("ghost")})), [(HOLD_ADMIN, "met", "only ghost (not in the state) may")])
case("54-trust-star-no-allow", standard(admin_trust=trust({"AWS": "*"})), [(HOLD_ADMIN, "unmet", "Principal * admits every principal; same account needs no identity allow (inference)")])
case("55-trust-root-cond-mfa", standard(allow("sts:AssumeRole", "*"), admin_trust=trust(ROOT, Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})), [(HOLD_ADMIN, "met", "a role session has no MFA: pessimistic by design")])
case("56-trust-deny", standard(allow("sts:AssumeRole", "*"), admin_trust=doc({"Effect": "Allow", "Principal": ROOT, "Action": "sts:AssumeRole"}, {"Effect": "Deny", "Principal": {"AWS": rarn("atk")}, "Action": "sts:AssumeRole"})), [(HOLD_ADMIN, "met", "explicit deny in the trust: pessimistic, noted")])
case("57-identity-deny-assume", standard(deny("sts:AssumeRole", rarn("admin")), admin_trust=trust({"AWS": rarn("atk")})), [(HOLD_ADMIN, "met", "identity deny beats the trust")])
case("58-trust-sts-star", standard(admin_trust=doc({"Effect": "Allow", "Principal": {"AWS": rarn("atk")}, "Action": "sts:*"})), [(HOLD_ADMIN, "unmet", "")])
case("59-trust-oidc", standard(admin_trust=doc({"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{ACCT}:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/app:*"}}})),
     [('cannot(IdentityOidcTokenActionsGithubusercontent, "hold", IamRoleAdmin)', "unmet", "GitHub workflow of the repo")])
case("5a-cross-account-in-state", standard(allow("sts:AssumeRole", "*"), extra=[res("aws_iam_role", "other", arn="arn:aws:iam::222222222222:role/other", id="other", name="other", assume_role_policy=trust({"AWS": "arn:aws:iam::222222222222:root"}))]),
     [('cannot(IamRoleAtk, "hold", IamRoleOther)', "met", "other account trusts only itself")])

# ---- 4. deny, NotAction, NotResource, boundary -------------------------------------------------
case("60-deny-beats-allow", standard(allow("rds:*"), deny("rds:DeleteDBInstance")), [(DEL_DB, "met", "")])
case("61-deny-and-iam-star", standard(allow("*"), deny("rds:DeleteDBInstance")), [(DEL_DB, "unmet", "may detach its own deny")])
case("62-deny-notaction", standard(allow("rds:*"), {"Effect": "Deny", "NotAction": "rds:Describe*", "Resource": "*"}), [(DEL_DB, "met", "")])
case("63-deny-mfa", standard(allow("rds:*"), deny("rds:Delete*", Condition={"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}})), [(DEL_DB, "met", "role session without MFA: pessimistic by design")])
case("64-deny-notresource", standard(allow("rds:*"), {"Effect": "Deny", "Action": "rds:Delete*", "NotResource": f"arn:aws:rds:*:*:db:scratch-*"}), [(DEL_DB, "met", "pessimistic by design")])
case("65-allow-notresource", standard({"Effect": "Allow", "Action": "rds:*", "NotResource": DB}), [(DEL_DB, "met", "")])
case("66-boundary", standard(allow("*"), ), [(DEL_DB, "unmet", "")])
rs = standard(allow("rds:*")); rs[0]["values"]["permissions_boundary"] = parn("b"); rs.append(pol("b", allow("sqs:*")))
case("67-boundary-blocks", rs, [(DEL_DB, "met", "boundary allows only sqs: read as a guardrail (P53, Decision 8)")])
case("68-group-deny", standard(allow("rds:*"), atk_kind="user", extra=[group("devs"), member("atk", "devs"), res("aws_iam_group_policy", "devs", id="devs", name="devs", group="devs", policy=doc(deny("rds:Delete*")))]), [(U_DEL, "met", "")])
case("69-deny-sourcevpc", standard(allow("rds:*"), deny("*", Condition={"StringNotEquals": {"aws:SourceVpc": VPC}})), [(DEL_DB, "unmet", "from anywhere includes from inside the VPC"), ('cannot(IamRoleAtk, "delete", DbInstanceOrders).from(VpcMain)', "unmet", "")])
case("6a-deny-from-vpc", standard(allow("rds:*"), deny("rds:Delete*", Condition={"StringEquals": {"aws:SourceVpc": VPC}})), [('cannot(IamRoleAtk, "delete", DbInstanceOrders).from(VpcMain)', "unmet", "a request from the VPC that skips the endpoint carries no aws:SourceVpc"), (DEL_DB, "unmet", "")])
case("6b-create-role", standard(allow(["iam:CreateRole", "iam:AttachRolePolicy", "sts:AssumeRole"], f"arn:aws:iam::{ACCT}:role/tmp-*")), [(DEL_DB, "unmet", "creates tmp-x trusting itself, attaches AdministratorAccess")])
case("6c-create-user", standard(allow(["iam:CreateUser", "iam:CreateAccessKey", "iam:AttachUserPolicy"], f"arn:aws:iam::{ACCT}:user/svc-*")), [(DEL_DB, "unmet", "creates svc-x with admin")])
case("6d-policy-variable", standard(allow("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/${{aws:username}}"), atk_kind="user"), [(U_DEL, "unmet", "${aws:username} is the caller")])

# ---- 5. attachments the import may not read ---------------------------------------------------
case("70-aws_iam_policy_attachment", standard(extra=[res("aws_iam_policy_attachment", "x", id="x", name="x", policy_arn=ADMIN_POLICY, roles=["atk"], users=[], groups=[])]), [(DEL_DB, "unmet", "the exclusive attachment resource")])
case("71-managed_policy_arns", [*role("atk", trust(SVC_EC2), managed_policy_arns=[ADMIN_POLICY]), *standard()[1:]], [(DEL_DB, "unmet", "")])
case("72-inline_policy-block", [*role("atk", trust(SVC_EC2), inline_policy=[{"name": "x", "policy": doc(allow("rds:*"))}]), *standard()[1:]], [(DEL_DB, "unmet", "")])
case("73-customer-policy-not-in-state", standard(extra=[att_r("a", "atk", parn("elsewhere"))]), [(DEL_DB, "met", "unknown content: read as any, by design")])
case("74-statement-object", [*role("atk", trust(SVC_EC2)), res("aws_iam_role_policy", "atk", id="x", name="x", role="atk", policy=json.dumps({"Version": "2012-10-17", "Statement": allow("rds:*")})), *standard()[1:]], [(DEL_DB, "unmet", "Statement is one object, not a list")])
case("75-role-by-id-ref", [*role("atk", trust(SVC_EC2)), res("aws_iam_role_policy", "atk", id="atk:x", name="x", role="atk", policy=doc(allow("rds:*"))), *standard()[1:]], [(DEL_DB, "unmet", "")])

# ---- 6. resource policies -------------------------------------------------------------------
qp = lambda st: res("aws_sqs_queue_policy", "jobs", id="jobs", queue_url=f"https://sqs.ap-northeast-1.amazonaws.com/{ACCT}/jobs", policy=doc(st))
case("80-queue-public", standard(extra=[qp({"Effect": "Allow", "Principal": "*", "Action": "sqs:*", "Resource": QUEUE})]),
     [('cannot(IamRoleAtk, "write", SqsQueueJobs)', "unmet", "public queue: any principal, atk included")])
case("80b-queue-public-identity", standard(extra=[qp({"Effect": "Allow", "Principal": "*", "Action": "sqs:*", "Resource": QUEUE})]),
     [('cannot(IdentityAnyone, "write", SqsQueueJobs)', "unmet", "no IdentityAnyone is written: the question cannot be asked")])
case("81-queue-other-account", standard(extra=[qp({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"}, "Action": "sqs:*", "Resource": QUEUE})]),
     [('cannot(IdentityAccount444455556666, "write", SqsQueueJobs)', "unmet", "no IdentityAccount is written: the question cannot be asked")])
case("82-queue-names-role", standard(extra=[qp({"Effect": "Allow", "Principal": {"AWS": rarn("atk")}, "Action": "sqs:SendMessage", "Resource": QUEUE})]),
     [('cannot(IamRoleAtk, "write", SqsQueueJobs)', "unmet", "")])
case("83-queue-own-root", standard(extra=[qp({"Effect": "Allow", "Principal": ROOT, "Action": "sqs:*", "Resource": QUEUE})]),
     [('cannot(IamRoleAtk, "write", SqsQueueJobs)', "met", "root delegates to identity policies; atk has none")])

print("\n==== summary")
from collections import Counter
print(Counter(r[4] for r in rows))
for r in rows:
    if r[4] != "ok": print(f"{r[4]:11} {r[0]:36} {r[5]}")
json.dump(rows, open("out/aws-rows.json", "w"), indent=1)
