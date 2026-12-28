"""What `can` says of an imported state, one case for each class of mark (docs/permission-questions.md, Decision 2).

Each case is a small Terraform state with one thing in it that the state proves, or does not. The binary
imports it, and semantics.py answers `can` on the import as the binary wrote it: no mark is added here. Three
more readings are asked for the same case:

- the import without its marks (marks.py takes them out), read as proven: `met` wherever a mark matters, or
  the case shows nothing;
- the same, read as the old import it looks like: `not decided`;
- the verdict of `cannot`, which the marks must not change: `unmet` where somebody may do it.

`rests` is a part of what `can` says the verdict rests on, so a case that is not decided for another reason fails.

Run: python3 prototype/permissions/language/imports.py [BINARY] [-v]
sound.py asks the same of random states, against the rules of the providers.
"""
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import load as N  # noqa: E402
import marks  # noqa: E402
import sound as W  # noqa: E402

A, R, ARN = W.A, W.R, W.ARN
res, doc, grant = W.res, W.doc, W.grant
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
NO_MFA = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
ROOT = {"AWS": f"arn:aws:iam::{A}:root"}
FULL = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def deny(action, on="*", **more):
    return {"Effect": "Deny", "Action": action, "Resource": on, **more}


def role(name, *statements, trust=None, shown=True, boundary="", managed=()):
    arn = f"arn:aws:iam::{A}:role/{name}"
    policy = json.dumps(doc(*statements))
    own = dict(inline_policy=[{"name": "p", "policy": policy}] if statements else [], managed_policy_arns=list(managed)) if shown else {}
    trust = trust or [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}]
    out = [res("aws_iam_role", name, arn=arn, id=name, name=name, path="/", assume_role_policy=json.dumps(doc(*trust)),
               permissions_boundary=boundary, **own)]
    return out + ([res("aws_iam_role_policy", name, id=f"{name}:p", name="p", role=name, policy=policy)] if statements else [])


def policy(name, *statements):
    arn = f"arn:aws:iam::{A}:policy/{name}"
    return res("aws_iam_policy", name.replace("-", "_"), arn=arn, id=arn, name=name, policy=json.dumps(doc(*statements)))


def abroad(name, *statements, **more):
    """The same of another account."""
    return json.loads(json.dumps(role(name, *statements, **more)).replace(f"{A}:role/{name}", f"{W.B}:role/{name}"))


def user(*statements):
    return [res("aws_iam_user", "usr", arn=f"arn:aws:iam::{A}:user/usr", id="usr", name="usr", path="/", permissions_boundary=""),
            res("aws_iam_user_policy", "usr", id="usr:p", name="p", user="usr", policy=json.dumps(doc(*statements)))]


DB = res("aws_db_instance", "orders", arn=ARN["db"], id="db-1", identifier="orders", engine="postgres", region=R, availability_zone=R + "a",
         multi_az=False, kms_key_id="", master_user_secret=[], replicate_source_db="")
QUEUE = res("aws_sqs_queue", "jobs", arn=ARN["queue"], id=f"https://sqs.{R}.amazonaws.com/{A}/jobs", name="jobs", region=R,
            url=f"https://sqs.{R}.amazonaws.com/{A}/jobs", policy="", kms_master_key_id="")
FUNCTION = res("aws_lambda_function", "worker", arn=ARN["function"], id="worker", function_name="worker", region=R,
               role=f"arn:aws:iam::{A}:role/mid", runtime="python3.13", handler="w.h", environment=[], vpc_config=[], kms_key_arn="",
               source_kms_key_arn="")


PROFILE = res("aws_iam_instance_profile", "atk", arn=f"arn:aws:iam::{A}:instance-profile/atk", id="atk", name="atk", role="atk")
FOR_EC2 = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}


def machine(metadata):
    return res("aws_instance", "web", arn=f"arn:aws:ec2:{R}:{A}:instance/i-1", id="i-1", ami="ami-1", instance_type="t3.micro", region=R,
               availability_zone=R + "a", subnet_id="", vpc_security_group_ids=[], iam_instance_profile="atk",
               metadata_options=[{"http_endpoint": metadata}])


def table(**more):
    return res("aws_dynamodb_table", "carts", arn=ARN["table"], id="carts", name="carts", region=R, hash_key="id", server_side_encryption=[],
               replica=[], stream_enabled=False, **more)


def secret(key="", **more):
    return res("aws_secretsmanager_secret", "login", arn=ARN["secret"], id=ARN["secret"], name="login", region=R, policy="",
               kms_key_id=key, replica=[], **more)


def key(*statements, **more):
    return res("aws_kms_key", "main", **{**dict(arn=ARN["key"], id=ARN["key"].split("/")[1], key_id=ARN["key"].split("/")[1], region=R,
                                               multi_region=False, key_usage="ENCRYPT_DECRYPT", is_enabled=True,
                                               policy=json.dumps(doc(*statements))), **more})


def bucket(policy="", versioning=None):
    out = [res("aws_s3_bucket", "data", arn=ARN["bucket"], id="data", bucket="data", region=R, policy=policy,
               server_side_encryption_configuration=[], replication_configuration=[], versioning=[]),
           res("aws_s3_bucket_ownership_controls", "data", id="data", bucket="data", rule=[{"object_ownership": "BucketOwnerEnforced"}]),
           res("aws_s3_bucket_public_access_block", "data", id="data", bucket="data", block_public_acls=True, ignore_public_acls=True,
               block_public_policy=True, restrict_public_buckets=True)]
    return out


KMS_ROOT = {"Effect": "Allow", "Principal": ROOT, "Action": "kms:*", "Resource": "*"}
ORG = [[doc(FULL)], [doc(FULL)], [doc(FULL)]]
WORD = f"override AwsAccount{A} {{ noUnseenDenials: true }}"
ATTACHED = res("aws_organizations_policy_attachment", "x", id=f"{A}:p-x", policy_id="p-x", target_id=A)
NO_RDS = res("aws_organizations_policy", "x", id="p-x", name="x", type="SERVICE_CONTROL_POLICY", content=json.dumps(doc(deny("rds:*"))))


def with_policy(resource, text):
    return dict(resource, values=dict(resource["values"], policy=text))


DELETE = grant("db", "delete")
MINE = f"override S3BucketData {{ account: AwsAccount{A} }}"
MID = f"arn:aws:iam::{A}:role/mid"
ATK = {"AWS": f"arn:aws:iam::{A}:role/atk"}
TO_MID_B = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{W.B}:role/mid"}
TO_MID = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": ATK}
MID_B = abroad("mid", trust=[TO_MID])


def queue_for_b():
    """The queue, whose policy lets a role of another account in."""
    lets = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{W.B}:role/atk"}, "Action": "sqs:*", "Resource": ARN["queue"]}
    return dict(QUEUE, values={**QUEUE["values"], "policy": json.dumps(doc(lets))})


def subnet(name, cidr):
    return res("aws_subnet", name, id=f"subnet-{name}", arn=f"arn:aws:ec2:{R}:{A}:subnet/subnet-{name}", vpc_id="vpc-1", cidr_block=cidr,
               availability_zone=R + "a", region=R, tags={}, tags_all={})


VPC = [res("aws_vpc", "main", id="vpc-1", arn=f"arn:aws:ec2:{R}:{A}:vpc/vpc-1", cidr_block="10.0.0.0/16", region=R, tags={}, tags_all={}),
       subnet("a", "10.0.1.0/24"), res("aws_db_subnet_group", "db", id="db", name="db", subnet_ids=["subnet-a"], region=R),
       res("aws_security_group", "db", id="sg-1", arn=f"arn:aws:ec2:{R}:{A}:security-group/sg-1", name="db", vpc_id="vpc-1", region=R, egress=[], tags={},
           ingress=[{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/16"], "ipv6_cidr_blocks": [], "prefix_list_ids": [],
                     "security_groups": [], "self": False, "description": ""}])]


def scps(*denies):
    return [[doc(FULL), *(doc(d) for d in denies)], [doc(FULL)], [doc(FULL)]]


NOTHING_UNSEEN = f"override AwsAccount{A} {{ noUnseenDenials: true }}"
ROLE, USR, DBI, FN = "IamRoleAtk", "IamUserUsr", "DbInstanceOrders", "LambdaFunctionWorker"
AWS = [
    # name, resources, the levels of the organization (None: in no state), overrides, question, verdict, rests on, truth
    ("plain", [DB, *role("atk", DELETE)], ORG, [], (ROLE, "delete", DBI), "met", "", "yes"),
    ("organization", [DB, *role("atk", DELETE)], None, [], (ROLE, "delete", DBI), "not decided", "UnreadGuardrails",
     "yes, unless a service control policy that no state shows denies it"),
    ("organization-settled-by-hand", [DB, *role("atk", DELETE)], None, ["override UnreadGuardrails { deny: [] }"], (ROLE, "delete", DBI), "met", "",
     "yes, as the model says"),
    ("organization-claimed", [DB, *role("atk", DELETE)], None, [NOTHING_UNSEEN], (ROLE, "delete", DBI), "met", "", "yes, as the model says"),
    ("claimed-user", [DB, *user(DELETE)], None, [NOTHING_UNSEEN], (USR, "delete", DBI), "not decided", "UnreadAttachments",
     "yes, unless another state attaches a policy that denies it"),
    ("claimed-trust", [DB, *role("mid", DELETE, trust=[TO_MID, {"Effect": "Deny", "Action": "sts:*", "Principal": "*", "Condition": NO_MFA}]), *role("atk")],
     None, [NOTHING_UNSEEN], (ROLE, "hold", "IamRoleMid"), "not decided", "UnreadTrusts", "only with a second factor"),
    ("claimed-function", [FUNCTION, *role("mid"), *role("atk", grant("function", "write"))], None, [NOTHING_UNSEEN], (ROLE, "write", FN), "met", "",
     "yes, as the model says"),
    ("claimed-partial-deny", [FUNCTION, *role("mid"), *role("atk", grant("function", "write", "lambda:*"), deny("lambda:UpdateFunctionCode", ARN["function"]))],
     None, [NOTHING_UNSEEN], (ROLE, "write", FN), "not decided", "IamRolePolicyAtk.deny", "it may change the settings and not the code"),
    ("claimed-scp", [DB, *role("atk", DELETE)], scps(deny("rds:*", Condition=NO_MFA)), [NOTHING_UNSEEN], (ROLE, "delete", DBI), "not decided", "Scp",
     "only with a second factor"),
    ("claimed-other-account", [queue_for_b(), *abroad("atk", grant("queue", "read"))], None, [NOTHING_UNSEEN], (ROLE, "read", "SqsQueueJobs"), "not decided",
     "UnreadGuardrails3", "yes, unless a service control policy of the other account denies it"),
    ("scp", [DB, *role("atk", DELETE)], scps(deny("rds:*", Condition=NO_MFA)), [], (ROLE, "delete", DBI), "not decided", "Scp",
     "only with a second factor"),
    ("scp-notresource", [DB, *role("atk", DELETE)], scps({"Effect": "Deny", "Action": "rds:*", "NotResource": "arn:aws:rds:*:*:db:other"}), [],
     (ROLE, "delete", DBI), "not decided", "Scp", "no"),
    ("purge", [QUEUE, *role("atk", grant("queue", "delete", "sqs:PurgeQueue"))], ORG, [], (ROLE, "delete", "SqsQueueJobs"), "not decided",
     "IamRoleAtk.allow", "no: it empties the queue, and the queue is still there"),
    ("no-purge", [QUEUE, *role("atk", grant("queue", "delete", "sqs:*"), deny("sqs:PurgeQueue"))], ORG, [], (ROLE, "delete", "SqsQueueJobs"),
     "met", "", "yes, by sqs:DeleteQueue"),
    ("mfa", [DB, *role("atk", dict(DELETE, Condition=MFA))], ORG, [], (ROLE, "delete", DBI), "not decided", "IamRoleAtk.allow", "only with a second factor"),
    ("deny-without-mfa", [DB, *role("atk", DELETE, deny("rds:*", Condition=NO_MFA))], ORG, [], (ROLE, "delete", DBI), "not decided", "IamRoleAtk.deny",
     "only with a second factor"),
    ("deny-notresource", [DB, *role("atk", DELETE, {"Effect": "Deny", "Action": "rds:*", "NotResource": "arn:aws:rds:*:*:db:other"})], ORG, [],
     (ROLE, "delete", DBI), "not decided", "IamRoleAtk.deny", "no"),
    ("snapshot", [DB, *role("atk", grant("db", "delete", "rds:CreateDBSnapshot"))], ORG, [], (ROLE, "read", DBI), "not decided",
     "IamRoleAtk.allow", "no: it copies the data to a place this role cannot read"),
    ("two-actions", [DB, *role("atk", dict(DELETE, Action=["rds:ModifyDBInstance", "rds:DeleteDBInstance"]))], ORG, [], (ROLE, "delete", DBI), "met", "", "yes"),
    ("two-statements", [DB, *role("atk", dict(DELETE, Condition=MFA), DELETE)], ORG, [], (ROLE, "delete", DBI), "met", "", "yes, by the second"),
    ("star", [QUEUE, *role("atk", FULL)], ORG, [], (ROLE, "read", "SqsQueueJobs"), "met", "", "yes"),
    ("partial-deny", [FUNCTION, *role("mid"), *role("atk", grant("function", "write", "lambda:*"), deny("lambda:UpdateFunctionCode", ARN["function"]))],
     ORG, ["override UnreadPolicies { deny: [] }"], (ROLE, "write", FN), "not decided", "IamRolePolicyAtk.deny", "it may change the settings and not the code"),
    ("function-policy", [FUNCTION, *role("mid"), *role("atk", grant("function", "write"))], ORG, [], (ROLE, "write", FN), "not decided", "UnreadPolicies",
     "yes, unless the policy of the function denies it"),
    ("function-policy-settled", [FUNCTION, *role("mid"), *role("atk", grant("function", "write"))], ORG, ["override UnreadPolicies { deny: [] }"],
     (ROLE, "write", FN), "met", "", "yes, as the model says"),
    # The model says that no denial is missing which no state shows. The state holds a trace of each of these.
    ("word", [FUNCTION, DB, *role("mid"), *role("atk", grant("function", "write"))], None, [WORD], (ROLE, "write", FN), "met", "", "yes, as the model says"),
    ("word-policy-unread", [with_policy(QUEUE, "{oops"), *role("atk", grant("queue", "delete"))], None, [WORD], (ROLE, "delete", "SqsQueueJobs"),
     "not decided", "UnreadPolicyOfSqsQueueJobs", "unless the policy that nobody can read denies it"),
    ("word-key-unread", [with_policy(key(KMS_ROOT), None), *role("atk", grant("key", "delete"))], None, [WORD], (ROLE, "delete", "KmsKeyMain"),
     "not decided", "UnreadPolicyOfKmsKeyMain", "yes, if the policy of the key lets it"),
    ("word-attachment", [DB, *role("atk", DELETE), ATTACHED], None, [WORD], (ROLE, "delete", DBI), "not decided", "UnreadGuardrails",
     "unless the policy that is attached denies it"),
    ("word-scp-in-no-known-place", [DB, *role("atk", DELETE), ATTACHED, NO_RDS], None, [WORD], (ROLE, "delete", DBI), "not decided", "UnreadGuardrails", "no"),
    ("prefix", [*bucket(), *role("atk", dict(grant("bucket", "read"), Resource="arn:aws:s3:::data/public/*"))], ORG, [MINE], (ROLE, "read", "S3BucketData"),
     "not decided", "IamRoleAtk.allow", "one prefix of it"),
    ("bucket", [*bucket(), *role("atk", grant("bucket", "read"))], ORG, [MINE], (ROLE, "read", "S3BucketData"), "met", "", "yes"),
    ("bucket-of-whom", [*bucket(), *role("atk", grant("bucket", "read"))], ORG, [], (ROLE, "read", "S3BucketData"), "not decided", "account",
     "yes, if the bucket is of the same account"),
    ("bucket-of-another-account", [*bucket(), *role("mid"), *abroad("atk", grant("bucket", "read"))], ORG, [MINE],
     (ROLE, "read", "S3BucketData"), "not decided", "account", "no: the owner of the bucket does not let it"),
    ("key-of-another-account", [key(KMS_ROOT, {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{W.B}:role/atk"}, "Action": "kms:*", "Resource": "*"}),
                                *abroad("atk", grant("key", "delete"))], ORG, [],
     (ROLE, "delete", "KmsKeyMain"), "not decided", "IamRoleAtk.allow", "no: only the account of a key deletes it"),
    ("bucket-policy", [*bucket(json.dumps(doc({"Effect": "Deny", "Action": "s3:*", "Resource": ARN["bucket"] + "/*", "NotPrincipal": {"AWS": MID}}))),
                       *role("mid"), *role("atk", grant("bucket", "read"))], ORG, [MINE], (ROLE, "read", "S3BucketData"), "not decided", "UnreadDeniesOf", "no"),
    ("objects-one-by-one", [*bucket(), *role("atk", grant("bucket", "read", "s3:DeleteObject"))], ORG, [MINE], (ROLE, "delete", "S3BucketData"), "not decided",
     "IamRoleAtk.allow", "the objects, and not the bucket"),
    ("items-one-by-one", [table(), *role("atk", grant("table", "delete", "dynamodb:DeleteItem"))], ORG,
     ["override UnreadPolicies { deny: [] }"], (ROLE, "delete", "DynamodbTableCarts"), "not decided", "IamRoleAtk.allow", "the items, and not the table"),
    ("variable", [QUEUE, *role("atk", dict(grant("queue", "read"), Resource=ARN["queue"][:-1] + "${aws:PrincipalTag/last}"))], ORG, [],
     (ROLE, "read", "SqsQueueJobs"), "unmet", "", "only with a tag that makes it the name of the queue"),
    ("boundary-elsewhere", [DB, *role("atk", DELETE, boundary=f"arn:aws:iam::{A}:policy/limit")], ORG, [], (ROLE, "delete", DBI), "not decided",
     "IamRoleAtk.deny", "yes, if the boundary allows it"),
    ("boundary", [DB, *role("atk", DELETE, boundary=f"arn:aws:iam::{A}:policy/limit"), policy("limit", FULL)], ORG, [], (ROLE, "delete", DBI), "met", "", "yes"),
    ("boundary-under-mfa", [DB, *role("atk", DELETE, boundary=f"arn:aws:iam::{A}:policy/limit"), policy("limit", dict(FULL, Condition=MFA))], ORG, [],
     (ROLE, "delete", DBI), "not decided", "BoundaryAtk.deny", "only with a second factor"),
    ("policy-elsewhere", [DB, *role("atk", DELETE, managed=[f"arn:aws:iam::{A}:policy/more"])], ORG, [], (ROLE, "delete", DBI), "not decided",
     "IamRoleAtk.deny", "yes, unless that policy denies it"),
    ("role-not-refreshed", [DB, *role("atk", DELETE, shown=False)], ORG, [], (ROLE, "delete", DBI), "not decided", "UnreadAttachments",
     "yes, unless another state attaches a policy that denies it"),
    ("user", [DB, *user(DELETE)], ORG, [], (USR, "delete", DBI), "not decided", "UnreadAttachments", "the same"),
    ("user-settled", [DB, *user(DELETE)], ORG, ["override UnreadAttachmentsOfUsers { deny: [] }"], (USR, "delete", DBI), "met", "", "yes, as the model says"),
    ("user-settled-beside-a-deny", [DB, *user(DELETE, deny("rds:*", Condition=NO_MFA))], ORG, ["override UnreadAttachmentsOfUsers { deny: [] }"], (USR, "delete", DBI),
     "not decided", "IamUserUsr", "only with a second factor"),
    ("user-settled-beside-a-deny-of-all", [DB, *user(DELETE, deny("*", Condition=NO_MFA))], ORG, ["override UnreadAttachmentsOfUsers { deny: [] }"],
     (USR, "delete", DBI), "not decided", "IamUserUsr", "only with a second factor"),
    ("instance", [DB, PROFILE, machine("enabled"), *role("atk", DELETE)], ORG, [], ("InstanceWeb", "delete", DBI), "met", "", "yes"),
    ("instance-without-metadata", [DB, PROFILE, machine("disabled"), *role("atk", DELETE)], ORG, [], ("InstanceWeb", "delete", DBI), "not decided",
     "InstanceWeb.runsAs", "no: nothing on it gets the credentials of the role"),
    ("instance-of-a-role-for-lambda", [DB, PROFILE, machine("enabled"), *role("atk", DELETE, trust=[dict(FOR_EC2, Principal={"Service": "lambda.amazonaws.com"})])],
     ORG, [], ("InstanceWeb", "delete", DBI), "not decided", "InstanceWeb.runsAs", "no: EC2 may not assume the role"),
    ("trust", [DB, *role("mid", DELETE, trust=[TO_MID]), *role("atk")], ORG, [], (ROLE, "delete", DBI), "met", "", "yes, by the role"),
    ("trust-under-mfa", [DB, *role("mid", DELETE, trust=[dict(TO_MID, Condition=MFA)]), *role("atk")], ORG, [], (ROLE, "hold", "IamRoleMid"), "not decided",
     "IamRoleMid.trusts", "only with a second factor"),
    ("trust-denies", [DB, *role("mid", DELETE, trust=[TO_MID, {"Effect": "Deny", "Action": "sts:*", "Principal": "*", "Condition": NO_MFA}]), *role("atk")],
     ORG, [], (ROLE, "delete", DBI), "not decided", "UnreadTrusts", "only with a second factor"),
    ("trust-of-all", [DB, *role("mid", DELETE, trust=[dict(TO_MID, Principal="*")]), *role("atk")], ORG, [], (ROLE, "delete", DBI), "not decided",
     "IdentityAnyone.allow", "yes, if nothing denies it"),
    ("key", [key(KMS_ROOT), secret(ARN["key"]), *role("atk", grant("secret", "read"), grant("key", "read"))], ORG, [],
     (ROLE, "read", "SecretsmanagerSecretLogin"), "met", "", "yes"),
    ("key-missing", [key(KMS_ROOT), secret(ARN["key"]), *role("atk", grant("secret", "read"))], ORG, [],
     (ROLE, "read", "SecretsmanagerSecretLogin"), "not decided", "encryptedWith", "no: the key does not let it"),
    ("key-policy-under-mfa", [key(dict(KMS_ROOT, Condition=MFA)), *role("atk", grant("key", "read"))], ORG, [], (ROLE, "read", "KmsKeyMain"), "not decided",
     "KmsKeyMain.admits", "only with a second factor"),
    ("key-that-signs", [key(KMS_ROOT, key_usage="SIGN_VERIFY"), *role("atk", grant("key", "read"))], ORG, [], (ROLE, "read", "KmsKeyMain"), "not decided",
     "IamRoleAtk.allow", "no: the key signs"),
    ("login", [DB, secret(), *role("atk", grant("secret", "read"))], ORG, [], (ROLE, "hold", "DbInstanceOrdersLogin"), "not decided",
     "SecretsmanagerSecretLogin.unlocks", "yes, if the secret holds its password, which the state does not show"),
    ("login-route", [DB, secret(), *role("atk", grant("secret", "read"))], ORG, ["override SecretsmanagerSecretLogin { unlocks: [DbInstanceOrdersLogin] }"],
     (ROLE, "read", DBI), "not decided", "route", "yes, from where the network lets it in, and the state names no network"),
    # A security group that lets a network in on another port. The import reads no port, and the packet of the login is dropped.
    ("login-behind-another-port", [*VPC, dict(DB, values={**DB["values"], "db_subnet_group_name": "db", "vpc_security_group_ids": ["sg-1"]}), secret(),
                                   *role("atk", grant("secret", "read"))], ORG,
     ["override SecretsmanagerSecretLogin { unlocks: [DbInstanceOrdersLogin] }"], (ROLE, "read", DBI, "SubnetA"), "not decided", "route", "no: port 22 only"),
    ("boundary-elsewhere-and-another-account", [queue_for_b(), *abroad("atk", grant("queue", "read"), boundary=f"arn:aws:iam::{A}:policy/limit")], ORG, [],
     (ROLE, "read", "SqsQueueJobs"), "not decided", "IamRoleAtk.deny", "yes, if the boundary allows it"),
    ("boundary-elsewhere-and-a-role-of-another-account", [*role("atk", TO_MID_B, boundary=f"arn:aws:iam::{A}:policy/limit"), *MID_B], ORG, [],
     (ROLE, "hold", "IamRoleMid"), "not decided", "IamRoleAtk.deny", "yes, if the boundary allows it"),
    ("another-account", [queue_for_b(), *abroad("atk", grant("queue", "read"))], ORG, [], (ROLE, "read", "SqsQueueJobs"), "met", "", "yes: both sides allow it"),
]
P, NUMBER = W.P, W.NUMBER
SQL = res("google_sql_database_instance", "orders", "google", name="orders", id="orders", project=P, region="asia-northeast1",
          database_version="POSTGRES_16", master_instance_name=None, replica_names=[], deletion_protection=False,
          settings=[{"availability_type": "ZONAL", "tier": "db-f1-micro", "ip_configuration": []}])


def account(name, **more):
    email = f"{name}@{P}.iam.gserviceaccount.com"
    return res("google_service_account", name, "google", account_id=name, email=email, project=P, unique_id="1" + str(len(name)) * 20,
               id=f"projects/{P}/serviceAccounts/{email}", name=f"projects/{P}/serviceAccounts/{email}", member=f"serviceAccount:{email}",
               **({"disabled": False} | more))


def member(role_, who="atk", kind="google_project_iam_member", condition=None, **on):
    return res(kind, f"{who}_{role_.split('/')[-1].replace('.', '_')}", "google", id="m", role=role_,
               member=f"serviceAccount:{who}@{P}.iam.gserviceaccount.com",
               condition=[{"title": "t", "description": "", "expression": condition}] if condition else [], **(on or {"project": P}))


def denies(principals=("principalSet://goog/public:all",), **more):
    parent = f"cloudresourcemanager.googleapis.com%2Fprojects%2F{P}"
    rule = {"denied_principals": list(principals), "denied_permissions": ["cloudsql.googleapis.com/instances.delete"], "exception_principals": [],
            "exception_permissions": [], "denial_condition": [], **more}
    return res("google_iam_deny_policy", "d", "google", id=f"{parent}/d", name="d", parent=parent, rules=[{"description": "", "deny_rule": [rule]}])


PROJECT = res("google_project", "p", "google", id=f"projects/{P}", project_id=P, name=P, number=NUMBER, org_id=W.ORG, folder_id="")
ADMIN, ENDED = "roles/cloudsql.admin", 'request.time < timestamp("2020-01-01T00:00:00Z")'
SA, GDB = "ServiceAccountAtk", "SqlDatabaseInstanceOrders"
GOOGLE = [(name, [PROJECT, SQL, *resources], guards, claims, (SA, "delete", GDB), verdict, rests, truth) for
          name, resources, guards, claims, verdict, rests, truth in [
    ("gcp-plain", [account("atk"), member(ADMIN)], [], [], "met", "", "yes"),
    ("gcp-organization", [account("atk"), member(ADMIN)], None, [], "not decided", "UnreadGuardrails", "yes, unless a deny policy above the project denies it"),
    ("gcp-perimeter", [account("atk"), member(ADMIN)],
     [res("google_access_context_manager_service_perimeter", "x", "google", name="accessPolicies/1/servicePerimeters/x")], [], "not decided",
     "UnreadGuardrails", "yes, if the perimeter lets it"),
    ("gcp-perimeter-in-the-state", [account("atk"), member(ADMIN),
                                    res("google_access_context_manager_service_perimeter", "x", "google", name="accessPolicies/1/servicePerimeters/x")], [], [],
     "not decided", "UnreadGuardrails", "yes, if the perimeter lets it"),
    ("gcp-expired", [account("atk"), member(ADMIN, condition=ENDED)], [], [], "not decided", "ServiceAccountAtk.allow", "no: the grant ended in 2020"),
    ("gcp-deny", [account("atk"), member(ADMIN), denies(denial_condition=[{"title": "t", "expression": f'resource.matchTag("{W.ORG}/env", "prod")'}])], [], [],
     "not decided", "UnreadDeny", "no, if the project has the tag"),
    ("gcp-deny-group", [account("atk"), member(ADMIN), denies(["principalSet://goog/group/devs@example.com"])], [], [], "not decided", "UnreadDeny",
     "no, if it is in the group"),
    ("gcp-role-elsewhere", [account("atk"), member(f"projects/{P}/roles/lost")], [], [], "not decided", "ServiceAccountAtk.allow",
     "yes, if the role holds the permission"),
    ("gcp-account-may-be-off", [account("atk", disabled=None), member(ADMIN)], [], [], "not decided", "ServiceAccountAtk.deny", "yes, if the account is enabled"),
    ("gcp-account-off", [account("atk", disabled=True), member(ADMIN)], [], [], "not decided", "ServiceAccountAtk.deny", "no"),
    ("gcp-impersonates", [account("atk"), account("mid"), member(ADMIN, "mid"),
                          member("roles/iam.serviceAccountTokenCreator", kind="google_service_account_iam_member",
                                 service_account_id=f"projects/{P}/serviceAccounts/mid@{P}.iam.gserviceaccount.com")], [], [], "met", "", "yes"),
    ("gcp-replica", [account("atk"), member(ADMIN), res("google_sql_database_instance", "copy", "google", name="copy", id="copy", project=P,
                                                       region="asia-northeast2", database_version="POSTGRES_16", master_instance_name="orders",
                                                       replica_names=[], settings=[])], [], [], "not decided", "ServiceAccountAtk.allow",
     "no: the replica has to go first"),
]]


def without_marks(text):
    """The import without its marks. marks.py compares it with the import of before there were any."""
    out = []
    for line in text.splitlines():
        if re.match(r"const Unread\w*: Guardrail", line):
            continue
        if line.startswith("const "):
            line, fields = marks.stripped(line, True)
            for field, holds in fields.items():
                each = sorted(f"{d}({t}){c}" for d, t, c in holds) if field in marks.STATEMENTS else holds
                line = f"{line[:-2]}, {field}: [{', '.join(each)}] }}"
        out.append(line)
    return "\n".join(out)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    binary = os.path.abspath(args[0]) if args else os.path.join(HERE, "../../../target/release/infracle")
    bad = 0
    with tempfile.TemporaryDirectory(prefix="p52b-imports") as tmp:
        for name, resources, org, claims, question, verdict, rests, truth in AWS + GOOGLE:
            guards = W.organization(org) if org and isinstance(org[0], list) else org
            who, deed, target, *place = question
            _, path = W.ask(binary, tmp, name, resources, guards, lambda text, names: claims, [])
            asks = f'can({who}, "{deed}", {target})' + "".join(f".from({x})" for x in place)
            with open(path, "a") as f:
                f.write(asks + "\n")
            (_, got), *more = N.evaluate(path, detail=True)
            why = more[0][1] if more else ""
            [(binary_says, reason)] = N.binary_can(binary, path)
            text = open(os.path.join(tmp, f"{name}.infra")).read()
            old = os.path.join(tmp, f"{name}.old.infra")
            kept = [c for c in claims if "Unread" not in c and "Unseen" not in c]
            with open(old, "w") as f:
                f.write("\n".join([without_marks(text), *kept, asks, asks.replace("can(", "cannot(")]) + "\n")
            (_, trusted), (_, today) = N.evaluate(old, "old-imports-trusted")
            noticed = N.evaluate(old)[0][1]
            [(old_says, _)] = N.binary_can(binary, old)
            with open(path, "a") as f:
                f.write(asks.replace("can(", "cannot(") + "\n")
            marked = N.evaluate(path)[1][1]
            elsewhere = rests in ("account", "route")
            wrong = [w for w, is_so in (
                (f"can is {got}, not {verdict}", got != verdict),
                (f"it rests on {why}", rests not in why),
                (f"the binary says {binary_says}", binary_says != verdict),
                (f"the binary says that it rests on {reason}", verdict == "not decided" and not any(
                    rests in x for x in reason if x.startswith("rests on "))),
                (f"without the marks it is {trusted}", verdict == "not decided" and trusted != "met" and not elsewhere),
                (f"an import without marks is {noticed}", noticed != ("unmet" if verdict == "unmet" else "not decided")),
                (f"the binary says {old_says} of an import without marks", old_says != noticed),
                (f"the marks turn cannot from {today} into {marked}", today != marked),
                (f"cannot is {marked}", (verdict == "unmet") != (marked == "met"))) if is_so]
            bad += bool(wrong)
            if wrong or "-v" in sys.argv:
                print(f"  {'FAIL' if wrong else 'ok'} {name}: {'; '.join(wrong) or got + (' (' + why + ')' if why else '')}. Truly: {truth}")
    print(f"imports.py: {len(AWS + GOOGLE)} cases, failures {bad}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
