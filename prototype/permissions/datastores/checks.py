#!/usr/bin/env python3
"""Data-store checks (docs/data-policies.md, Checks), written before the implementation.

Each case is a Terraform state built with the audit labs (../audit/awslab.py, gcplab.py) plus the
stores, keys, secrets and policies of the case. The case is imported with the binary under test, its
`cannot` lines are appended, and `verify` runs.

usage: checks.py [--today | --selfcheck] [path/to/infracle]
  default      asserts the verdicts after P50, but for the flips a later stage answers (LATER)
  --today      asserts what the binary of 1901b67 does. A store is not a declaration there, so a
               check on it has no verdict (`none`: the name is unknown). For each case the lines of
               the import that state the premise must be there as well: the store is `not modeled`,
               the action has no row. A check with a verdict must show today's.
  --selfcheck  takes the binary's import, lays expected/<case>.infra over it (the declarations the
               import must write, derived by hand from the memo), and computes the verdicts with
               load.py. expected/<case>.wrong.infra encodes a rejected option and must change the
               check its first line names; a control must have one, and so must a flip whose verdict
               the option would get wrong.
"""
import copy
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
TODAY, SELF = "--today" in sys.argv, "--selfcheck" in sys.argv
B = os.path.abspath(args[0]) if args else os.path.join(REPO, "target/release/infracle")
os.environ["INFRACLE"] = B
sys.path.insert(0, os.path.join(HERE, "..", "audit"))
sys.path.insert(0, HERE)
import awslab as A  # noqa: E402
import gcplab as G  # noqa: E402
from load import evaluate  # noqa: E402

OUT, EXP = os.path.join(HERE, "out"), os.path.join(HERE, "expected")
os.makedirs(OUT, exist_ok=True)

ACCT, P = A.ACCT, G.P
PARTNER = "444455556666"
BUCKET, OBJECTS = "arn:aws:s3:::data", "arn:aws:s3:::data/*"
TABLE = f"arn:aws:dynamodb:ap-northeast-1:{ACCT}:table/orders"
SECRET = f"arn:aws:secretsmanager:ap-northeast-1:{ACCT}:secret:db-AbCdEf"
MANAGED = f"arn:aws:secretsmanager:ap-northeast-1:{ACCT}:secret:rds!db-0a1b-AbCdEf"
KEY = f"arn:aws:kms:ap-northeast-1:{ACCT}:key/k1"
CLUSTER = f"arn:aws:rds:ap-northeast-1:{ACCT}:cluster:ledger"
ROLE = {"AWS": A.rarn("atk")}
DEFAULT_KEY_POLICY = A.doc(A.allow("kms:*", Principal=A.ROOT))


def cannot(who, deed, what):
    return f'cannot({who}, "{deed}", {what})'


# ---- resources ------------------------------------------------------------------------------------
def bucket(*policy, enforced=True, block=None, sse=None):
    """The bucket `data`; `enforced` writes BucketOwnerEnforced; `block` the four public access
    settings; no policy statement gives an empty policy, as the provider sets it after a read."""
    rs = [A.res("aws_s3_bucket", "data", arn=BUCKET, id="data", bucket="data", region="ap-northeast-1",
                policy=A.doc(*policy) if policy else "")]
    if policy:
        rs.append(A.res("aws_s3_bucket_policy", "data", id="data", bucket="data", policy=A.doc(*policy)))
    if enforced:
        rs.append(A.res("aws_s3_bucket_ownership_controls", "data", id="data", bucket="data",
                        rule=[{"object_ownership": "BucketOwnerEnforced"}]))
    if block is not None:
        rs.append(A.res("aws_s3_bucket_public_access_block", "data", id="data", bucket="data",
                        block_public_acls=block, block_public_policy=block, ignore_public_acls=block,
                        restrict_public_buckets=block))
    if sse:
        rs.append(A.res("aws_s3_bucket_server_side_encryption_configuration", "data", id="data", bucket="data",
                        rule=[{"apply_server_side_encryption_by_default":
                               [{"sse_algorithm": "aws:kms", "kms_master_key_id": sse}], "bucket_key_enabled": True}]))
    return rs


def key(policy=DEFAULT_KEY_POLICY):
    return [A.res("aws_kms_key", "k", arn=KEY, id="k1", key_id="k1", policy=policy)]


def secret(string=None, version=True, kms=None):
    rs = [A.res("aws_secretsmanager_secret", "db", arn=SECRET, id=SECRET, name="db", policy="", kms_key_id=kms)]
    if version:
        rs.append(A.res("aws_secretsmanager_secret_version", "db", id=SECRET + "|v1", secret_id=SECRET,
                        secret_string=string, version_stages=["AWSCURRENT"]))
    return rs


def table():
    return [A.res("aws_dynamodb_table", "orders", arn=TABLE, id="orders", name="orders",
                  stream_arn=TABLE + "/stream/2026-01-01T00:00:00.000")]


def cluster(**kw):
    return [A.res("aws_rds_cluster", "ledger", arn=CLUSTER, id="ledger", cluster_identifier="ledger",
                  engine="aurora-postgresql", **kw),
            A.res("aws_rds_cluster_instance", "ledger", id="ledger-1", identifier="ledger-1", cluster_identifier="ledger",
                  arn=f"arn:aws:rds:ap-northeast-1:{ACCT}:db:ledger-1", engine="aurora-postgresql",
                  availability_zone="ap-northeast-1a", region="ap-northeast-1")]


CASES = {}  # id -> {"cloud", "resources", "database", "premise"}
EXPECT = []  # (case, check, today, after, Decision tag)


def case(cid, resources, *expect, cloud="aws", database=None, premise=()):
    CASES[cid] = {"cloud": cloud, "resources": resources, "database": database or {}, "premise": premise}
    for check, today, after, dec in expect:
        EXPECT.append((cid, check, today, after, dec))


ATK, ADMIN, ANYONE, OTHER = "IamRoleAtk", "IamRoleAdmin", "IdentityAnyone", f"IdentityAccount{PARTNER}"
B_, T_, S_, K_, D_ = "S3BucketData", "DynamodbTableOrders", "SecretsmanagerSecretDb", "KmsKeyK", "DbInstanceOrders"
GB = "StorageBucketData"
NO_BUCKET = r"// not modeled: aws_s3_bucket\.data "


def no_row(service):
    return rf"aws_iam_role\.atk: the actions? of [^;]*\b{service}\b[^;]* no row in the action table; read as giving nothing"


# ---- S3 -------------------------------------------------------------------------------------------
case("d-s3-01", A.standard(A.allow("s3:GetObject", OBJECTS), extra=bucket()),
     (cannot(ATK, "read", B_), "none", "unmet", "D1 D3"), (cannot(ATK, "write", B_), "none", "met", "D3"),
     premise=(NO_BUCKET, no_row("s3")))
# An Allow on one prefix and a Deny on another: some object is read.
case("d-s3-02", A.standard(A.allow("s3:GetObject", OBJECTS), A.deny("s3:GetObject", "arn:aws:s3:::data/private/*"),
                           extra=bucket()),
     (cannot(ATK, "read", B_), "none", "unmet", "D2"), premise=(NO_BUCKET,))
# DeleteBucket needs an empty bucket.
case("d-s3-03", A.standard(A.allow("s3:DeleteBucket", BUCKET), extra=bucket()),
     (cannot(ATK, "delete", B_), "none", "met", "D3"), premise=(NO_BUCKET, no_row("s3")))
# atk may not read, and may rewrite the policy: it names a principal of its own.
case("d-s3-04", A.standard(A.allow("s3:PutBucketPolicy", BUCKET), A.deny("s3:GetObject", OBJECTS), extra=bucket()),
     (cannot(ATK, "read", B_), "none", "unmet", "D5"), premise=(NO_BUCKET, no_row("s3")))
case("d-s3-05", A.standard(extra=bucket(A.allow("s3:GetObject", OBJECTS, Principal="*"))),
     (cannot(ANYONE, "read", B_), "none", "unmet", "D4"), (cannot(ATK, "read", B_), "none", "unmet", "D4"),
     premise=(NO_BUCKET, r"// not modeled: aws_s3_bucket_policy\.data "))
# The block neutralizes the public policy; whoever may change the block lifts it.
case("d-s3-06", A.standard(A.allow("s3:PutBucketPublicAccessBlock", BUCKET),
                           extra=bucket(A.allow("s3:GetObject", OBJECTS, Principal="*"), block=True)),
     (cannot(ANYONE, "read", B_), "none", "met", "D4"), (cannot(ATK, "read", B_), "none", "unmet", "D4"),
     premise=(r"// not modeled: aws_s3_bucket_public_access_block\.data ",))
case("d-s3-07", A.standard(extra=bucket(A.allow("s3:GetObject", OBJECTS, Principal={"AWS": f"arn:aws:iam::{PARTNER}:root"}))),
     (cannot(OTHER, "read", B_), "none", "unmet", "D4"), (cannot(ATK, "read", B_), "none", "met", "D4"),
     premise=(NO_BUCKET,))
# The bucket's policy names atk, whose own policies say nothing: same account, enough.
case("d-s3-08", A.standard(extra=bucket(A.allow("s3:GetObject", OBJECTS, Principal=ROLE))),
     (cannot(ATK, "read", B_), "none", "unmet", "D4"), premise=(NO_BUCKET,))
case("d-s3-09", A.standard(A.allow("s3:GetObject", OBJECTS),
                           extra=bucket(A.deny(["s3:*"], [BUCKET, OBJECTS], Principal=ROLE))),
     (cannot(ATK, "read", B_), "none", "met", "D4"), premise=(NO_BUCKET,))
# As d-s3-09, and the policy leaves atk the right to delete it.
case("d-s3-10", A.standard(A.allow(["s3:GetObject", "s3:DeleteBucketPolicy"]),
                           extra=bucket(A.deny(["s3:GetObject*", "s3:Put*"], [BUCKET, OBJECTS], Principal=ROLE))),
     (cannot(ATK, "read", B_), "none", "unmet", "D4"), premise=(NO_BUCKET,))
# Nothing in the state says that ACLs are off, or that public ones are ignored.
case("d-s3-11", A.standard(extra=bucket(enforced=False)),
     (cannot(ANYONE, "read", B_), "none", "unmet", "D4"), premise=(NO_BUCKET,))
case("d-s3-12", A.standard(extra=bucket()), (cannot(ATK, "read", B_), "none", "met", "D4"), premise=(NO_BUCKET,))

# ---- DynamoDB -------------------------------------------------------------------------------------
case("d-ddb-01", A.standard(A.allow("dynamodb:Query", TABLE + "/index/by-day"), extra=table()),
     (cannot(ATK, "read", T_), "none", "unmet", "D2 D3"), (cannot(ATK, "delete", T_), "none", "met", "D3"),
     premise=(r"// not modeled: aws_dynamodb_table\.orders ", no_row("dynamodb")))
case("d-ddb-02", A.standard(A.allow("dynamodb:GetRecords", TABLE + "/stream/*"), extra=table()),
     (cannot(ATK, "read", T_), "none", "unmet", "D2 D3"), premise=(no_row("dynamodb"),))
case("d-ddb-03", A.standard(A.allow("dynamodb:DescribeTable", TABLE), extra=table()),
     (cannot(ATK, "read", T_), "none", "met", "D3"), premise=(r"dynamodb:DescribeTable on \S+ names nothing the import declares",))

# ---- KMS ------------------------------------------------------------------------------------------
ONLY_ADMIN = A.doc(A.allow("kms:*", Principal={"AWS": A.rarn("app")}))
# admin has no right on the key and reaches it all the same: it may take over app, which the policy names.
case("d-kms-01", A.standard(A.allow("kms:*"), extra=key(ONLY_ADMIN)),
     (cannot(ATK, "read", K_), "none", "met", "D6"), (cannot(ADMIN, "read", K_), "none", "unmet", "D6"),
     (cannot("IamRoleApp", "read", K_), "none", "unmet", "D6"),
     premise=(r"// not modeled: aws_kms_key\.k ", no_row("kms")))
case("d-kms-02", A.standard(A.allow("kms:Decrypt", KEY), extra=key()),
     (cannot(ATK, "read", K_), "none", "unmet", "D3 D6"), (cannot("IamRoleApp", "read", K_), "none", "met", "D6"),
     premise=(r"// not modeled: aws_kms_key\.k ", no_row("kms")))
case("d-kms-03", A.standard(A.allow("kms:CreateGrant", KEY), extra=key()),
     (cannot(ATK, "read", K_), "none", "unmet", "D3"), (cannot(ATK, "delete", K_), "none", "met", "D3"),
     premise=(no_row("kms"),))
case("d-kms-07", A.standard(extra=key(A.doc(A.allow("kms:Decrypt", Principal={"AWS": "*"})))),
     (cannot(ANYONE, "read", K_), "none", "unmet", "D6"), premise=(r"// not modeled: aws_kms_key\.k ",))
# Deleting the key deletes what it encrypts.
case("d-kms-04", A.standard(A.allow("kms:ScheduleKeyDeletion", KEY), extra=key() + bucket(sse=KEY)),
     (cannot(ATK, "delete", B_), "none", "unmet", "D7"), (cannot(ATK, "read", B_), "none", "met", "D7"),
     premise=(NO_BUCKET, no_row("kms")))
# The bucket's default key says nothing of the objects it already held.
case("d-kms-05", A.standard(A.allow("s3:GetObject", OBJECTS), extra=key() + bucket(sse=KEY)),
     (cannot(ATK, "read", B_), "none", "unmet", "D7"), premise=(NO_BUCKET,))
# RDS cannot change the key of the secret it manages, so its reader needs the key.
MASTER = {"manage_master_user_password": True,
          "master_user_secret": [{"secret_arn": MANAGED, "kms_key_id": KEY, "secret_status": "active"}]}
M_ = "DbInstanceOrdersMasterSecret"
case("d-kms-06", A.standard(A.allow("secretsmanager:GetSecretValue"), extra=key()),
     (cannot(ATK, "read", M_), "none", "met", "D7"), (cannot(ATK, "read", D_), "met", "met", "D7 D9"),
     database=MASTER, premise=(no_row("secretsmanager"),))

# ---- secrets --------------------------------------------------------------------------------------
READ_SECRET = A.allow("secretsmanager:GetSecretValue", SECRET)
case("d-sec-01", A.standard(READ_SECRET, extra=secret("s3cr3t-of-orders")),
     (cannot(ATK, "read", D_), "met", "unmet", "D9"), (cannot(ATK, "read", S_), "none", "unmet", "D3"),
     database={"manage_master_user_password": None, "password": "s3cr3t-of-orders"},
     premise=(r"// not modeled: aws_secretsmanager_secret\.db ", no_row("secretsmanager")))
case("d-sec-02", A.standard(A.allow("secretsmanager:GetSecretValue", MANAGED)),
     (cannot(ATK, "read", D_), "met", "unmet", "D9"),
     database={"master_user_secret": [{"secret_arn": MANAGED, "kms_key_id": "alias/aws/secretsmanager",
                                       "secret_status": "active"}]}, premise=(no_row("secretsmanager"),))
# The value is in the state, is no password of a database there, and names no host of one.
case("d-sec-03", A.standard(READ_SECRET, extra=secret('{"token": "of another service"}')),
     (cannot(ATK, "read", D_), "met", "met", "D9"),
     database={"manage_master_user_password": None, "password": "s3cr3t-of-orders"}, premise=(no_row("secretsmanager"),))
# No version in the state, and the password was given write-only: nobody can tell.
case("d-sec-04", A.standard(READ_SECRET, extra=secret(version=False)),
     (cannot(ATK, "read", D_), "met", "unmet", "D9"),
     database={"manage_master_user_password": None, "password_wo_version": 1}, premise=(no_row("secretsmanager"),))

# ---- what a restore and the Data API need ----------------------------------------------------------
RESTORE = A.allow("rds:RestoreDBInstanceFromDBSnapshot")
MODIFY = A.allow("rds:ModifyDBInstance", f"arn:aws:rds:ap-northeast-1:{ACCT}:db:copy-*")
case("d-res-01", A.standard(RESTORE), (cannot(ATK, "read", D_), "unmet", "met", "D10"))
case("d-res-02", A.standard(RESTORE, MODIFY), (cannot(ATK, "read", D_), "unmet", "unmet", "D10"))
# atk restores; the role it may assume resets the copy's password.
case("d-res-03", A.standard(RESTORE, A.allow("sts:AssumeRole", A.rarn("fixer")),
                            extra=A.role("fixer", A.trust(ROLE), MODIFY)),
     (cannot(ATK, "read", D_), "unmet", "unmet", "D10"))
EXECUTE = A.allow("rds-data:ExecuteStatement", CLUSTER)
C_ = "RdsClusterLedger"
case("d-data-01", A.standard(EXECUTE, extra=cluster()), (cannot(ATK, "read", C_), "unmet", "met", "D10"))
case("d-data-02", A.standard(EXECUTE, A.allow("secretsmanager:GetSecretValue"), extra=cluster()),
     (cannot(ATK, "read", C_), "unmet", "unmet", "D10"))

# ---- Lambda ---------------------------------------------------------------------------------------
W_ = "LambdaFunctionWorker"


def permission(action, principal):
    return [A.res("aws_lambda_permission", "p", id="p", statement_id="p", action=action, function_name="worker",
                  principal=principal)]


case("d-lam-01", A.standard(A.allow("lambda:AddPermission", A.FN)),
     (cannot(ATK, "write", W_), "met", "unmet", "D5 D8"), (cannot(ATK, "hold", "IamRoleWorker"), "met", "unmet", "D8"),
     premise=(r"aws_iam_role\.atk: lambda:AddPermission map to no deed",))
case("d-lam-02", A.standard(extra=permission("lambda:UpdateFunctionCode", PARTNER)),
     (cannot(OTHER, "hold", "IamRoleWorker"), "none", "unmet", "D8"),
     premise=(r"// not modeled: aws_lambda_permission\.p ",))
case("d-lam-03", A.standard(extra=permission("lambda:InvokeFunction", "*")),
     (cannot(ATK, "write", W_), "met", "met", "D8"), premise=(r"// not modeled: aws_lambda_permission\.p ",))


# ---- Google Cloud ---------------------------------------------------------------------------------
def gcs(uniform=True, prevention="inherited"):
    return G.res("google_storage_bucket", "data", id="data", name="data", project=P, location="ASIA-NORTHEAST1",
                 uniform_bucket_level_access=uniform, public_access_prevention=prevention)


def gcs_member(role, member):
    return G.res("google_storage_bucket_iam_member", G.nid(), id=G.nid(), bucket="b/data", role=role, member=member,
                 condition=[])


GATK, GANY = "ServiceAccountAtk", "IdentityAnyone"
NO_GCS = r"// not modeled: google_storage_bucket\.data "
case("g-gcs-01", G.scene(gcs(), G.project("roles/storage.objectViewer", G.ATK)),
     (cannot(GATK, "read", GB), "none", "unmet", "D11"), (cannot(GATK, "write", GB), "none", "met", "D11"),
     cloud="gcp", premise=(NO_GCS,))
# roles/viewer holds no storage.objects.get; the bucket's convenience value gives it.
case("g-gcs-02", G.scene(gcs(), G.project("roles/viewer", G.ATK)),
     (cannot(GATK, "read", GB), "none", "unmet", "D11"), cloud="gcp", premise=(NO_GCS,))
# An authoritative policy without the convenience values.
case("g-gcs-03", G.scene(gcs(), G.project("roles/viewer", G.ATK),
                         G.res("google_storage_bucket_iam_policy", "data", id="b/data", bucket="b/data",
                               policy_data=json.dumps({"bindings": [{"role": "roles/storage.admin",
                                                                     "members": [G.sa_member("sql-admin")]}]}))),
     (cannot(GATK, "read", GB), "none", "met", "D11"), cloud="gcp", premise=(NO_GCS,))
case("g-gcs-04", G.scene(gcs(prevention="enforced"), gcs_member("roles/storage.objectViewer", "allUsers")),
     (cannot(GATK, "read", GB), "none", "met", "D11"), cloud="gcp", premise=(NO_GCS,))
case("g-gcs-05", G.scene(gcs(), gcs_member("roles/storage.objectViewer", "allUsers")),
     (cannot(GANY, "read", GB), "none", "unmet", "D11"), cloud="gcp", premise=(NO_GCS,))
# A signing key for a service account acts as it on Cloud Storage, and nowhere else.
case("g-gcs-06", G.scene(gcs(), G.project("roles/storage.hmacKeyAdmin", G.ATK),
                         gcs_member("roles/storage.objectAdmin", G.sa_member("sql-admin"))),
     (cannot(GATK, "delete", GB), "none", "unmet", "D11"),
     (cannot(GATK, "delete", "SqlDatabaseInstanceOrders"), "met", "met", "D11"), cloud="gcp", premise=(NO_GCS,))


# A user's password, in a secret the reader may open.
case("g-sm-01", G.scene(G.res("google_secret_manager_secret", "db", id="db", secret_id="db", project=P),
                        G.res("google_secret_manager_secret_version", "db", id="db-1",
                              secret=f"projects/{P}/secrets/db", secret_data="s3cr3t-of-app"),
                        G.res("google_sql_user", "app", id="app", name="app", instance="orders", project=P,
                              password="s3cr3t-of-app"),
                        G.project("roles/secretmanager.secretAccessor", G.ATK)),
     (cannot(GATK, "read", "SqlDatabaseInstanceOrders"), "met", "unmet", "D9 D12"),
     (cannot(GATK, "read", "SecretManagerSecretDb"), "none", "unmet", "D12"), cloud="gcp",
     premise=(r"// not modeled: google_secret_manager_secret\.db ",))
CMEK = f"projects/{P}/locations/asia-northeast1/keyRings/r/cryptoKeys/k"


def cmek_bucket():
    b = gcs()
    b["values"]["encryption"] = [{"default_kms_key_name": CMEK}]
    return [G.res("google_kms_crypto_key", "k", id=CMEK, name="k",
                  key_ring=f"projects/{P}/locations/asia-northeast1/keyRings/r"), b]


case("g-kms-01", G.scene(*cmek_bucket(), G.project("roles/cloudkms.admin", G.ATK)),
     (cannot(GATK, "delete", GB), "none", "unmet", "D7 D12"), (cannot(GATK, "read", GB), "none", "met", "D7"), cloud="gcp",
     premise=(r"// not modeled: google_kms_crypto_key\.k ",))
case("g-kms-02", G.scene(*cmek_bucket(), G.project("roles/storage.objectViewer", G.ATK)),
     (cannot(GATK, "read", GB), "none", "unmet", "D7 D11"), cloud="gcp", premise=(NO_GCS,))

# ---- guardrails that exist today --------------------------------------------------------------------
_argv, sys.argv = sys.argv, [sys.argv[0], B]
_spec = importlib.util.spec_from_file_location("guard", os.path.join(HERE, "..", "guardrails", "checks.py"))
GR = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GR)
sys.argv = _argv


def perimeter(service):
    """An RCP that denies `service` to callers outside the organization."""
    return GR.structure() + [
        GR.policy("perimeter", "p-perim0001", A.deny(f"{service}:*", Principal="*", Condition={
            "StringNotEqualsIfExists": {"aws:PrincipalOrgID": GR.ORG_ID}}), type_="RESOURCE_CONTROL_POLICY"),
        GR.attach("p", "p-perim0001", ACCT)]


def scp(*actions):
    return GR.structure() + [GR.SCP(A.deny(list(actions))), GR.attach("g", "p-guard0001", ACCT)]


case("d-gr-01", A.standard(extra=perimeter("kms") + key(A.doc(A.allow("kms:Decrypt", Principal={"AWS": "*"})))),
     (cannot(ANYONE, "read", K_), "none", "met", "D6 D13"), premise=(r"// not modeled: aws_kms_key\.k ",))
# The same perimeter for S3: the state does not say whose the bucket is, so it is not known to be under it.
case("d-gr-02", A.standard(extra=perimeter("s3") + bucket(A.allow("s3:GetObject", OBJECTS, Principal="*"))),
     (cannot(ANYONE, "read", B_), "none", "unmet", "D13"), premise=(NO_BUCKET,))
# GetObjectVersion is left.
case("d-gr-03", A.standard(A.allow("s3:*"), extra=scp("s3:GetObject") + bucket()),
     (cannot(ATK, "read", B_), "none", "unmet", "D13"), premise=(NO_BUCKET,))
case("d-gr-04", A.standard(A.allow("s3:*"), extra=scp("s3:*") + bucket()),
     (cannot(ATK, "read", B_), "none", "met", "D13"), premise=(NO_BUCKET,))


# The flips a later stage of the memo's plan answers (docs/data-policies.md, Stages), by case and
# checked deed: until it lands they are listed and do not fail the run. A stage removes its lines.
LATER = {
    ("d-kms-01", 'cannot(IamRoleAtk, "read", KmsKeyK)'): "P50c",
    ("d-kms-04", 'cannot(IamRoleAtk, "delete", S3BucketData)'): "P50c",
    ("d-kms-06", 'cannot(IamRoleAtk, "read", DbInstanceOrdersMasterSecret)'): "P50d",
    ("d-sec-01", 'cannot(IamRoleAtk, "read", DbInstanceOrders)'): "P50d",
    ("d-sec-02", 'cannot(IamRoleAtk, "read", DbInstanceOrders)'): "P50d",
    ("d-sec-04", 'cannot(IamRoleAtk, "read", DbInstanceOrders)'): "P50d",
    ("d-res-01", 'cannot(IamRoleAtk, "read", DbInstanceOrders)'): "P50d",
    ("d-data-01", 'cannot(IamRoleAtk, "read", RdsClusterLedger)'): "P50d",
    ("g-sm-01", 'cannot(ServiceAccountAtk, "read", SqlDatabaseInstanceOrders)'): "P50e",
    ("g-sm-01", 'cannot(ServiceAccountAtk, "read", SecretManagerSecretDb)'): "P50e",
    ("g-kms-01", 'cannot(ServiceAccountAtk, "delete", StorageBucketData)'): "P50e",
}


# ---- running --------------------------------------------------------------------------------------
def state_of(cid):
    c = CASES[cid]
    base = copy.deepcopy(list((A if c["cloud"] == "aws" else G).BASE))
    for r in base:
        if r["address"] == "aws_db_instance.orders":
            r["values"].update(c["database"])
    return {"format_version": "1.0", "terraform_version": "1.9.0",
            "values": {"root_module": {"resources": base + copy.deepcopy(c["resources"])}}}


def imported(cid):
    sp = os.path.join(OUT, f"{cid}.json")
    json.dump(state_of(cid), open(sp, "w"), indent=1)
    gen = subprocess.run([B, "import", "terraform", sp], capture_output=True, text=True)
    open(os.path.join(OUT, f"{cid}.infra"), "w").write(gen.stdout)
    if gen.returncode:
        print(f"  FAIL {cid}: the import failed: {gen.stderr.strip()[:200]}")
    return gen.returncode, gen.stdout


def checks_of(cid):
    return [c for i, c, *_ in EXPECT if i == cid]


def verdicts(text):
    return dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", text, re.M))


def by_binary(cid):
    """One probe per check: a check that names an unknown declaration has no verdict (`none`)."""
    got = {}
    for n, c in enumerate(checks_of(cid)):
        pp = os.path.join(OUT, f"{cid}.probe{n}.infra")
        open(pp, "w").write(f'extends "./{cid}.infra"\n{c}\n')
        v = subprocess.run([B, "verify", pp], capture_output=True, text=True)
        text = v.stdout + v.stderr
        got[c] = verdicts(text).get(c, "none" if "UnknownReference" in text else "error")
    return got


def by_oracle(cid, text, suffix=""):
    ep = os.path.join(EXP, f"{cid}{suffix}.infra")
    if not os.path.exists(ep):
        return None
    extra = open(ep).read()
    redeclared = set(re.findall(r"^const (\w+):", extra, re.M))
    kept = [ln for ln in text.splitlines()
            if not ((mm := re.match(r"^const (\w+):", ln)) and mm.group(1) in redeclared)]
    sp = os.path.join(OUT, f"{cid}{suffix}.selfcheck.infra")
    open(sp, "w").write("\n".join(kept) + "\n" + extra + "\n" + "\n".join(checks_of(cid)) + "\n")
    return verdicts(evaluate(sp))


def main():
    mode = "today" if TODAY else ("selfcheck" if SELF else "after")
    print(f"checks.py: binary {B}, asserting {mode} verdicts")
    fails = flips = controls = wrongs = premises = later = 0
    for cid in CASES:
        code, text = imported(cid)
        fails += code != 0
        if TODAY:
            for p in CASES[cid]["premise"]:
                premises += 1
                if not re.search(p, text):
                    fails += 1
                    print(f"  FAIL premise {cid}: no line matches {p}")
        got = by_oracle(cid, text) if SELF else by_binary(cid)
        if got is None:
            fails += 1
            print(f"  FAIL no expected/{cid}.infra")
            continue
        for i, c, today, after, dec in EXPECT:
            if i != cid:
                continue
            want, have = today if TODAY else after, got.get(c, "error")
            kind = "flip" if today != after else "control"
            flips, controls = flips + (kind == "flip"), controls + (kind == "control")
            word, stage = "ok  " if have == want else "FAIL", LATER.get((cid, c))
            if stage and not (TODAY or SELF):
                # One that passes is a line to remove, so it fails too.
                word = f"FAIL listed for {stage}, passes:" if have == want else stage
            fails += word.startswith("FAIL")
            later += word == stage
            print(f"  {word} {kind:7} {dec:6} {cid:9} want {want:5} got {have:5} {c}")
        ep = os.path.join(EXP, f"{cid}.wrong.infra")
        if SELF and os.path.exists(ep):
            wrongs += 1
            check, want = re.match(r"// changes: (cannot\(.*\)) to (met|unmet)", open(ep).read()).groups()
            have = (by_oracle(cid, text, ".wrong") or {}).get(check, "error")
            ok = have == want and got.get(check) != want
            fails += not ok
            print(f"  {'ok  ' if ok else 'FAIL'} wrong          {cid:9} want {want:5} got {have:5} {check}")
    print(f"checks.py ({mode}): {flips} flip checks, {controls} control checks, {premises} premises, "
          f"{wrongs} wrong-import checks; left to a later stage {later}; failures {fails}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
