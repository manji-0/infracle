"""What `can` would say of an imported model (docs/permission-questions.md, Decisions 1 and 2).

Each case is a Terraform state of the audit labs (../audit/awslab.py, gcplab.py). The binary imports it
and answers the `cannot` twin of the question. The readings of `can` are then computed by semantics.py:
`can` as the denial of `cannot`; the import as it is, without marks, taken as proven and not; and the
import with the marks the memo asks for, written by hand below as replacements in the generated text.

Run: python3 prototype/permissions/language/imports.py [BINARY]
Fails unless, in every case, the binary says `unmet`, the import without marks gives `met` when taken as
proven and `not decided` when not, and the marks give the verdict of the case. `truth` is this memo's reading of the provider's rule.
"""
import contextlib
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
args = [a for a in sys.argv[1:] if not a.startswith("-")]
os.environ["INFRACLE"] = os.path.abspath(args[0]) if args else os.path.join(REPO, "target/release/infracle")
sys.path.insert(0, os.path.join(HERE, "..", "audit"))
sys.path.insert(0, HERE)
import awslab as A  # noqa: E402
import gcplab as G  # noqa: E402
import load as N  # noqa: E402

A.HERE = G.HERE = HERE  # their states and imports go to out/ here
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
NO_MFA = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
# A bucket that is open to nobody else: no access control lists, no public access.
BUCKET = [A.res("aws_s3_bucket", "data", id="data", bucket="data", arn="arn:aws:s3:::data", policy=""),
          A.res("aws_s3_bucket_ownership_controls", "data", id="data", bucket="data", rule=[{"object_ownership": "BucketOwnerEnforced"}]),
          A.res("aws_s3_bucket_public_access_block", "data", id="data", bucket="data", block_public_acls=True, ignore_public_acls=True,
                block_public_policy=True, restrict_public_buckets=True)]
DB, FN = "DbInstanceOrders", "LambdaFunctionWorker"
ATK, SA = "IamRoleAtk", "ServiceAccountAtk"
# The organization is in another state, so what its policies deny to the account is not known.
SCP = ('const UnreadGuardrails: Guardrail = { label: "service control policies of 111111111111, not in the state", '
       'deny: [any("*").uncertain()], bounds: [AwsAccount111111111111] }')


def deny_of(kind, name, statement):
    """Adds a marked deny to the set, beside what it has."""
    return (rf'(const {name}: {kind} = \{{ label: "[^"]*", allow: \[.*?\]), ', rf"\1, deny: [{statement}], ")


def marked(statement):
    return (rf"(const {ATK}: .*?){re.escape(statement)}", rf"\1{statement}.uncertain()")


GCP_CONDITION = [{"title": "until-2024", "description": "", "expression": 'request.time < timestamp("2024-01-01T00:00:00Z")'}]
AWS = [
    # name, statements, extra resources, deed, target, replacements, what is appended, verdict, truth
    ("plain", [A.allow("rds:DeleteDBInstance", A.DB)], [], "delete", DB, [], [], "met",
     "yes, and the organization is known to deny nothing"),
    ("organization", [A.allow("rds:DeleteDBInstance", A.DB)], [], "delete", DB, [], [SCP], "not decided",
     "yes, unless a service control policy that this state does not hold denies it"),
    ("mfa", [A.allow("rds:DeleteDBInstance", A.DB, Condition=MFA)], [], "delete", DB,
     [marked(f"delete({DB})")], [], "not decided", "only with a second factor"),
    ("deny-without-mfa", [A.allow("rds:DeleteDBInstance", A.DB), A.deny("rds:*", "*", Condition=NO_MFA)], [], "delete", DB,
     [deny_of("PermissionSet", ATK, f"delete({DB}).uncertain()")], [], "not decided", "only with a second factor"),
    ("snapshot", [A.allow("rds:CreateDBSnapshot", "*")], [], "read", DB,
     [marked(f"read({DB})")], [], "not decided", "no: it copies the data to a place this role cannot read"),
    ("partial-deny", [A.allow("lambda:*", A.FN), A.deny("lambda:UpdateFunctionCode", A.FN)], [], "write", FN,
     [deny_of("PermissionSet", ATK, f"write({FN}).uncertain()")], [], "not decided",
     "it may change the settings and not the code"),
    ("prefix", [A.allow("s3:GetObject", "arn:aws:s3:::data/public/*")], BUCKET, "read", "S3BucketData",
     [marked("read(S3BucketData)")], [], "not decided", "one prefix of it"),
]


def ask(text, question):
    """`can` as the denial of `cannot`, `can` with an import without marks taken as proven, `can` as the
    memo has it, and what a `not decided` rests on."""
    path = os.path.join(HERE, "out", "can.infra")
    with open(path, "w") as f:
        f.write(text + "\n" + question + "\n")
    denial, trusted = (N.evaluate(path, x)[0][1] for x in ("can-is-cannot-unmet", "old-imports-trusted"))
    rows = N.evaluate(path, detail=True)
    return denial, trusted, rows[0][1], rows[1][1] if len(rows) > 1 else ""


_argv, sys.argv = sys.argv, [sys.argv[0], os.environ["INFRACLE"]]  # it reads the binary from there
GR = N.S.module("guardrail_checks", "..", "guardrails", "checks.py")
sys.argv = _argv
A.HERE = G.HERE = HERE
# As d-gr-02 of ../datastores/checks.py: the bucket is open to everybody, and a resource control policy
# denies S3 in the account to whoever is outside the organization. No attribute says whose the bucket is.
PERIMETER = GR.structure() + [
    GR.policy("perimeter", "p-perim0001", A.deny("s3:*", Principal="*", Condition={
        "StringNotEqualsIfExists": {"aws:PrincipalOrgID": GR.ORG_ID}}), type_="RESOURCE_CONTROL_POLICY"),
    GR.attach("p", "p-perim0001", A.ACCT)]
OPEN = A.doc(A.allow("s3:GetObject", "arn:aws:s3:::data/*", Principal="*"))
OPEN_BUCKET = [A.res("aws_s3_bucket", "data", id="data", bucket="data", arn="arn:aws:s3:::data", policy=OPEN),
               A.res("aws_s3_bucket_policy", "data", id="data", bucket="data", policy=OPEN), BUCKET[1]]


def main():
    os.makedirs(os.path.join(HERE, "out"), exist_ok=True)
    bad, lines = 0, {}

    def judge(name, cloud, who, deed, target, edits, more, verdict, truth):
        nonlocal bad
        probe = open(os.path.join(HERE, "out", f"{cloud}-{name}.infra")).read()
        binary = os.popen(f'"{os.environ["INFRACLE"]}" verify "{os.path.join(HERE, "out", f"{cloud}-{name}.probe.infra")}"').read()
        today = re.search(r"^cannot\(.*\): (\w+)$", binary, re.M)
        lines[name] = re.search(rf"^const {who}: .*$", probe, re.M).group(0)
        text = probe
        for old, new in edits:
            text, n = re.subn(old, new, text, count=1, flags=re.M)
            assert n == 1, f"{name}: nothing to mark: {old}"
        text = "\n".join([text, *more]).replace(', terraform: "', ', marked: true, terraform: "')
        question = f'can({who}, "{deed}", {target})'
        denial, unmarked, old, why = ask(probe, question)
        _, _, got, rests = ask(text, question)
        if name == "perimeter":  # no mark is missing here: the rule on an unknown account is
            unmarked = N.evaluate(os.path.join(HERE, "out", "can.infra"), "no-account-is-proven")[0][1]
        ok = (today and today.group(1) == "unmet" and denial == "met" and unmarked == "met" and got == verdict
              and (old, why) == ("not decided", "an import without marks"))
        bad += not ok
        print(f"  {'ok' if ok else 'FAIL'} {name}: cannot {today and today.group(1)}; can as its denial {denial}; "
              f"{'without the rule on accounts' if name == 'perimeter' else 'without marks'} {unmarked}, "
              f"and {old} where the old import is noticed; with marks {got}{' (' + rests + ')' if rests else ''}. Truly: {truth}")

    for name, st, extra, deed, target, edits, more, verdict, truth in AWS:
        with contextlib.redirect_stdout(io.StringIO()):
            A.run(name, A.standard(*st, extra=extra), [(f'cannot({ATK}, "{deed}", {target})', "", "")])
        judge(name, "aws", ATK, deed, target, edits, more, verdict, truth)
    with contextlib.redirect_stdout(io.StringIO()):
        G.run("expired", G.scene(G.res("google_project_iam_member", "x", id="x", project=G.P, role="roles/cloudsql.admin",
                                       member=G.ATK, condition=GCP_CONDITION)), [(G.DEL, "", "")])
    sql = "delete(SqlDatabaseInstanceOrders)"
    judge("expired", "gcp", SA, "delete", "SqlDatabaseInstanceOrders",
          [(rf"(const {SA}: .*?){re.escape(sql)}", rf"\1{sql}.uncertain()")], [], "not decided", "no: the grant ended in 2024")
    with contextlib.redirect_stdout(io.StringIO()):
        A.run("perimeter", A.standard(extra=PERIMETER + OPEN_BUCKET), [('cannot(IdentityAnyone, "read", S3BucketData)', "", "")])
    judge("perimeter", "aws", "IdentityAnyone", "read", "S3BucketData", [], [], "not decided",
          "no, if the bucket is in the account the perimeter is on")
    same = lines["plain"] == lines["mfa"] == lines["deny-without-mfa"]
    bad += not same
    print(f"  {'ok' if same else 'FAIL'} the import writes one and the same line for plain, mfa and deny-without-mfa")
    print(f"imports.py: {len(AWS) + 2} cases, failures {bad}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
