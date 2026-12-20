from awslab import *
DEL_DB = 'cannot(IamRoleAtk, "delete", DbInstanceOrders)'
# admin minus IAM, with a guardrail
run("90-admin-minus-iam", standard(allow("*"), deny(["iam:*", "sts:*"]), deny("rds:DeleteDBInstance")), [(DEL_DB, "met", "no way to lift the deny")], show=True)
# PutRolePolicy on itself; the deny lives in an attached customer policy. PutRolePolicy cannot remove it,
# but the added inline policy may allow iam:DetachRolePolicy, which can (P47 Decision 13, docs/grant-scope.md)
pol = res("aws_iam_policy", "guard", arn=f"arn:aws:iam::{ACCT}:policy/guard", id=f"arn:aws:iam::{ACCT}:policy/guard", name="guard", policy=doc(deny("rds:DeleteDBInstance")))
run("91-put-policy-vs-attached-deny", standard(allow("iam:PutRolePolicy", rarn("atk")), extra=[pol, res("aws_iam_role_policy_attachment", "g", id="g", role="atk", policy_arn=f"arn:aws:iam::{ACCT}:policy/guard")]),
    [(DEL_DB, "unmet", "the added inline policy allows the detach of the guard; corrected by P47 Decision 13")], show=True)
# boundary rows read as grant
run("92-put-boundary", standard(allow("iam:PutRolePermissionsBoundary", rarn("atk"))), [(DEL_DB, "met", "setting a boundary only removes rights")], show=True)
run("93-delete-role-policy", standard(allow("iam:DeleteRolePolicy", rarn("atk"))), [(DEL_DB, "met", "deleting a policy lifts denies but adds no allow")])
# services with no rows: silent
run("94-silent-services", standard(allow(["s3:*", "dynamodb:*", "secretsmanager:*", "kms:*", "ecs:*", "rds-data:*", "eks:*", "codebuild:*", "cloudformation:*", "glue:*", "states:*"])), [('cannot(IamRoleAtk, "any", "*")', "unmet", "")], show=True)
# SSO, bucket policy, lambda permission, eks access entry: read or noted?
extra = [res("aws_ssoadmin_permission_set", "adm", arn="arn:aws:sso:::permissionSet/ssoins-1/ps-1", id="x", name="Admin", instance_arn="arn:aws:sso:::instance/ssoins-1"),
         res("aws_ssoadmin_managed_policy_attachment", "adm", id="y", managed_policy_arn=ADMIN_POLICY, permission_set_arn="arn:aws:sso:::permissionSet/ssoins-1/ps-1", instance_arn="arn:aws:sso:::instance/ssoins-1"),
         res("aws_ssoadmin_account_assignment", "adm", id="z", principal_type="GROUP", principal_id="g-1", target_id=ACCT, target_type="AWS_ACCOUNT", permission_set_arn="arn:aws:sso:::permissionSet/ssoins-1/ps-1", instance_arn="arn:aws:sso:::instance/ssoins-1"),
         res("aws_eks_access_entry", "e", id="e", cluster_name="c", principal_arn=rarn("atk")),
         res("aws_iam_openid_connect_provider", "gh", id="gh", arn=f"arn:aws:iam::{ACCT}:oidc-provider/token.actions.githubusercontent.com", url="https://token.actions.githubusercontent.com")]
rows = run("95-sso", standard(extra=extra), [(DEL_DB, "met", "")])
import subprocess
print(subprocess.run(["/usr/bin/grep", "-n", "not modeled\\|sso\\|PermissionSet", "out/aws-95-sso.infra"], capture_output=True, text=True).stdout[:1500])
