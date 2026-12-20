//! The action table of AWS (docs/iam-import.md, The action table; Decision D-table): which
//! provider action gives which deed of P44 on which kind of declaration. It is data. Each row
//! says whether a page states it ([`Source::Page`]) or it is a reading of this table
//! ([`Source::Inference`]). The GCP rows are in `iam_gcp.rs`, next to the role table they read.

use super::skeleton::Deed;

/// The kinds of declaration an AWS row applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Target {
    Queue,
    Topic,
    Function,
    Instance,
    /// An RDS instance or an Aurora cluster.
    Database,
    Cache,
    Role,
    User,
    /// Each user in the group whose ARN the resource names.
    GroupMembers,
    /// Each set the customer policy whose ARN the resource names is attached to.
    PolicyHolders,
    /// Every user, when the resource names a group of the state.
    EveryUser,
    /// The inline `Policy` documents of the role whose ARN the resource names
    /// (docs/grant-scope.md, Adds and removes).
    RoleInline,
    /// The attached managed `Policy` documents of the role whose ARN the resource names.
    RoleAttached,
    UserInline,
    UserAttached,
    /// The members' copies of the inline documents of the group whose ARN the resource names.
    GroupInline,
    /// The members' copies of the attached documents of the group.
    GroupAttached,
    /// The members' copies of every document of the group.
    GroupCopies,
    /// Every `Policy` made from the customer policy whose ARN the resource names.
    PolicyCopies,
    /// The permissions boundary of the role whose ARN the resource names: its `Guardrail`
    /// (docs/guardrail-import.md, Decision 8).
    RoleBoundary,
    /// The permissions boundary of the user.
    UserBoundary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// A page quoted in docs/iam-import.md, What the providers document.
    Page,
    Inference,
}

/// How the import reads a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reading {
    Plain,
    /// `iam:PassRole`: `pass` only on a role whose trust names a service (Decision D-pass).
    PassRole,
    /// An action the seven do not name, written as the deed with its effect, with a note
    /// (Decision D-indirect).
    Indirect,
    /// `rds-db:connect`: its resource is a database user of the instance or the cluster,
    /// `arn:aws:rds-db:<region>:<account>:dbuser:<DbiResourceId>/<db-user-name>` (P46; AWS,
    /// "Creating and using an IAM policy for IAM database access"), not the declaration's ARN.
    DbUser,
}

pub(super) struct Row {
    pub action: &'static str,
    pub deed: Deed,
    pub target: Target,
    /// Where the row comes from. Documentation of the data: only the tests read it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub source: Source,
    pub reading: Reading,
}

const fn row(action: &'static str, deed: Deed, target: Target, source: Source) -> Row {
    Row {
        action,
        deed,
        target,
        source,
        reading: Reading::Plain,
    }
}

const fn indirect(action: &'static str, deed: Deed, target: Target) -> Row {
    Row {
        action,
        deed,
        target,
        source: Source::Inference,
        reading: Reading::Indirect,
    }
}

use Deed::{Assume, Delete, Grant, Pass, Read, Revoke, Write};
use Source::{Inference, Page};
use Target::*;

pub(super) const ROWS: &[Row] = &[
    // ---- on permission sets ----
    row("sts:AssumeRole", Assume, Role, Page),
    Row {
        action: "iam:PassRole",
        deed: Pass,
        target: Role,
        source: Page,
        reading: Reading::PassRole,
    },
    // An add is a grant, a removal a revoke of the documents it removes (docs/grant-scope.md,
    // Adds and removes: PutRolePolicy "Adds or updates", DetachRolePolicy "Removes the
    // specified managed policy", the boundaries page's delegation example).
    row("iam:PutRolePolicy", Grant, Role, Page),
    row("iam:PutRolePolicy", Revoke, RoleInline, Page),
    row("iam:AttachRolePolicy", Grant, Role, Page),
    row("iam:DeleteRolePolicy", Revoke, RoleInline, Inference),
    row("iam:DetachRolePolicy", Revoke, RoleAttached, Page),
    row("iam:PutRolePermissionsBoundary", Revoke, RoleBoundary, Page),
    row(
        "iam:DeleteRolePermissionsBoundary",
        Revoke,
        RoleBoundary,
        Page,
    ),
    row("iam:PutUserPolicy", Grant, User, Page),
    row("iam:PutUserPolicy", Revoke, UserInline, Inference),
    row("iam:AttachUserPolicy", Grant, User, Page),
    row("iam:DeleteUserPolicy", Revoke, UserInline, Inference),
    row("iam:DetachUserPolicy", Revoke, UserAttached, Inference),
    row("iam:PutUserPermissionsBoundary", Revoke, UserBoundary, Page),
    row(
        "iam:DeleteUserPermissionsBoundary",
        Revoke,
        UserBoundary,
        Page,
    ),
    row("iam:PutGroupPolicy", Grant, GroupMembers, Page),
    row("iam:PutGroupPolicy", Revoke, GroupInline, Inference),
    row("iam:AttachGroupPolicy", Grant, GroupMembers, Page),
    row("iam:DeleteGroupPolicy", Revoke, GroupInline, Inference),
    row("iam:DetachGroupPolicy", Revoke, GroupAttached, Inference),
    row("iam:RemoveUserFromGroup", Revoke, GroupCopies, Inference),
    row("iam:CreatePolicyVersion", Grant, PolicyHolders, Page),
    row("iam:CreatePolicyVersion", Revoke, PolicyCopies, Page),
    row("iam:SetDefaultPolicyVersion", Grant, PolicyHolders, Page),
    row("iam:SetDefaultPolicyVersion", Revoke, PolicyCopies, Page),
    indirect("iam:UpdateAssumeRolePolicy", Pass, Role),
    indirect("iam:CreateAccessKey", Pass, User),
    indirect("iam:CreateLoginProfile", Pass, User),
    indirect("iam:UpdateLoginProfile", Pass, User),
    indirect("iam:AddUserToGroup", Grant, EveryUser),
    // ---- queues and topics: the action names (the SQS and SNS pages were not read) ----
    row("sqs:ReceiveMessage", Read, Queue, Inference),
    row("sqs:SendMessage", Write, Queue, Inference),
    row("sqs:DeleteMessage", Delete, Queue, Inference),
    row("sqs:PurgeQueue", Delete, Queue, Inference),
    row("sqs:DeleteQueue", Delete, Queue, Inference),
    // Rewriting the resource policy opens the channel to the caller.
    row("sqs:SetQueueAttributes", Read, Queue, Inference),
    row("sqs:SetQueueAttributes", Write, Queue, Inference),
    row("sqs:SetQueueAttributes", Delete, Queue, Inference),
    row("sqs:AddPermission", Read, Queue, Inference),
    row("sqs:AddPermission", Write, Queue, Inference),
    row("sqs:AddPermission", Delete, Queue, Inference),
    row("sns:Subscribe", Read, Topic, Inference),
    row("sns:Publish", Write, Topic, Inference),
    row("sns:DeleteTopic", Delete, Topic, Inference),
    row("sns:SetTopicAttributes", Read, Topic, Inference),
    row("sns:SetTopicAttributes", Write, Topic, Inference),
    row("sns:SetTopicAttributes", Delete, Topic, Inference),
    row("sns:AddPermission", Read, Topic, Inference),
    row("sns:AddPermission", Write, Topic, Inference),
    row("sns:AddPermission", Delete, Topic, Inference),
    // ---- functions: the Lambda page's levels; a code change is a takeover (P44) ----
    row("lambda:GetFunction", Read, Function, Page),
    row("lambda:UpdateFunctionCode", Write, Function, Page),
    row("lambda:UpdateFunctionConfiguration", Write, Function, Page),
    row("lambda:DeleteFunction", Delete, Function, Page),
    // ---- instances: the SSM page's levels; the rest an inference ----
    row("ssm:SendCommand", Write, Instance, Page),
    row("ssm:StartSession", Write, Instance, Page),
    row(
        "ec2-instance-connect:SendSSHPublicKey",
        Write,
        Instance,
        Inference,
    ),
    row("ec2:ModifyInstanceAttribute", Write, Instance, Inference),
    row("ec2:TerminateInstances", Delete, Instance, Inference),
    // ---- RDS, Aurora, ElastiCache ----
    // Logging in as a database user reads and writes what that user may (an inference). The
    // resource form is the RDS page's: a database user, not the instance (P46).
    Row {
        action: "rds-db:connect",
        deed: Read,
        target: Database,
        source: Inference,
        reading: Reading::DbUser,
    },
    Row {
        action: "rds-db:connect",
        deed: Write,
        target: Database,
        source: Inference,
        reading: Reading::DbUser,
    },
    // A new master password.
    row("rds:ModifyDBInstance", Read, Database, Inference),
    row("rds:ModifyDBInstance", Write, Database, Inference),
    row("rds:ModifyDBCluster", Read, Database, Inference),
    row("rds:ModifyDBCluster", Write, Database, Inference),
    row("rds:CreateDBSnapshot", Read, Database, Inference),
    row("rds:StartExportTask", Read, Database, Inference),
    row("rds:DeleteDBInstance", Delete, Database, Inference),
    row("rds:DeleteDBCluster", Delete, Database, Inference),
    row("elasticache:Connect", Read, Cache, Inference),
    row("elasticache:Connect", Write, Cache, Inference),
    row("elasticache:ModifyReplicationGroup", Read, Cache, Inference),
    row(
        "elasticache:ModifyReplicationGroup",
        Write,
        Cache,
        Inference,
    ),
    row(
        "elasticache:DeleteReplicationGroup",
        Delete,
        Cache,
        Inference,
    ),
];

/// Actions known to give nothing (Decision D-unmapped): control-plane reads, tags, logs, and
/// invoking a function, which runs its own code. Patterns, matched without regard to case.
pub(super) const NOTHING: &[&str] = &[
    "*:Describe*",
    "*:List*",
    "*:Get*Attributes",
    "*:TagResource",
    "*:UntagResource",
    "*:Tag*",
    "*:Untag*",
    "*:CreateTags",
    "*:DeleteTags",
    "logs:*",
    "lambda:InvokeFunction",
];

/// A row whose action takes an Aurora cluster's identifier ("DBClusterIdentifier The DB cluster
/// identifier for the DB cluster to be deleted", the RDS API reference): it does not act on an
/// `aws_db_instance`, so a deny of a deed on one need not cover it (docs/guardrail-import.md,
/// Decision 16). An allow still reads it, toward reachable.
pub(super) fn cluster_only(action: &str) -> bool {
    matches!(action, "rds:DeleteDBCluster" | "rds:ModifyDBCluster")
}

/// The service prefixes the rows name, for the note on an unknown action.
pub(super) fn has_rows(service: &str) -> bool {
    ROWS.iter().any(|r| {
        r.action
            .split_once(':')
            .is_some_and(|(s, _)| s.eq_ignore_ascii_case(service))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_names_a_service_and_an_action() {
        for r in ROWS {
            let (service, action) = r.action.split_once(':').expect("service:Action");
            assert!(!service.is_empty() && !action.is_empty(), "{}", r.action);
            assert!(!r.action.contains('*'), "{}", r.action);
        }
        // A row a page states is of a service whose page docs/iam-import.md quotes.
        for r in ROWS.iter().filter(|r| r.source == Source::Page) {
            let service = r.action.split_once(':').unwrap().0;
            assert!(
                ["sts", "iam", "lambda", "ssm"].contains(&service),
                "{}",
                r.action
            );
        }
        // Every indirect row is an inference.
        for r in ROWS.iter().filter(|r| r.reading == Reading::Indirect) {
            assert_eq!(r.source, Source::Inference, "{}", r.action);
        }
        // Every deed has a row, so a pattern can be written for each.
        for d in Deed::SEVEN {
            assert!(ROWS.iter().any(|r| r.deed == d), "{d:?}");
        }
    }
}
