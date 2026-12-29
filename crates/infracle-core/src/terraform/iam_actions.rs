//! The action table of AWS (docs/iam-import.md, The action table; Decision D-table): which
//! provider action gives which deed of P44 on which kind of declaration. It is data. Each row
//! says whether a page states it ([`Source::Page`]) or it is a reading of this table
//! ([`Source::Inference`]). The GCP rows are in `iam_gcp.rs`, next to the role table they read.

use super::proves::{Fact, Proves};
use super::skeleton::Deed;

/// The kinds of declaration an AWS row applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Target {
    Queue,
    Topic,
    Function,
    /// The channel of whoever may call a function by a permission (docs/callers.md, Decision 5).
    Calls,
    /// The URL of a function, a channel as well.
    Url,
    /// A channel of an API of API Gateway, for the routes with one kind of authorization (docs/callers.md, Decision 6).
    Api,
    Instance,
    /// An ECS service, or a task definition that no service names (docs/compute-roles.md, Decision 2).
    Ecs,
    /// The machines ECS tasks run on: a group or an instance, or the tasks where no host is a component.
    EcsHost,
    /// An Auto Scaling group with its instances.
    Group,
    /// A CodeBuild project.
    Project,
    /// A CloudFormation stack.
    Stack,
    GlueJob,
    /// A Batch job definition.
    BatchJob,
    /// A Step Functions state machine.
    StateMachine,
    /// An EKS cluster, with the nodes of it that are no component.
    Eks,
    /// An EKS node group with its machines.
    Nodegroup,
    /// An RDS instance or an Aurora cluster.
    Database,
    Cache,
    /// An S3 bucket with its objects (docs/data-policies.md, Decision 2).
    Bucket,
    /// A DynamoDB table with its indexes, its stream and its backups.
    Table,
    /// A Secrets Manager secret with its versions.
    Secret,
    /// A KMS key.
    Key,
    /// A repository of images of ECR, private or public (docs/compute-roles.md, Implemented (P51g)).
    Repository,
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
    /// The `Deny`s of a resource policy: their guardrails, which whoever deletes or replaces the
    /// policy lifts (docs/data-policies.md, Decision 4a).
    BucketPolicy,
    TablePolicy,
    SecretPolicy,
    KeyPolicy,
    QueuePolicy,
    TopicPolicy,
    /// Of a repository, with the policy of its registry.
    RepositoryPolicy,
    /// The public access block of the bucket (Decision 4b).
    BucketBlock,
    /// The public access block of the account; its action has no resource type.
    AccountBlock,
    /// The set of who holds a grant on the key, which its creator assumes (Decision 3).
    KeyGrantee,
    /// The set of what S3 Access Grants give, which their grantee assumes (Decision 3).
    AccessGrants,
    /// The set of who logs in to a restored copy of the database, which the restore creates
    /// (docs/data-policies.md, Decision 10).
    DatabaseCopy,
}

/// The kind of compute a target is, by the key it has in `compute_actions.tsv`. A new target has to say
/// which it is, so that its rows take their notes away (docs/compute-roles.md, Implemented (P51a)).
pub(super) fn compute_kind(target: Target) -> Option<&'static str> {
    match target {
        Target::Function => Some("function"),
        Target::Instance => Some("instance"),
        Target::Ecs => Some("ecs"),
        Target::EcsHost => Some("ecs-host"),
        Target::Group => Some("asg"),
        Target::Project => Some("codebuild"),
        Target::Stack => Some("stack"),
        Target::GlueJob => Some("glue"),
        Target::BatchJob => Some("batch"),
        Target::StateMachine => Some("states"),
        Target::Eks => Some("eks"),
        Target::Nodegroup => Some("nodegroup"),
        Target::Queue
        | Target::Topic
        | Target::Calls
        | Target::Url
        | Target::Api
        | Target::Database
        | Target::Cache
        | Target::Bucket
        | Target::Table
        | Target::Secret
        | Target::Key
        | Target::Repository
        | Target::Role
        | Target::User
        | Target::GroupMembers
        | Target::PolicyHolders
        | Target::EveryUser
        | Target::RoleInline
        | Target::RoleAttached
        | Target::UserInline
        | Target::UserAttached
        | Target::GroupInline
        | Target::GroupAttached
        | Target::GroupCopies
        | Target::PolicyCopies
        | Target::RoleBoundary
        | Target::UserBoundary
        | Target::BucketPolicy
        | Target::TablePolicy
        | Target::SecretPolicy
        | Target::KeyPolicy
        | Target::QueuePolicy
        | Target::TopicPolicy
        | Target::RepositoryPolicy
        | Target::BucketBlock
        | Target::AccountBlock
        | Target::KeyGrantee
        | Target::AccessGrants
        | Target::DatabaseCopy => None,
    }
}

impl Target {
    /// A data store that only the permission checks read (docs/data-policies.md).
    pub(super) fn is_store(self) -> bool {
        matches!(self, Bucket | Table | Secret | Key | Repository)
    }

    /// It has a resource policy the import reads: what a `grant` on it rewrites (Decision 5).
    pub(super) fn has_policy(self) -> bool {
        self.is_store() || matches!(self, Queue | Topic | Function | Calls | Url | Api | Project)
    }

    /// No attribute of the component shows that policy: only a resource of its own does, and where none does the
    /// policy is not known. The service evaluates it for a part of the actions only.
    pub(super) fn hides_policy(self) -> bool {
        matches!(self, Function | Calls | Url | Api | Project)
    }

    /// A way to call a function, directly or through an API, which the import makes a channel.
    pub(super) fn is_call(self) -> bool {
        matches!(self, Calls | Url | Api)
    }

    /// The target of the rows that delete or replace its resource policy. The import reads no `Deny`
    /// of a function's or a project's.
    pub(super) fn policy(self) -> Option<Target> {
        match self {
            Bucket => Some(BucketPolicy),
            Table => Some(TablePolicy),
            Secret => Some(SecretPolicy),
            Key => Some(KeyPolicy),
            Queue => Some(QueuePolicy),
            Topic => Some(TopicPolicy),
            Repository => Some(RepositoryPolicy),
            _ => None,
        }
    }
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
    /// A copy of the declaration's data, a snapshot, a backup or a volume, whose names the
    /// state does not give (docs/managed-templates.md, Decision 11): its resource is one of these
    /// resource types of the service reference, of the declaration. An Allow covers the
    /// declaration when it covers some such ARN, a Deny only when it covers every one. The objects
    /// of a bucket and the indexes and the stream of a table are read the same way
    /// (docs/data-policies.md, Decision 2), and so are the maintenance windows, their tasks and the
    /// sessions that may act on an instance (docs/compute-roles.md, Implemented (P51a)).
    Copies(&'static [&'static str]),
    /// The analysis of the compute gives the ARNs it is on, of these resource types of the service
    /// reference, for each declaration ([`Way`](super::compute_aws::Way)): the row does nothing to one
    /// that has none (docs/compute-roles.md, Decision 4).
    Way(&'static [&'static str]),
}

#[derive(Debug)]
pub(super) struct Row {
    pub action: &'static str,
    pub deed: Deed,
    pub target: Target,
    /// Where the row comes from. Documentation of the data: only the tests read it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub source: Source,
    pub reading: Reading,
    /// Whether the action does the deed by itself.
    pub proves: Proves,
}

const fn row(
    action: &'static str,
    deed: Deed,
    target: Target,
    source: Source,
    proves: Proves,
) -> Row {
    Row {
        action,
        deed,
        target,
        source,
        reading: Reading::Plain,
        proves,
    }
}

const fn way(
    action: &'static str,
    deed: Deed,
    target: Target,
    types: &'static [&'static str],
    source: Source,
    proves: Proves,
) -> Row {
    Row {
        action,
        deed,
        target,
        source,
        reading: Reading::Way(types),
        proves,
    }
}

const fn indirect(action: &'static str, deed: Deed, target: Target) -> Row {
    Row {
        action,
        deed,
        target,
        source: Source::Inference,
        reading: Reading::Indirect,
        proves: NoStep,
    }
}

use Deed::{Assume, Delete, Grant, Pass, Read, Revoke, Write};
use Fact::*;
use Proves::*;
use Source::{Inference, Page};
use Target::*;

pub(super) const ROWS: &[Row] = &[
    // ---- on permission sets ----
    row("sts:AssumeRole", Assume, Role, Page, Alone),
    Row {
        action: "iam:PassRole",
        deed: Pass,
        target: Role,
        source: Page,
        reading: Reading::PassRole,
        proves: NoStep,
    },
    // An add is a grant, a removal a revoke of the documents it removes (docs/grant-scope.md,
    // Adds and removes: PutRolePolicy "Adds or updates", DetachRolePolicy "Removes the
    // specified managed policy", the boundaries page's delegation example).
    row("iam:PutRolePolicy", Grant, Role, Page, NoStep),
    row("iam:PutRolePolicy", Revoke, RoleInline, Page, NoStep),
    row("iam:AttachRolePolicy", Grant, Role, Page, NoStep),
    row("iam:DeleteRolePolicy", Revoke, RoleInline, Page, NoStep),
    row("iam:DetachRolePolicy", Revoke, RoleAttached, Page, NoStep),
    row(
        "iam:PutRolePermissionsBoundary",
        Revoke,
        RoleBoundary,
        Page,
        NoStep,
    ),
    row(
        "iam:DeleteRolePermissionsBoundary",
        Revoke,
        RoleBoundary,
        Page,
        NoStep,
    ),
    row("iam:PutUserPolicy", Grant, User, Page, NoStep),
    row("iam:PutUserPolicy", Revoke, UserInline, Page, NoStep),
    row("iam:AttachUserPolicy", Grant, User, Page, NoStep),
    row("iam:DeleteUserPolicy", Revoke, UserInline, Page, NoStep),
    row("iam:DetachUserPolicy", Revoke, UserAttached, Page, NoStep),
    row(
        "iam:PutUserPermissionsBoundary",
        Revoke,
        UserBoundary,
        Page,
        NoStep,
    ),
    row(
        "iam:DeleteUserPermissionsBoundary",
        Revoke,
        UserBoundary,
        Page,
        NoStep,
    ),
    row("iam:PutGroupPolicy", Grant, GroupMembers, Page, NoStep),
    row("iam:PutGroupPolicy", Revoke, GroupInline, Page, NoStep),
    row("iam:AttachGroupPolicy", Grant, GroupMembers, Page, NoStep),
    row("iam:DeleteGroupPolicy", Revoke, GroupInline, Page, NoStep),
    row("iam:DetachGroupPolicy", Revoke, GroupAttached, Page, NoStep),
    row("iam:RemoveUserFromGroup", Revoke, GroupCopies, Page, NoStep),
    row(
        "iam:CreatePolicyVersion",
        Grant,
        PolicyHolders,
        Page,
        NoStep,
    ),
    row(
        "iam:CreatePolicyVersion",
        Revoke,
        PolicyCopies,
        Page,
        NoStep,
    ),
    row(
        "iam:SetDefaultPolicyVersion",
        Grant,
        PolicyHolders,
        Page,
        NoStep,
    ),
    row(
        "iam:SetDefaultPolicyVersion",
        Revoke,
        PolicyCopies,
        Page,
        NoStep,
    ),
    indirect("iam:UpdateAssumeRolePolicy", Pass, Role),
    indirect("iam:CreateAccessKey", Pass, User),
    indirect("iam:CreateLoginProfile", Pass, User),
    indirect("iam:UpdateLoginProfile", Pass, User),
    indirect("iam:AddUserToGroup", Grant, EveryUser),
    // ---- queues and topics: the SQS and SNS API references (docs/managed-templates.md, O6) ----
    row("sqs:ReceiveMessage", Read, Queue, Page, Alone),
    row("sqs:SendMessage", Write, Queue, Page, When(NoCustomerKey)),
    row("sqs:DeleteMessage", Delete, Queue, Page, No),
    row("sqs:PurgeQueue", Delete, Queue, Page, No),
    row("sqs:DeleteQueue", Delete, Queue, Page, Alone),
    // Rewriting the resource policy is a `grant` on the channel (docs/data-policies.md, Decision
    // 5). AddPermission only adds a statement; RemovePermission removes one by its label.
    row("sqs:SetQueueAttributes", Grant, Queue, Inference, NoStep),
    row(
        "sqs:SetQueueAttributes",
        Revoke,
        QueuePolicy,
        Inference,
        NoStep,
    ),
    row("sqs:AddPermission", Grant, Queue, Inference, NoStep),
    row(
        "sqs:RemovePermission",
        Revoke,
        QueuePolicy,
        Inference,
        NoStep,
    ),
    row("sns:Subscribe", Read, Topic, Page, No),
    row("sns:Publish", Write, Topic, Page, When(NoCustomerKey)),
    row("sns:DeleteTopic", Delete, Topic, Page, Alone),
    row("sns:SetTopicAttributes", Grant, Topic, Inference, NoStep),
    row(
        "sns:SetTopicAttributes",
        Revoke,
        TopicPolicy,
        Inference,
        NoStep,
    ),
    row("sns:AddPermission", Grant, Topic, Inference, NoStep),
    row(
        "sns:RemovePermission",
        Revoke,
        TopicPolicy,
        Inference,
        NoStep,
    ),
    // ---- functions: the Lambda page's levels; a code change is a takeover (P44). The settings
    // of UpdateFunctionConfiguration take it over through a layer, a reading (O6) ----
    row(
        "lambda:GetFunction",
        Read,
        Function,
        Page,
        When(NoCustomerKey),
    ),
    // The other calls that return its settings, and in them its environment (docs/compute-roles.md,
    // Decision 6). `ListFunctions` has no resource type.
    row(
        "lambda:GetFunctionConfiguration",
        Read,
        Function,
        Inference,
        No,
    ),
    row(
        "lambda:ListVersionsByFunction",
        Read,
        Function,
        Inference,
        No,
    ),
    way("lambda:ListFunctions", Read, Function, &[""], Inference, No),
    row(
        "lambda:UpdateFunctionCode",
        Write,
        Function,
        Page,
        When(NoCustomerKey),
    ),
    row(
        "lambda:UpdateFunctionConfiguration",
        Write,
        Function,
        Inference,
        No,
    ),
    row("lambda:DeleteFunction", Delete, Function, Page, Alone),
    // PutResourcePolicy has no row: on a function it also needs AddPermission and
    // RemovePermission, so AddPermission decides.
    row("lambda:AddPermission", Grant, Function, Inference, NoStep),
    // ---- the calls of a function (docs/callers.md, Decision 5): to call it changes neither its code nor its data, so
    // it is `write` on the channel and nothing on the function ----
    row("lambda:InvokeFunction", Write, Calls, Page, Alone),
    // "Both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction`" for a URL made since October 2025.
    row("lambda:InvokeFunctionUrl", Write, Url, Page, No),
    // Whoever may say who calls: by the function's policy, by a URL of its own, by the authorization of one, or by a
    // source of events that he fills.
    row("lambda:AddPermission", Grant, Calls, Page, NoStep),
    row("lambda:AddPermission", Grant, Url, Page, NoStep),
    row(
        "lambda:CreateFunctionUrlConfig",
        Grant,
        Calls,
        Inference,
        NoStep,
    ),
    row(
        "lambda:UpdateFunctionUrlConfig",
        Grant,
        Url,
        Inference,
        NoStep,
    ),
    way(
        "lambda:CreateEventSourceMapping",
        Grant,
        Calls,
        &[""],
        Inference,
        NoStep,
    ),
    way(
        "lambda:UpdateEventSourceMapping",
        Grant,
        Calls,
        &["eventSourceMapping"],
        Inference,
        NoStep,
    ),
    // ---- the channels of an API (docs/callers.md, Decision 6) ----
    way(
        "execute-api:Invoke",
        Write,
        Api,
        &["execute-api-general"],
        Page,
        No,
    ),
    // Whoever changes the API takes its authorization off, or calls by a test of it.
    way(
        "apigateway:POST",
        Grant,
        Api,
        &["Integrations"],
        Inference,
        NoStep,
    ),
    way(
        "apigateway:PUT",
        Grant,
        Api,
        &["Api", "RestApi"],
        Inference,
        NoStep,
    ),
    way(
        "apigateway:PATCH",
        Grant,
        Api,
        &["Api", "RestApi", "Route", "Method"],
        Inference,
        NoStep,
    ),
    way(
        "apigateway:UpdateRestApiPolicy",
        Grant,
        Api,
        &["RestApi"],
        Inference,
        NoStep,
    ),
    // ---- instances: the SSM page's levels and the API references; the rest an inference ----
    row("ssm:SendCommand", Write, Instance, Page, No),
    row("ssm:StartSession", Write, Instance, Page, No),
    // A State Manager association installs what its document says on its targets (Decision 11).
    row("ssm:CreateAssociation", Write, Instance, Page, No),
    row("ssm:UpdateAssociation", Write, Instance, Inference, No),
    row(
        "ec2-instance-connect:SendSSHPublicKey",
        Write,
        Instance,
        Page,
        No,
    ),
    // The serial console's login needs a password or GRUB set up, which the state does not show.
    row(
        "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
        Write,
        Instance,
        Inference,
        No,
    ),
    row(
        "ec2:ModifyInstanceAttribute",
        Write,
        Instance,
        Inference,
        No,
    ),
    // A root volume from an image of the caller's ("The ID of the AMI to use to restore the root
    // volume"), and CreateAssociation many times over (docs/compute-roles.md, Decision 4).
    row("ec2:CreateReplaceRootVolumeTask", Write, Instance, Page, No),
    row("ssm:CreateAssociationBatch", Write, Instance, Page, No),
    // The resource of these is a maintenance window, a task of one or a session, and not the
    // instance it reaches. Read as copies are: an Allow of some window gives the deed, and a Deny on
    // the instance's ARN does not bind the call (docs/compute-roles.md, Implemented (P51a)).
    Row {
        action: "ssm:RegisterTaskWithMaintenanceWindow",
        deed: Write,
        target: Instance,
        source: Inference,
        reading: Reading::Copies(&["maintenancewindow"]),
        proves: No,
    },
    Row {
        action: "ssm:UpdateMaintenanceWindowTask",
        deed: Write,
        target: Instance,
        source: Inference,
        reading: Reading::Copies(&["maintenancewindow", "windowtask"]),
        proves: No,
    },
    Row {
        action: "ssm:ResumeSession",
        deed: Write,
        target: Instance,
        source: Inference,
        reading: Reading::Copies(&["session"]),
        proves: No,
    },
    row("ec2:TerminateInstances", Delete, Instance, Page, Alone),
    // A snapshot of a volume holds the instance's data; sharing one hands it to another account.
    Row {
        action: "ec2:CreateSnapshot",
        deed: Read,
        target: Instance,
        source: Inference,
        reading: Reading::Copies(&["volume"]),
        proves: No,
    },
    Row {
        action: "ec2:ModifySnapshotAttribute",
        deed: Read,
        target: Instance,
        source: Inference,
        reading: Reading::Copies(&["snapshot"]),
        proves: No,
    },
    // Its user data.
    row(
        "ec2:DescribeInstanceAttribute",
        Read,
        Instance,
        Inference,
        No,
    ),
    row("ec2:GetLaunchTemplateData", Read, Instance, Inference, No),
    // ---- compute that runs as a role (docs/compute-roles.md, Decision 4): data/rows.tsv of the
    // prototype has the page and the sentence of each, and `compute_aws.rs` the conditions ----
    way("ecs:ExecuteCommand", Write, Ecs, &["task"], Page, No),
    way("ssm:StartSession", Write, Ecs, &["task"], Page, No),
    way(
        "ecs:RegisterContainerInstance",
        Write,
        Ecs,
        &["cluster"],
        Inference,
        No,
    ),
    way(
        "ecs:UpdateExpressGatewayService",
        Write,
        Ecs,
        &["service"],
        Inference,
        No,
    ),
    way(
        "ecs:UpdateService",
        Delete,
        Ecs,
        &["service"],
        Inference,
        No,
    ),
    way("ecs:DeleteService", Delete, Ecs, &["service"], Page, Alone),
    way(
        "ecs:UpdateTaskSet",
        Delete,
        Ecs,
        &["task-set"],
        Inference,
        No,
    ),
    way("ecs:DeleteTaskSet", Delete, Ecs, &["task-set"], Page, No),
    way(
        "ecs:RunTask",
        Write,
        EcsHost,
        &["task-definition"],
        Inference,
        No,
    ),
    way(
        "ecs:StartTask",
        Write,
        EcsHost,
        &["task-definition"],
        Inference,
        No,
    ),
    way(
        "ecs:UpdateService",
        Write,
        EcsHost,
        &["service"],
        Inference,
        No,
    ),
    way(
        "ecs:CreateService",
        Write,
        EcsHost,
        &["service"],
        Inference,
        No,
    ),
    way(
        "ecs:CreateTaskSet",
        Write,
        EcsHost,
        &["task-set"],
        Inference,
        No,
    ),
    way(
        "ecs:CreateDaemon",
        Write,
        EcsHost,
        &["daemon"],
        Inference,
        No,
    ),
    way(
        "ecs:UpdateDaemon",
        Write,
        EcsHost,
        &["daemon"],
        Inference,
        No,
    ),
    // What writes an instance writes the instances of a group.
    way("ssm:SendCommand", Write, Group, &["instance"], Page, No),
    way("ssm:StartSession", Write, Group, &["instance"], Page, No),
    way(
        "ssm:CreateAssociation",
        Write,
        Group,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ssm:UpdateAssociation",
        Write,
        Group,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ssm:CreateAssociationBatch",
        Write,
        Group,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ec2-instance-connect:SendSSHPublicKey",
        Write,
        Group,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
        Write,
        Group,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:ModifyInstanceAttribute",
        Write,
        Group,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:CreateReplaceRootVolumeTask",
        Write,
        Group,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ssm:RegisterTaskWithMaintenanceWindow",
        Write,
        Group,
        &["maintenancewindow"],
        Inference,
        No,
    ),
    way(
        "ssm:UpdateMaintenanceWindowTask",
        Write,
        Group,
        &["maintenancewindow", "windowtask"],
        Inference,
        No,
    ),
    way(
        "ssm:ResumeSession",
        Write,
        Group,
        &["session"],
        Inference,
        No,
    ),
    // A version of the launch template carries an image and an instance profile of the caller's, "even
    // if they don't have the iam:PassRole permission".
    way(
        "ec2:CreateLaunchTemplateVersion",
        Write,
        Group,
        &["launch-template"],
        Page,
        No,
    ),
    way(
        "ec2:ModifyLaunchTemplate",
        Write,
        Group,
        &["launch-template"],
        Page,
        No,
    ),
    way(
        "ec2:CreateLaunchTemplateVersion",
        Pass,
        Role,
        &["launch-template"],
        Page,
        NoStep,
    ),
    way(
        "ec2:ModifyLaunchTemplate",
        Pass,
        Role,
        &["launch-template"],
        Page,
        NoStep,
    ),
    way(
        "autoscaling:UpdateAutoScalingGroup",
        Delete,
        Group,
        &["autoScalingGroup"],
        Page,
        No,
    ),
    way(
        "autoscaling:DeleteAutoScalingGroup",
        Delete,
        Group,
        &["autoScalingGroup"],
        Page,
        Alone,
    ),
    way(
        "autoscaling:SetDesiredCapacity",
        Delete,
        Group,
        &["autoScalingGroup"],
        Inference,
        No,
    ),
    way(
        "autoscaling:PutScheduledUpdateGroupAction",
        Delete,
        Group,
        &["autoScalingGroup"],
        Inference,
        No,
    ),
    way(
        "autoscaling:BatchPutScheduledUpdateGroupAction",
        Delete,
        Group,
        &["autoScalingGroup"],
        Inference,
        No,
    ),
    // EKS (P51d). A node group runs as its cluster does, so what writes the cluster writes it.
    way(
        "eks:AssociateAccessPolicy",
        Write,
        Eks,
        &["access-entry"],
        Page,
        No,
    ),
    way(
        "eks:CreateAccessEntry",
        Write,
        Eks,
        &["cluster"],
        Inference,
        No,
    ),
    way(
        "eks:UpdateAccessEntry",
        Write,
        Eks,
        &["access-entry"],
        Inference,
        No,
    ),
    way(
        "eks:AssociateIdentityProviderConfig",
        Write,
        Eks,
        &["cluster"],
        Inference,
        No,
    ),
    way(
        "eks:UpdateCapability",
        Write,
        Eks,
        &["capability"],
        Inference,
        No,
    ),
    way("eks:CreateAddon", Write, Eks, &["cluster"], Inference, No),
    way("eks:UpdateAddon", Write, Eks, &["addon"], Inference, No),
    way("eks:DescribeAddon", Read, Eks, &["addon"], Inference, No),
    way(
        "eks:UpdateNodegroupVersion",
        Write,
        Eks,
        &["nodegroup"],
        Inference,
        No,
    ),
    way(
        "eks:AssociateAccessPolicy",
        Write,
        Nodegroup,
        &["access-entry"],
        Page,
        No,
    ),
    way(
        "eks:CreateAccessEntry",
        Write,
        Nodegroup,
        &["cluster"],
        Inference,
        No,
    ),
    way(
        "eks:UpdateAccessEntry",
        Write,
        Nodegroup,
        &["access-entry"],
        Inference,
        No,
    ),
    way(
        "eks:AssociateIdentityProviderConfig",
        Write,
        Nodegroup,
        &["cluster"],
        Inference,
        No,
    ),
    way(
        "eks:UpdateCapability",
        Write,
        Nodegroup,
        &["capability"],
        Inference,
        No,
    ),
    way(
        "eks:CreateAddon",
        Write,
        Nodegroup,
        &["cluster"],
        Inference,
        No,
    ),
    way(
        "eks:UpdateAddon",
        Write,
        Nodegroup,
        &["addon"],
        Inference,
        No,
    ),
    way(
        "eks:UpdateNodegroupVersion",
        Write,
        Nodegroup,
        &["nodegroup"],
        Inference,
        No,
    ),
    way("eks:DeleteCluster", Delete, Eks, &["cluster"], Page, No),
    way(
        "eks:DeleteFargateProfile",
        Delete,
        Eks,
        &["fargateprofile"],
        Page,
        No,
    ),
    way(
        "eks:DeleteNodegroup",
        Delete,
        Nodegroup,
        &["nodegroup"],
        Page,
        Alone,
    ),
    way(
        "eks:UpdateNodegroupConfig",
        Delete,
        Nodegroup,
        &["nodegroup"],
        Inference,
        No,
    ),
    // Its nodes are machines. Those of no component are the cluster's.
    way("ssm:SendCommand", Write, Eks, &["instance"], Page, No),
    way("ssm:StartSession", Write, Eks, &["instance"], Page, No),
    way("ssm:CreateAssociation", Write, Eks, &["instance"], Page, No),
    way(
        "ssm:UpdateAssociation",
        Write,
        Eks,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ssm:CreateAssociationBatch",
        Write,
        Eks,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ec2-instance-connect:SendSSHPublicKey",
        Write,
        Eks,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
        Write,
        Eks,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:ModifyInstanceAttribute",
        Write,
        Eks,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:CreateReplaceRootVolumeTask",
        Write,
        Eks,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ssm:RegisterTaskWithMaintenanceWindow",
        Write,
        Eks,
        &["maintenancewindow"],
        Inference,
        No,
    ),
    way(
        "ssm:UpdateMaintenanceWindowTask",
        Write,
        Eks,
        &["maintenancewindow", "windowtask"],
        Inference,
        No,
    ),
    way("ssm:ResumeSession", Write, Eks, &["session"], Inference, No),
    way("ssm:SendCommand", Write, Nodegroup, &["instance"], Page, No),
    way(
        "ssm:StartSession",
        Write,
        Nodegroup,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ssm:CreateAssociation",
        Write,
        Nodegroup,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ssm:UpdateAssociation",
        Write,
        Nodegroup,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ssm:CreateAssociationBatch",
        Write,
        Nodegroup,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ec2-instance-connect:SendSSHPublicKey",
        Write,
        Nodegroup,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
        Write,
        Nodegroup,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:ModifyInstanceAttribute",
        Write,
        Nodegroup,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:CreateReplaceRootVolumeTask",
        Write,
        Nodegroup,
        &["instance"],
        Page,
        No,
    ),
    way(
        "ssm:RegisterTaskWithMaintenanceWindow",
        Write,
        Nodegroup,
        &["maintenancewindow"],
        Inference,
        No,
    ),
    way(
        "ssm:UpdateMaintenanceWindowTask",
        Write,
        Nodegroup,
        &["maintenancewindow", "windowtask"],
        Inference,
        No,
    ),
    way(
        "ssm:ResumeSession",
        Write,
        Nodegroup,
        &["session"],
        Inference,
        No,
    ),
    way(
        "autoscaling:UpdateAutoScalingGroup",
        Delete,
        Nodegroup,
        &["autoScalingGroup"],
        Page,
        No,
    ),
    way(
        "autoscaling:DeleteAutoScalingGroup",
        Delete,
        Nodegroup,
        &["autoScalingGroup"],
        Page,
        No,
    ),
    way(
        "autoscaling:SetDesiredCapacity",
        Delete,
        Nodegroup,
        &["autoScalingGroup"],
        Inference,
        No,
    ),
    way(
        "autoscaling:PutScheduledUpdateGroupAction",
        Delete,
        Nodegroup,
        &["autoScalingGroup"],
        Inference,
        No,
    ),
    way(
        "autoscaling:BatchPutScheduledUpdateGroupAction",
        Delete,
        Nodegroup,
        &["autoScalingGroup"],
        Inference,
        No,
    ),
    // Who may describe it reads what it is given (Decision 6). An action with no resource type is
    // named on "*" alone.
    way(
        "ecs:DescribeTaskDefinition",
        Read,
        Ecs,
        &[""],
        Inference,
        No,
    ),
    way(
        "ecs:DescribeExpressGatewayService",
        Read,
        Ecs,
        &["service"],
        Inference,
        No,
    ),
    way(
        "ec2:DescribeLaunchTemplateVersions",
        Read,
        Group,
        &[""],
        Inference,
        No,
    ),
    way(
        "autoscaling:DescribeLaunchConfigurations",
        Read,
        Group,
        &[""],
        Inference,
        No,
    ),
    way(
        "ec2:DescribeInstanceAttribute",
        Read,
        Group,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:GetLaunchTemplateData",
        Read,
        Group,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:DescribeLaunchTemplateVersions",
        Read,
        Nodegroup,
        &[""],
        Inference,
        No,
    ),
    way(
        "ec2:DescribeInstanceAttribute",
        Read,
        Nodegroup,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "ec2:GetLaunchTemplateData",
        Read,
        Nodegroup,
        &["instance"],
        Inference,
        No,
    ),
    way(
        "codebuild:BatchGetProjects",
        Read,
        Project,
        &["project"],
        Inference,
        Alone,
    ),
    way(
        "codebuild:BatchGetBuilds",
        Read,
        Project,
        &["project"],
        Inference,
        No,
    ),
    way(
        "codebuild:BatchGetBuildBatches",
        Read,
        Project,
        &["project"],
        Inference,
        No,
    ),
    way(
        "codebuild:BatchGetSandboxes",
        Read,
        Project,
        &["project"],
        Inference,
        No,
    ),
    way(
        "cloudformation:DescribeStacks",
        Read,
        Stack,
        &["stack"],
        Inference,
        No,
    ),
    way(
        "cloudformation:GetTemplate",
        Read,
        Stack,
        &["stack"],
        Inference,
        No,
    ),
    way(
        "cloudformation:GetTemplateSummary",
        Read,
        Stack,
        &["stack"],
        Inference,
        No,
    ),
    way(
        "cloudformation:DescribeChangeSet",
        Read,
        Stack,
        &["stack"],
        Inference,
        No,
    ),
    way("glue:GetJob", Read, GlueJob, &["job"], Inference, No),
    way("glue:BatchGetJobs", Read, GlueJob, &["job"], Inference, No),
    way("glue:GetJobs", Read, GlueJob, &[""], Inference, No),
    way(
        "batch:DescribeJobDefinitions",
        Read,
        BatchJob,
        &[""],
        Inference,
        Alone,
    ),
    way("batch:DescribeJobs", Read, BatchJob, &[""], Inference, No),
    way(
        "states:DescribeStateMachine",
        Read,
        StateMachine,
        &["statemachine"],
        Inference,
        When(NoCustomerKey),
    ),
    way(
        "states:DescribeStateMachineForExecution",
        Read,
        StateMachine,
        &["execution"],
        Inference,
        No,
    ),
    // "A consumer cannot edit or run a project" (CodeBuild, Working with shared projects), so whoever writes its
    // policy gives a read of it and no more.
    way(
        "codebuild:PutResourcePolicy",
        Read,
        Project,
        &["project"],
        Inference,
        No,
    ),
    way(
        "codebuild:StartBuild",
        Write,
        Project,
        &["project"],
        Page,
        No,
    ),
    way(
        "codebuild:StartBuildBatch",
        Write,
        Project,
        &["project"],
        Page,
        No,
    ),
    way(
        "codebuild:StartSandbox",
        Write,
        Project,
        &["project"],
        Inference,
        No,
    ),
    way(
        "codebuild:StartCommandExecution",
        Write,
        Project,
        &["sandbox"],
        Page,
        No,
    ),
    way(
        "codebuild:StartSandboxConnection",
        Write,
        Project,
        &["sandbox"],
        Inference,
        No,
    ),
    way(
        "codebuild:UpdateProject",
        Write,
        Project,
        &["project"],
        Inference,
        No,
    ),
    way(
        "codebuild:DeleteProject",
        Delete,
        Project,
        &["project"],
        Page,
        Alone,
    ),
    way(
        "cloudformation:UpdateStack",
        Write,
        Stack,
        &["stack"],
        Page,
        No,
    ),
    way(
        "cloudformation:ExecuteChangeSet",
        Write,
        Stack,
        &["stack"],
        Page,
        No,
    ),
    way(
        "cloudformation:DeleteStack",
        Delete,
        Stack,
        &["stack"],
        Page,
        No,
    ),
    way("glue:StartJobRun", Write, GlueJob, &["job"], Page, No),
    way("glue:UpdateJob", Write, GlueJob, &["job"], Inference, No),
    way(
        "glue:UpdateJobFromSourceControl",
        Write,
        GlueJob,
        &["job"],
        Page,
        No,
    ),
    way("glue:CreateTrigger", Write, GlueJob, &["trigger"], Page, No),
    way("glue:UpdateTrigger", Write, GlueJob, &["trigger"], Page, No),
    way("glue:DeleteJob", Delete, GlueJob, &["job"], Page, Alone),
    way(
        "batch:SubmitJob",
        Write,
        BatchJob,
        &["job-definition", "job-definition-revision"],
        Page,
        No,
    ),
    way(
        "batch:DeregisterJobDefinition",
        Delete,
        BatchJob,
        &["job-definition-revision"],
        Page,
        Alone,
    ),
    way(
        "states:UpdateStateMachine",
        Write,
        StateMachine,
        &["statemachine"],
        Inference,
        No,
    ),
    way(
        "states:DeleteStateMachine",
        Delete,
        StateMachine,
        &["statemachine"],
        Page,
        Alone,
    ),
    // ---- RDS, Aurora, ElastiCache ----
    // Logging in as a database user reads and writes what that user may (an inference). The
    // resource form is the RDS page's: a database user, not the instance (P46).
    Row {
        action: "rds-db:connect",
        deed: Read,
        target: Database,
        source: Inference,
        reading: Reading::DbUser,
        proves: No,
    },
    Row {
        action: "rds-db:connect",
        deed: Write,
        target: Database,
        source: Inference,
        reading: Reading::DbUser,
        proves: No,
    },
    // A new master password.
    row("rds:ModifyDBInstance", Read, Database, Page, No),
    row("rds:ModifyDBInstance", Write, Database, Page, No),
    row("rds:ModifyDBCluster", Read, Database, Inference, No),
    row("rds:ModifyDBCluster", Write, Database, Inference, No),
    // A new master password of a tenant database, which holds data of the instance.
    row("rds:ModifyTenantDatabase", Read, Database, Inference, No),
    row("rds:ModifyTenantDatabase", Write, Database, Inference, No),
    row("rds:CreateDBSnapshot", Read, Database, Inference, No),
    row("rds:StartExportTask", Read, Database, Page, No),
    row(
        "rds:DeleteDBInstance",
        Delete,
        Database,
        Page,
        When(NoTenants),
    ),
    row("rds:DeleteDBCluster", Delete, Database, Page, No),
    // The data of one tenant of the instance.
    row("rds:DeleteTenantDatabase", Delete, Database, Inference, No),
    // A restored copy holds the data and keeps the logins, so a restore creates the set of who logs in
    // to it, and gives nothing on its own (docs/data-policies.md, Decision 10).
    Row {
        action: "rds:RestoreDBInstanceFromDBSnapshot",
        deed: Assume,
        target: DatabaseCopy,
        source: Inference,
        reading: Reading::Copies(&["snapshot", "cluster-snapshot"]),
        proves: No,
    },
    Row {
        action: "rds:RestoreDBInstanceToPointInTime",
        deed: Assume,
        target: DatabaseCopy,
        source: Inference,
        reading: Reading::Copies(&["auto-backup", "db"]),
        proves: No,
    },
    Row {
        action: "rds:RestoreDBClusterFromSnapshot",
        deed: Assume,
        target: DatabaseCopy,
        source: Inference,
        reading: Reading::Copies(&["cluster-snapshot", "snapshot"]),
        proves: No,
    },
    Row {
        action: "rds:RestoreDBClusterToPointInTime",
        deed: Assume,
        target: DatabaseCopy,
        source: Inference,
        reading: Reading::Copies(&["cluster-auto-backup", "cluster"]),
        proves: No,
    },
    // Sharing or copying a snapshot hands the data on (docs/managed-templates.md, Decision 11).
    Row {
        action: "rds:ModifyDBSnapshotAttribute",
        deed: Read,
        target: Database,
        source: Inference,
        reading: Reading::Copies(&["snapshot"]),
        proves: No,
    },
    Row {
        action: "rds:ModifyDBClusterSnapshotAttribute",
        deed: Read,
        target: Database,
        source: Inference,
        reading: Reading::Copies(&["cluster-snapshot"]),
        proves: No,
    },
    Row {
        action: "rds:CopyDBSnapshot",
        deed: Read,
        target: Database,
        source: Inference,
        reading: Reading::Copies(&["snapshot"]),
        proves: No,
    },
    // The Data API runs SQL on an Aurora cluster with a login its caller reads from Secrets Manager:
    // the row gives a set nothing unless it reads one (docs/data-policies.md, Decision 10).
    row("rds-data:ExecuteStatement", Read, Database, Inference, No),
    row("rds-data:ExecuteStatement", Write, Database, Inference, No),
    row("elasticache:Connect", Read, Cache, Inference, No),
    row("elasticache:Connect", Write, Cache, Inference, No),
    row(
        "elasticache:ModifyReplicationGroup",
        Read,
        Cache,
        Inference,
        No,
    ),
    row(
        "elasticache:ModifyReplicationGroup",
        Write,
        Cache,
        Inference,
        No,
    ),
    row(
        "elasticache:DeleteReplicationGroup",
        Delete,
        Cache,
        Page,
        When(NoGlobalDatastore),
    ),
    // ---- data stores (docs/data-policies.md, Decision 3): data/rows.tsv of the prototype has the
    // page and the sentence of each. An object, an index, a stream or a backup is its store's: an
    // Allow of some gives the deed, a Deny takes it only when it covers every one (Decision 2) ----
    Row {
        action: "s3:GetObject",
        deed: Read,
        target: Bucket,
        source: Page,
        reading: Reading::Copies(&["object"]),
        proves: When(KeysShown),
    },
    Row {
        action: "s3:GetObjectVersion",
        deed: Read,
        target: Bucket,
        source: Inference,
        reading: Reading::Copies(&["object"]),
        proves: No,
    },
    Row {
        action: "s3:PutObject",
        deed: Write,
        target: Bucket,
        source: Page,
        reading: Reading::Copies(&["object"]),
        proves: When(NoCustomerKey),
    },
    Row {
        action: "s3:DeleteObject",
        deed: Delete,
        target: Bucket,
        source: Page,
        reading: Reading::Copies(&["object"]),
        proves: No,
    },
    Row {
        action: "s3:DeleteObjectVersion",
        deed: Delete,
        target: Bucket,
        source: Inference,
        reading: Reading::Copies(&["object"]),
        proves: No,
    },
    // A rule that expires every object; a key that is deleted later.
    // Of a bucket that holds code, with what empties it (bucket_names.rs).
    way("s3:DeleteBucket", Write, Bucket, &["bucket"], Inference, No),
    row(
        "s3:PutLifecycleConfiguration",
        Delete,
        Bucket,
        Inference,
        No,
    ),
    Row {
        action: "s3:UpdateObjectEncryption",
        deed: Delete,
        target: Bucket,
        source: Inference,
        reading: Reading::Copies(&["object"]),
        proves: No,
    },
    // Who rewrites the policy or a list names a principal of its own (Decision 5). The lists give
    // nothing where the state proves them off ([`needs_lists`]), the access points only where the
    // bucket's policy delegates to them (`iam_aws/resource.rs`, `delegates`).
    row("s3:PutBucketPolicy", Grant, Bucket, Page, NoStep),
    row("s3:PutBucketAcl", Grant, Bucket, Inference, NoStep),
    Row {
        action: "s3:PutObjectAcl",
        deed: Grant,
        target: Bucket,
        source: Inference,
        reading: Reading::Copies(&["object"]),
        proves: NoStep,
    },
    Row {
        action: "s3:PutObjectVersionAcl",
        deed: Grant,
        target: Bucket,
        source: Inference,
        reading: Reading::Copies(&["object"]),
        proves: NoStep,
    },
    Row {
        action: "s3:PutAccessPointPolicy",
        deed: Grant,
        target: Bucket,
        source: Inference,
        reading: Reading::Copies(&["accesspoint"]),
        proves: NoStep,
    },
    Row {
        action: "s3:CreateAccessPoint",
        deed: Grant,
        target: Bucket,
        source: Inference,
        reading: Reading::Copies(&["accesspoint"]),
        proves: NoStep,
    },
    row("s3:PutBucketPolicy", Revoke, BucketPolicy, Page, NoStep),
    row("s3:DeleteBucketPolicy", Revoke, BucketPolicy, Page, NoStep),
    row(
        "s3:PutBucketPublicAccessBlock",
        Revoke,
        BucketBlock,
        Page,
        NoStep,
    ),
    row(
        "s3:PutAccountPublicAccessBlock",
        Revoke,
        AccountBlock,
        Page,
        NoStep,
    ),
    row(
        "s3:GetDataAccess",
        Assume,
        AccessGrants,
        Inference,
        When(NamedGrant),
    ),
    row("dynamodb:PutResourcePolicy", Grant, Table, Page, NoStep),
    row(
        "dynamodb:PutResourcePolicy",
        Revoke,
        TablePolicy,
        Page,
        NoStep,
    ),
    row(
        "dynamodb:DeleteResourcePolicy",
        Revoke,
        TablePolicy,
        Page,
        NoStep,
    ),
    row(
        "secretsmanager:PutResourcePolicy",
        Grant,
        Secret,
        Page,
        NoStep,
    ),
    row(
        "secretsmanager:PutResourcePolicy",
        Revoke,
        SecretPolicy,
        Page,
        NoStep,
    ),
    row(
        "secretsmanager:DeleteResourcePolicy",
        Revoke,
        SecretPolicy,
        Page,
        NoStep,
    ),
    row("kms:PutKeyPolicy", Grant, Key, Page, NoStep),
    // On a multi-Region key only ([`replicates`]): the caller writes the key policy of the replica,
    // which holds the same key material.
    row("kms:ReplicateKey", Grant, Key, Page, NoStep),
    row("kms:PutKeyPolicy", Revoke, KeyPolicy, Page, NoStep),
    row("kms:CreateGrant", Assume, KeyGrantee, Page, No),
    row("dynamodb:GetItem", Read, Table, Page, Alone),
    row("dynamodb:BatchGetItem", Read, Table, Page, Alone),
    Row {
        action: "dynamodb:Query",
        deed: Read,
        target: Table,
        source: Page,
        reading: Reading::Copies(&["table", "index"]),
        proves: Alone,
    },
    Row {
        action: "dynamodb:Scan",
        deed: Read,
        target: Table,
        source: Page,
        reading: Reading::Copies(&["table", "index"]),
        proves: Alone,
    },
    Row {
        action: "dynamodb:PartiQLSelect",
        deed: Read,
        target: Table,
        source: Page,
        reading: Reading::Copies(&["table", "index"]),
        proves: Alone,
    },
    Row {
        action: "dynamodb:GetRecords",
        deed: Read,
        target: Table,
        source: Page,
        reading: Reading::Copies(&["stream"]),
        proves: No,
    },
    row(
        "dynamodb:ExportTableToPointInTime",
        Read,
        Table,
        Inference,
        No,
    ),
    row(
        "dynamodb:EnableKinesisStreamingDestination",
        Read,
        Table,
        Inference,
        No,
    ),
    Row {
        action: "dynamodb:RestoreTableFromBackup",
        deed: Read,
        target: Table,
        source: Inference,
        reading: Reading::Copies(&["backup", "table"]),
        proves: No,
    },
    row(
        "dynamodb:RestoreTableToPointInTime",
        Read,
        Table,
        Inference,
        No,
    ),
    row("dynamodb:PutItem", Write, Table, Page, When(NoCustomerKey)),
    row(
        "dynamodb:UpdateItem",
        Write,
        Table,
        Page,
        When(NoCustomerKey),
    ),
    row(
        "dynamodb:BatchWriteItem",
        Write,
        Table,
        Page,
        When(NoCustomerKey),
    ),
    row("dynamodb:PartiQLInsert", Write, Table, Page, No),
    row(
        "dynamodb:PartiQLUpdate",
        Write,
        Table,
        Page,
        When(NoCustomerKey),
    ),
    row("dynamodb:DeleteItem", Delete, Table, Page, No),
    row("dynamodb:BatchWriteItem", Delete, Table, Page, No),
    row("dynamodb:PartiQLDelete", Delete, Table, Inference, No),
    row("dynamodb:DeleteTable", Delete, Table, Page, Alone),
    row("dynamodb:UpdateTimeToLive", Delete, Table, Inference, No),
    row("secretsmanager:GetSecretValue", Read, Secret, Page, Alone),
    row(
        "secretsmanager:PutSecretValue",
        Write,
        Secret,
        Page,
        When(NoCustomerKey),
    ),
    row(
        "secretsmanager:UpdateSecret",
        Write,
        Secret,
        Page,
        When(NoCustomerKey),
    ),
    row(
        "secretsmanager:UpdateSecretVersionStage",
        Write,
        Secret,
        Inference,
        No,
    ),
    row("secretsmanager:RotateSecret", Write, Secret, Inference, No),
    row(
        "secretsmanager:DeleteSecret",
        Delete,
        Secret,
        Page,
        When(NoSecretReplica),
    ),
    // `read` of a key is using it to decrypt. No action gives `write` on one.
    row("kms:Decrypt", Read, Key, Page, When(Decrypts)),
    row("kms:ReEncryptFrom", Read, Key, Inference, No),
    row(
        "kms:ScheduleKeyDeletion",
        Delete,
        Key,
        Page,
        When(OneRegion),
    ),
    row("kms:DeleteImportedKeyMaterial", Delete, Key, Inference, No),
    // ---- repositories of images (docs/compute-roles.md, Implemented (P51g)): `images.rs` says which second action a
    // push needs where the tags are immutable. A push that names layers which are there needs no other action ----
    way("ecr:PutImage", Write, Repository, &["repository"], Page, No),
    way(
        "ecr:ReplicateImage",
        Write,
        Repository,
        &["repository"],
        Page,
        No,
    ),
    // The caller's own upstream for the images of a prefix.
    way(
        "ecr:CreatePullThroughCacheRule",
        Write,
        Repository,
        &[""],
        Inference,
        No,
    ),
    way(
        "ecr:UpdatePullThroughCacheRule",
        Write,
        Repository,
        &[""],
        Inference,
        No,
    ),
    way(
        "ecr:GetDownloadUrlForLayer",
        Read,
        Repository,
        &["repository"],
        Page,
        No,
    ),
    // Each push goes to a registry of the caller's.
    way(
        "ecr:PutReplicationConfiguration",
        Read,
        Repository,
        &[""],
        Inference,
        No,
    ),
    way(
        "ecr:BatchDeleteImage",
        Delete,
        Repository,
        &["repository"],
        Page,
        No,
    ),
    way(
        "ecr:DeleteRepository",
        Delete,
        Repository,
        &["repository"],
        Page,
        Alone,
    ),
    way(
        "ecr:PutLifecyclePolicy",
        Delete,
        Repository,
        &["repository"],
        Inference,
        No,
    ),
    way(
        "ecr:ReplicateImageDelete",
        Delete,
        Repository,
        &["repository"],
        Page,
        No,
    ),
    way(
        "ecr:SetRepositoryPolicy",
        Grant,
        Repository,
        &["repository"],
        Page,
        NoStep,
    ),
    way(
        "ecr:PutRegistryPolicy",
        Grant,
        Repository,
        &[""],
        Inference,
        NoStep,
    ),
    row(
        "ecr:SetRepositoryPolicy",
        Revoke,
        RepositoryPolicy,
        Page,
        NoStep,
    ),
    row(
        "ecr:DeleteRepositoryPolicy",
        Revoke,
        RepositoryPolicy,
        Page,
        NoStep,
    ),
    row(
        "ecr:PutRegistryPolicy",
        Revoke,
        RepositoryPolicy,
        Inference,
        NoStep,
    ),
    row(
        "ecr:DeleteRegistryPolicy",
        Revoke,
        RepositoryPolicy,
        Inference,
        NoStep,
    ),
    way(
        "ecr-public:PutImage",
        Write,
        Repository,
        &["repository"],
        Page,
        No,
    ),
    way(
        "ecr-public:BatchDeleteImage",
        Delete,
        Repository,
        &["repository"],
        Page,
        No,
    ),
    way(
        "ecr-public:DeleteRepository",
        Delete,
        Repository,
        &["repository"],
        Page,
        Alone,
    ),
    way(
        "ecr-public:SetRepositoryPolicy",
        Grant,
        Repository,
        &["repository"],
        Page,
        NoStep,
    ),
    row(
        "ecr-public:SetRepositoryPolicy",
        Revoke,
        RepositoryPolicy,
        Page,
        NoStep,
    ),
    row(
        "ecr-public:DeleteRepositoryPolicy",
        Revoke,
        RepositoryPolicy,
        Page,
        NoStep,
    ),
];

/// Whether an action of a repository is one of the service whose ARN it has: the private and the public registries
/// are two services.
pub(super) fn is_of_service(action: &str, arn: &str) -> bool {
    action.split(':').next() == arn.split(':').nth(2)
}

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
    // Of a function outside the state. The reference lists `InvokeAsync`, and the operation of that name asks for
    // `lambda:InvokeFunction`.
    "lambda:InvokeFunction",
    "lambda:InvokeAsync",
    // An automation runs as its caller, or as a role passed to it, which `iam:PassRole` reads
    // (docs/managed-templates.md, Decision 11).
    "ssm:StartAutomationExecution",
    // "All objects (including all object versions and delete markers) in the bucket must be deleted
    // before the bucket itself can be deleted" (S3, DeleteBucket); "This change temporarily prevents
    // use of the KMS key" (KMS, DisableKey). Of a bucket that holds code there is a row.
    "s3:DeleteBucket",
    "kms:DisableKey",
    // A login to a registry, what a pull or a push asks beside its row, and layers that no image names yet.
    "ecr*:GetAuthorizationToken",
    "ecr*:BatchCheckLayerAvailability",
    "ecr:BatchGetImage",
    "ecr*:InitiateLayerUpload",
    "ecr*:UploadLayerPart",
    "ecr*:CompleteLayerUpload",
    "ecr*:Get*Policy*",
    "ecr:Get*Configuration",
];

/// A row whose action takes an Aurora cluster's identifier ("DBClusterIdentifier The DB cluster
/// identifier for the DB cluster to be deleted", the RDS API reference), and the Data API, whose
/// only resource type is `cluster`: it does not act on an `aws_db_instance`, so a deny of a deed on
/// one need not cover it (docs/guardrail-import.md, Decision 16), and an allow gives nothing on it
/// (docs/managed-templates.md, Decision 10: a row whose resource types do not include the
/// declaration's kind gives nothing on it).
pub(super) fn cluster_only(action: &str) -> bool {
    matches!(
        action,
        "rds:DeleteDBCluster" | "rds:ModifyDBCluster" | "rds-data:ExecuteStatement"
    )
}

/// A row that acts on a tenant database of an instance: "supported only for RDS for Oracle CDB
/// instances using the multi-tenant configuration" (the RDS API reference, `ModifyTenantDatabase`).
pub(super) fn needs_tenants(action: &str) -> bool {
    matches!(
        action,
        "rds:ModifyTenantDatabase" | "rds:DeleteTenantDatabase"
    )
}

/// The actions that write an access control list: they give nothing on a bucket whose lists the state
/// proves off (docs/data-policies.md, Decision 3).
pub(super) fn needs_lists(action: &str) -> bool {
    matches!(
        action,
        "s3:PutBucketAcl" | "s3:PutObjectAcl" | "s3:PutObjectVersionAcl"
    )
}

/// The action that makes a replica of a key under a new key policy: it gives nothing on a key of one
/// Region (docs/data-policies.md, Implemented (P50c)).
pub(super) fn replicates(action: &str) -> bool {
    action == "kms:ReplicateKey"
}

/// The resource types of Systems Manager through which a row writes an instance that the resource does
/// not name.
pub(super) const WINDOWS: [&str; 3] = ["maintenancewindow", "windowtask", "session"];

/// Whether the row writes an instance through one of [`WINDOWS`].
pub(super) fn through_window(row: &Row) -> bool {
    matches!(row.reading, Reading::Copies(types) | Reading::Way(types)
        if types.iter().all(|t| WINDOWS.contains(t)))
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
        // Every indirect row is an inference.
        for r in ROWS.iter().filter(|r| r.reading == Reading::Indirect) {
            assert_eq!(r.source, Source::Inference, "{}", r.action);
        }
        // Every deed has a row, so a pattern can be written for each.
        for d in Deed::SEVEN {
            assert!(ROWS.iter().any(|r| r.deed == d), "{d:?}");
        }
    }

    /// The resource types of the service reference a row on each kind of target may act on: the
    /// declaration's own, or a copy of its data (docs/managed-templates.md, Decisions 10, 11).
    fn types_of(target: Target) -> &'static [&'static str] {
        use Target::*;
        match target {
            Queue => &["queue"],
            Topic => &["topic"],
            Function => &["function", ""],
            Calls => &["function", "eventSourceMapping", ""],
            Url => &["function"],
            Api => &[
                "execute-api-general",
                "RestApi",
                "Api",
                "Integrations",
                "Route",
                "Method",
            ],
            Instance => &[
                "instance",
                "volume",
                "snapshot",
                "maintenancewindow",
                "windowtask",
                "session",
            ],
            Ecs => &["service", "task", "task-set", "cluster", ""],
            EcsHost => &["task-definition", "service", "task-set", "daemon"],
            Group => &[
                "autoScalingGroup",
                "launch-template",
                "instance",
                "maintenancewindow",
                "windowtask",
                "session",
                "",
            ],
            Project => &["project", "sandbox"],
            Stack => &["stack"],
            GlueJob => &["job", "trigger", ""],
            BatchJob => &["job-definition", "job-definition-revision", ""],
            StateMachine => &["statemachine", "execution"],
            Eks => &[
                "cluster",
                "access-entry",
                "capability",
                "addon",
                "nodegroup",
                "fargateprofile",
                "instance",
                "maintenancewindow",
                "windowtask",
                "session",
            ],
            Nodegroup => &[
                "cluster",
                "access-entry",
                "capability",
                "addon",
                "nodegroup",
                "autoScalingGroup",
                "instance",
                "maintenancewindow",
                "windowtask",
                "session",
                "",
            ],
            Database => &[
                "db",
                "cluster",
                "db-user",
                "snapshot",
                "cluster-snapshot",
                "auto-backup",
                "cluster-auto-backup",
            ],
            Cache => &["replicationgroup"],
            Bucket => &["object", "bucket", "accesspoint"],
            BucketPolicy | BucketBlock => &["bucket"],
            TablePolicy => &["table"],
            SecretPolicy => &["Secret"],
            KeyPolicy | KeyGrantee => &["key"],
            DatabaseCopy => &[
                "db",
                "cluster",
                "snapshot",
                "cluster-snapshot",
                "auto-backup",
                "cluster-auto-backup",
            ],
            QueuePolicy => &["queue"],
            TopicPolicy => &["topic"],
            AccessGrants => &["accessgrantsinstance"],
            // The action has no resource type: a statement names it on "*".
            AccountBlock => &[""],
            // So do the policy of a registry and its rules.
            Repository | RepositoryPolicy => &["repository", ""],
            Table => &["table", "index", "stream", "backup"],
            Secret => &["Secret"],
            Key => &["key"],
            // A launch template puts a role on an instance.
            Role => &["role", "launch-template"],
            RoleInline | RoleAttached | RoleBoundary => &["role"],
            User | UserInline | UserAttached | UserBoundary => &["user"],
            // iam:AddUserToGroup acts on the group the user joins.
            EveryUser | GroupMembers | GroupInline | GroupAttached | GroupCopies => &["group"],
            PolicyHolders | PolicyCopies => &["policy"],
        }
    }

    /// Decision 10: every row exists in the pinned service reference with a resource type it
    /// acts on; a row of copies names only types its action has.
    #[test]
    fn every_row_exists_in_the_service_reference_with_its_resource_type() {
        let reference: std::collections::HashMap<&str, Vec<&str>> =
            include_str!("aws_service_reference.tsv")
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once('\t'))
                .map(|(a, t)| (a, t.split(',').collect()))
                .collect();
        for r in ROWS {
            let types = reference
                .get(r.action)
                .unwrap_or_else(|| panic!("{} is not in the service reference", r.action));
            assert!(
                types.iter().any(|t| types_of(r.target).contains(t)),
                "{} acts on none of {:?}: {types:?}",
                r.action,
                types_of(r.target)
            );
            if let Reading::Copies(copies) | Reading::Way(copies) = r.reading {
                for c in copies {
                    assert!(types.contains(c), "{} has no type {c}", r.action);
                }
            }
        }
        for a in [
            "rds:DeleteDBCluster",
            "rds:ModifyDBCluster",
            "rds-data:ExecuteStatement",
        ] {
            assert!(cluster_only(a) && !reference[a].contains(&"db"), "{a}");
        }
    }
}
