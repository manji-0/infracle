# IAM in the Terraform import: permission sets from AWS and GCP (P45)

<!-- derived-from ./permissions.md#decision-6-what-the-terraform-import-reads -->
<!-- constrained-by ./permissions.md#language -->
<!-- constrained-by ./compromise.md#reading-aws-permissions -->
<!-- constrained-by ./compromise.md#reading-gcp-permissions -->
<!-- constrained-by ./terraform.md#drift-check -->
<!-- constrained-by ./terraform-flow.md#what-happens-on-regeneration -->

Status: implemented in P45 and P46, and changed by P47 ([grant-scope.md](./grant-scope.md)). The user took the Decisions below; P47 replaced D-trust, D-not and the GCP half of D-pass. The sections [Trust policies](#trust-policies-aws), [The action table](#the-action-table), [Conditions](#conditions) and [`drift`](#drift) describe P47. The checks in [`p45-checks`](../prototype/terraform/patterns/p45-checks/run.sh) were written before the P45 implementation.

## The problem

P44 added permission sets to the language: `PermissionSet` with `allow` and `deny` lists over seven actions, `trusts`, `Component.runsAs`, and the check `cannot` ([permissions.md](./permissions.md)). The user took Decision 6 as "the Terraform import comes next, in its own stage". Today the import reads IAM for one question only, who may put a message into a channel ([reading AWS permissions](./compromise.md#reading-aws-permissions), [reading GCP permissions](./compromise.md#reading-gcp-permissions)), and writes no permission set. Every role, user and service account in a state shows up as a `// not modeled:` line or as a `senders` entry.

Run on the two P45 patterns, today's import writes no `PermissionSet` and no `runsAs`. The probes then fail with `UnknownReference` on every set they name ([Checks](#checks)).

P45 makes `infracle import terraform` write the permission sets of a state: AWS IAM roles and users, GCP service accounts and the people they grant to. It also writes which components run as them, and makes `drift` compare them. The language does not change. Everything below maps provider IAM onto what P44 already reads.

## What the providers document

These pages were read on 2026-12-20. A row marked *inference* is a reading this document makes and the page does not state.

| Rule | Source and quote |
|---|---|
| Deny wins; nothing allowed by default | "By default, all requests are implicitly denied ... An explicit deny overrides an explicit allow." [evaluation logic, deny/allow](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) |
| Identity and resource policies, same account | "The resulting permissions are the union of the permissions of the two types." [evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) |
| A resource policy naming a role ARN | "Resource-based policies that grant permissions to an IAM role ARN are limited by an implicit deny in a permissions boundary or session policy." The page does not say an identity-policy allow is needed. [deny/allow](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html). *Inference:* a trust policy (a resource policy on the role) that names a role or user of the same account lets it assume the role with no `sts:AssumeRole` in its own policies |
| Trust policies must name the principal | "IAM role trust policies and KMS key policies are exceptions to this logic, because they must explicitly allow access for principals." (same page) |
| Cross-account needs both sides | "In cross account access, a principal needs an `Allow` in the identity policy **and** the resource-based policy." [cross-account resource access](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies-cross-account-resource-access.html) |
| An account in a trust policy | "This delegates authority to the account. ... Using the account ARN in the `Principal` element does not limit permissions to only the root user of the account." [Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html) |
| Groups are not principals | "You cannot identify a user group as a principal in a policy ... because groups relate to permissions, not authentication" (same page) |
| `"*"` in a trust policy | "This is especially true for IAM role trust policies, because they allow other principals to become a principal in your account." (same page) |
| PassRole | "To pass a role (and its permissions) to an AWS service, a user must have permissions to *pass the role* to the service." "`PassRole` is not an API call. `PassRole` is a permission". The role needs "A *trust policy* for the role that allows the service to assume the role". [PassRole](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html) |
| Launch actions name PassRole | `lambda:CreateFunction` lists the dependent action `iam:PassRole` (`iam:PassedToService` = `lambda.amazonaws.com`) [Lambda actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html); so does `ec2:AssociateIamInstanceProfile` [EC2 actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html). The `RunInstances` row was past what I could read |
| NotAction | "all of the applicable actions or services that are not listed are allowed if you use the `Allow` effect ... unlisted actions or services are denied if you use the `Deny` effect" [NotAction](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html) |
| Permissions boundary | "it limits the user's permissions but does not provide permissions on its own"; "The effective permissions are the intersection of both policy types." [boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) |
| SCPs | "the resulting permissions are the intersection of the user's policies, service control policies (SCPs), and resource control policy (RCP)" [evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) |
| `aws:SourceVpc` | "This key is included in the request context only if the requester uses a VPC endpoint to make the request." [condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html) |
| `aws:SourceIp` | "can only be used for public IP address ranges"; "included in the request context, except when the requester uses a VPC endpoint" (same page) |
| Access levels | The Service Authorization Reference gives each action a level: `s3:GetObject` Read, `s3:PutObject` Write, `s3:DeleteObject` Write, `s3:DeleteBucket` Write, `s3:ListBucket` List, `s3:PutBucketPolicy` "Permissions management, Write" [S3](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html); `iam:PutRolePolicy`, `AttachRolePolicy`, `DeleteRolePolicy`, `DetachRolePolicy`, `UpdateAssumeRolePolicy`, `CreatePolicyVersion`, `PutUserPolicy`, `PutGroupPolicy` "Permissions management, Write", `iam:CreateAccessKey` and `iam:AddUserToGroup` Write; `AttachUserPolicy`, `DeleteUserPolicy`, `DetachUserPolicy`, `AttachGroupPolicy`, `DeleteGroupPolicy`, `DetachGroupPolicy` "Permissions management, Write" (actions table); `PutRolePermissionsBoundary` the same (API operations table) [IAM](https://docs.aws.amazon.com/service-authorization/latest/reference/list_identityandaccessmanagement.html); `lambda:UpdateFunctionCode` Write, `lambda:InvokeFunction` Write, `lambda:GetFunction` Read, `lambda:AddPermission` "Permissions management, Write" [Lambda](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html); `ssm:SendCommand` Write, `ssm:StartSession` Write [SSM](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html). **There is no "delete" level** (deleting an object or a bucket is Write), and a control-plane Read (`ec2:DescribeInstances` is List) is not a read of the data |
| AWS managed policies | `AdministratorAccess` v1: `Allow` `*` on `*`. `PowerUserAccess` v12: `Allow` `NotAction` `iam:*`, `organizations:*`, `account:*` on `*`, plus a few named `iam:`/`account:`/`organizations:` actions [AdministratorAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html), [PowerUserAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html) |
| GCP: actAs | `roles/iam.serviceAccountUser` "lets a principal attach a service account to a resource" and "does *not* allow principals to create short-lived credentials" [service account permissions](https://docs.cloud.google.com/iam/docs/service-account-permissions) |
| GCP: impersonation | `roles/iam.serviceAccountTokenCreator` "lets principals create short-lived credentials for a service account" (same page); "To impersonate a service account, you need the `iam.serviceAccounts.getAccessToken` permission." [impersonation](https://docs.cloud.google.com/iam/docs/service-account-impersonation) |
| GCP: role contents | serviceAccountUser has `iam.serviceAccounts.actAs`; serviceAccountTokenCreator has `getAccessToken`, `getOpenIdToken`, `implicitDelegation`, `signBlob`, `signJwt`; serviceAccountAdmin has `iam.serviceAccounts.setIamPolicy`; workloadIdentityUser has `getAccessToken`, `getOpenIdToken`; `iam.serviceAccountKeys.create` only in serviceAccountKeyAdmin among those read [IAM roles](https://docs.cloud.google.com/iam/docs/roles-permissions/iam) (characters 200,000 to 300,000 of the page). run.developer has `run.services.update` and `run.services.delete`, run.admin has those and `run.services.setIamPolicy`, neither has `actAs` [Run roles](https://docs.cloud.google.com/iam/docs/roles-permissions/run). cloudsql.admin has `cloudsql.instances.delete`, `.export`, `.import`, `.update`, `.connect` and `cloudsql.users.create`, `.update`; cloudsql.editor has `.export`, `.connect`, `.update` and no delete [Cloud SQL roles](https://docs.cloud.google.com/iam/docs/roles-permissions/cloudsql). compute.instanceAdmin (beta) has `compute.instances.setMetadata`, `.delete`, `.setServiceAccount` [Compute roles](https://docs.cloud.google.com/iam/docs/roles-permissions/compute) |
| GCP: inheritance | Role bindings grant roles "both on the resource that the allow policy is attached to and on all of that resource's descendants" [manage access to service accounts](https://docs.cloud.google.com/iam/docs/manage-access-service-accounts) |
| GCP: basic roles | Owner adds to Editor "Managing roles and permissions for a project and all resources within the project" [roles overview](https://docs.cloud.google.com/iam/docs/roles-overview). The page does not say whether Editor has `actAs` or `setIamPolicy` |

Not read, or not readable:

- `docs.cloud.google.com` was reachable (`cloud.google.com` redirects there).
- The pages that list every permission (IAM roles, 440,158 characters; Compute, 4.7 million) were read only in parts. `roles/compute.instanceAdmin.v1`, the contents of `roles/owner`, `roles/editor` and `roles/viewer`, and project-level `setIamPolicy` (`resourcemanager.projects.setIamPolicy`) are **not verified**. The table rows that rest on them are marked *inference*.
- The `ec2:RunInstances` row of the EC2 page was past what I could read. That it needs `iam:PassRole` to set an instance profile is an *inference* from the PassRole page's EC2 example.
- Whether updating a Cloud Run service also checks `iam.serviceAccounts.actAs` on its runtime account was not checked. See [Decision D-pass](#decision-d-pass-pass-and-takeover-preconditions).

## Design

### What becomes a permission set

| State | Declaration | Its statements |
|---|---|---|
| `aws_iam_role` | `const IamRole<Name>: PermissionSet = { label: "<address>", allow, deny, policies, trusts, account, terraform: "<address>" }`; each document that keeps a `Deny` is a `Policy` of its own, one per attachment (P47 Decision 2) | The union of the role's policies, as S3b reads it: inline (`inline_policy`, `aws_iam_role_policy`) and attached (`managed_policy_arns`, `aws_iam_role_policy_attachment`; customer policies from `aws_iam_policy`, AWS managed policies from a table). Plus the `Allow`s of resource policies the state holds that name the role (`aws_sqs_queue_policy`, a queue's or topic's `policy`, `aws_sns_topic_policy`) |
| `aws_iam_user` | `const IamUser<Name>: PermissionSet = { ..., trusts: [] }` | The user's own policies (`aws_iam_user_policy`, `aws_iam_user_policy_attachment`) and those of every group it is in (`aws_iam_user_group_membership`, `aws_iam_group_membership`; `aws_iam_group_policy`, `aws_iam_group_policy_attachment`). A user cannot be assumed, so `trusts: []` |
| `aws_iam_group` | No declaration ([D-principals](#decision-d-principals-which-principals-become-sets)) | Folded into its members |
| `google_service_account`, and any `serviceAccount:` of a project in the state that a component runs as or a grant names | `const ServiceAccount<Name>: PermissionSet = { label: "<address>", allow, terraform: "<address>" }` (an account with no resource: an identity, below). No `trusts`: GCP has no trust policy, and the grant on the account is written on the caller | The grants that name it as `member`, from project grants (`google_project_iam_member`, `_binding`, `_policy`) and resource grants on modeled resources (`google_service_account_iam_*` on a set; `google_pubsub_topic_iam_*`, `google_pubsub_subscription_iam_*`, `google_cloud_run_v2_service_iam_*`, `google_cloudfunctions2_function_iam_*`, `google_compute_instance_iam_*` on a component) |
| An outside principal (since P47 in its own `Account`; `"*"` is `IdentityAnyone` with `anyone: true`, see [Trust policies](#trust-policies-aws)): another AWS account, an OIDC or SAML provider in a trust policy, `"*"` in a trust policy, a GCP `user:`, `group:`, `domain:` or another project's `serviceAccount:` | `const Identity<Name>: PermissionSet = { label: "<principal>", allow, trusts: [] }`, no `terraform`. A service account that a grant names, or that something of the state runs as or may run as, has no `trusts` ([compute-roles.md, Implemented (P51c)](./compute-roles.md#implemented-p51c), [callers.md, Departures of P54d](./callers.md#departures-of-p54d)) | AWS: `assume(T)` for each role `T` whose trust names it (its own account's policies are not in the state and are read as allowing). GCP: its grants, as for a service account |

`runsAs` is written on the components the import already declares:

| Component | `runsAs` |
|---|---|
| `aws_instance` | The role of the instance profile named by `iam_instance_profile` (`aws_iam_instance_profile.role`), as S3b finds it |
| `aws_lambda_function` | The role whose ARN is `role` |
| `google_compute_instance` | `service_account.email`. Since P51c: a block without an email is the Compute Engine default service account, no block is nobody, and an attribute the state does not hold is each account of the project |
| `google_cloud_run_v2_service` | `template.service_account` (the state value, the Compute Engine default included, as S3c reads it). Since P51c, that default where it names none |
| `google_cloudfunctions2_function` | `service_config.service_account_email`, with the same default |
| `aws_ecs_service`, `aws_ecs_express_gateway_service`, `aws_ecs_task_definition`, `aws_autoscaling_group`, `aws_codebuild_project`, `aws_cloudformation_stack`, `aws_glue_job`, `aws_batch_job_definition`, `aws_sfn_state_machine` | Since P51b, the roles their code runs as, with those of the hosts of a container ([compute-roles.md](./compute-roles.md#implemented-p51b)) |
| `google_compute_instance_group_manager`, `google_compute_region_instance_group_manager`, `google_cloud_run_v2_job`, `google_composer_environment` | Since P51c, the accounts their code runs as; of a group, that of the template of each version ([compute-roles.md](./compute-roles.md#implemented-p51c)) |
| `aws_eks_cluster`, `aws_eks_node_group`, `google_container_cluster`, `google_container_node_pool` | Since P51d, what their nodes run as, and what a pod may take: the roles of Pod Identity, the provider of the cluster's issuer, the identities of the workload pool ([compute-roles.md](./compute-roles.md#implemented-p51d)) |

Since P51e each of them also runs as what it is given: a set with `read` of its injected secrets, and the logins in plain text in its settings ([compute-roles.md](./compute-roles.md#what-a-component-is-given)).

Anything else that runs code as a role (a SageMaker notebook) has no component today. It leaves a `// note:` on the role. The role is still written, and it can be the subject of a `cannot`.

**A service account that the state does not hold (P51c).** The Compute Engine default service account of a project is a set with `roles/editor` on the project, unless the state shows an authoritative binding without it. It is written where something runs as it, where a grant names it, and where a grant gives a right on every service account of the project. Such a set, and that of another account that compute may run as or that a grant names (P54d), has no `trusts`: whoever has a right on it takes it on, as for an account of the state ([compute-roles.md](./compute-roles.md#which-account-runs-when-none-is-named)).

### Trust policies (AWS)

Each `Allow` statement of `assume_role_policy` whose action covers `sts:AssumeRole` is read by its `Principal`:

| Principal | Reading |
|---|---|
| `{"Service": ...}` | Adds nothing to `trusts`. It marks the role as one a service may run as, which [D-pass](#decision-d-pass-pass-and-takeover-preconditions) reads |
| A role or user ARN of the same account, in the state | Added to `trusts`. That is enough on its own, so no `assume(T)` is written on the principal (P47 Decision 6, replacing [D-trust](#decision-d-trust-a-same-account-trust-without-an-identity-allow)) |
| The account itself (`arn:aws:iam::<own>:root` or the bare id) | The account's `Account` is added to `trusts`: any set of the account whose policies allow `sts:AssumeRole` on the role may assume it (P47) |
| Another account, or an ARN inside it | The identity `IdentityAccount<ID>` is added to `trusts` and gets `assume(T)` |
| `{"Federated": <provider>}` | The identity `IdentityOidc<Name>` or `IdentitySaml<Name>` is added to `trusts` and gets `assume(T)` |
| `"*"` or `{"AWS": "*"}` | Left out of `trusts`; the identity `IdentityAnyone` (`label: "*"`, `anyone: true`) gets `assume(T)`, and every attacker holds it (P47) |
| A same-account ARN not in the state | A `// note:`. It adds nothing |

A trust policy with no statement that lets an AWS principal assume the role gives `trusts: []`. Outside identities are sets in their own `Account` (`AwsAccount<ID>`, a provider's host), so no pattern of an in-state set reaches them ([grant-scope.md, Outsiders](./grant-scope.md#outsiders-and-anonymous-callers)). Conditions in a trust policy (`sts:ExternalId`, `token.actions.githubusercontent.com:sub`) are not read. Each leaves a `// note:`, and the statement counts as if it had none.

### Reading a statement

The **targets** of P44 are declaration names. A pattern `"*"` matches every declaration of a kind, the hand-written ones of `intent.infra` included. A provider's `Resource` is an ARN pattern and `Action` a list of service actions. The two do not line up: `sqs:SendMessage` on `"*"` must give `write` on the queues, not on every component. So the import evaluates each statement against each declaration it writes:

1. For each deed `d` (`read`, `write`, `delete`, `assume`, `pass`, `grant`) and each generated declaration `X` of the kind `d` applies to, the statement **covers** `(d, X)` when some row `(action a, deed d, kind of X)` of the [action table](#the-action-table) has `a` matched by `Action` (not matched by `NotAction`), and `X`'s ARN is matched by `Resource` (not matched by `NotResource`). The matcher is `terraform/iam.rs`'s, unchanged: actions without regard to case, ARNs with it. A GCP grant covers `(d, X)` when its role holds a permission whose row gives `d` on `X`'s kind, and `X` lies under the resource the grant is on (the project, or `X` itself).
2. An **allow** writes `d(X, Y, ...)` for the covered declarations, in name order. It writes `d("*")` when the statement's `Resource` is `"*"` and its `Action` matches the rows of `d` for every kind: `"*"`, or a `NotAction` that leaves them all. It writes `any("*")` when that holds for all six deeds. This rule widens toward reachable: a hand-written component is covered only by a statement that names no service.
3. A **deny** always writes names, never a pattern. A deny must not widen, because widening a deny hides damage. For the same reason, a deny whose reading is uncertain (an unread condition, an action matched only by a fallback) is dropped, with a `// note:`.
   **Changed by P53** ([guardrail-import.md, Decision 16](./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers); the user, 2026-12-21): a deny writes `d(X)` only when **every** row that can give `d` on `X` is covered, by action and by resource, not some row. A `Deny` of `sqs:SendMessage` alone denies no `write` on the queue, since `sqs:SetQueueAttributes` and `sqs:AddPermission` also give it; a `// note:` names the rows left. The `Deny` statements of one document are read together, as they are removed together, and a statement with conditions joins the unconditioned ones under its own conditions; the statements of two documents are read apart. A row that cannot give `d` on `X` need not be covered: `iam:PassRole` on a role no service trusts, a grant, revoke or pass across accounts, and `rds:DeleteDBCluster` and `rds:ModifyDBCluster` on an `aws_db_instance` (they take a cluster identifier). A revoke of a `Policy` needs every removal row of its attachment (`iam:PutRolePolicy` and `iam:DeleteRolePolicy` for an inline one), and a deny on a set the holder may create covers every name the set may have. A resource policy's `Deny` is still not read for permission sets.
4. Statements of one set with the same deed and the same conditions are merged into one statement with several targets.

ARNs are those of the declarations' resources (`arn`), and a role's or user's own ARN. GCP has no ARNs. A grant's resource is the project, or the resource the `_iam_` resource names.

### The action table

Since P48 every row is tagged against a quoted page and checked against the pinned service reference or role data ([managed-templates.md](./managed-templates.md), Decision 10); the tags below are P48's, and the rows P48 adds are marked "(P48)".

The table maps provider actions to deeds, by the kind of the target. It lives in code as data: `terraform/iam_actions.rs` for AWS, next to the managed-policy table, and the GCP rows next to S3c's role table. Every row says whether it comes from a page quoted [above](#what-the-providers-document) or is an *inference*. The rows below are the ones the checks need, plus the ones the design rests on. The full table is part of the implementation and follows [D-table](#decision-d-table-the-action-tables-scope-and-where-it-lives).

**AWS, on permission sets:**

| Actions | Deed | Target | Source |
|---|---|---|---|
| `sts:AssumeRole` | `assume` | the role | Principal page, trust policies |
| `iam:PassRole` | `pass` | the role | PassRole page |
| `iam:PutRolePolicy`, `PutUserPolicy`, `PutGroupPolicy`, `AttachRolePolicy`, `AttachUserPolicy`, `AttachGroupPolicy` | `grant` | the role, the user, each user in the group | page: PutRolePolicy ("Adds or updates") and the boundaries page's delegation example |
| `iam:PutRolePolicy` | `revoke` of each inline `Policy` (the put replaces it) | the role | page: PutRolePolicy |
| `iam:PutUserPolicy`, `PutGroupPolicy` | `revoke` of each inline `Policy` (of the members, for a group) | the user, each user in the group | page (P48: the API references) |
| `iam:DetachRolePolicy` | `revoke` of each attached `Policy` | the role | page: DetachRolePolicy ("Removes the specified managed policy") |
| `iam:DeleteRolePolicy`, `DeleteUserPolicy`, `DetachUserPolicy`, `DeleteGroupPolicy`, `DetachGroupPolicy`, `RemoveUserFromGroup` | `revoke` of the inline or attached `Policy` (the members' copies, for a group; that user's copies, for a removal) | the role, the user, the users | page (P48: the API references) |
| `iam:CreatePolicyVersion`, `SetDefaultPolicyVersion` on a customer policy | `grant` of each holder, and `revoke` of every `Policy` made from it | each set the policy is attached to | page: the boundaries page |
| `iam:PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary` (and the `User` pair) | `revoke` of the boundary guardrail; nothing until the guardrail import exists | the role or user | page: the boundaries page |
| `iam:CreateRole`, `CreateUser` | a created set per account and kind (`IamRoleCreated<ID>`, `IamUserCreated<ID>`, `createdBy` its creators) | own accounts | page: the boundaries page (a created principal escapes the creator's limits) |
| `iam:UpdateAssumeRolePolicy` | `pass` (holds the role whatever its trust) | the role | *inference*, [D-indirect](#decision-d-indirect-actions-the-seven-do-not-name) |
| `iam:CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile` | `pass` (a new credential of the user) | the user | *inference*, D-indirect |
| `iam:AddUserToGroup` | `grant` | every user set | *inference*, D-indirect |

**AWS, on components:**

| Kind | `read` | `write` | `delete` | Source |
|---|---|---|---|---|
| queue (`aws_sqs_queue`) | `sqs:ReceiveMessage` | `sqs:SendMessage` | `sqs:DeleteMessage`, `sqs:PurgeQueue`, `sqs:DeleteQueue` | page (P48: the SQS API reference) |
| topic (`aws_sns_topic`) | `sns:Subscribe` | `sns:Publish` | `sns:DeleteTopic` | page (P48: the SNS API reference) |
| queue, topic | `sqs:SetQueueAttributes`, `sqs:AddPermission`, `sns:SetTopicAttributes`, `sns:AddPermission` are `grant` of the queue or topic, and the first of each pair and `RemovePermission` are `revoke` of its policy's guardrails (P50, [data-policies.md, Decision 5](./data-policies.md#decision-5-rewriting-the-policy-is-grant-on-the-component)). Before P50 they gave all three deeds | | | *inference*; the levels are "Permissions management" on the S3 and Lambda pages |
| function (`aws_lambda_function`) | `lambda:GetFunction` (its code); since P51e the calls that return its settings | `lambda:UpdateFunctionCode`, `lambda:UpdateFunctionConfiguration` (takes the function over) | `lambda:DeleteFunction` | Lambda page (levels); takeover by P44's rule; `UpdateFunctionConfiguration` is *inference* since P48 (the page states "settings") |
| function | `lambda:AddPermission` is `grant` of the function (P50, [Decision 8](./data-policies.md#decision-8-a-functions-resource-policy)): the function's policy may allow `GetFunction`, `UpdateFunctionCode` and `DeleteFunction` to a principal the caller names. `lambda:PutResourcePolicy` alone gives nothing and keeps its note: on a function it is "additionally requiring lambda:AddPermission and lambda:RemovePermission". What an `aws_lambda_resource_policy` allows is read since 2026-12-28 | | | *inference*, from [Lambda, "Supported API actions"](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html) and the [Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html) |
| calls of a function (`<Function>Calls`), its URL (`aws_lambda_function_url`) (P54b) | none | `lambda:InvokeFunction`; `lambda:InvokeFunctionUrl` | none. `lambda:AddPermission`, `CreateFunctionUrlConfig`, `UpdateFunctionUrlConfig`, `CreateEventSourceMapping` and `UpdateEventSourceMapping` are `grant` | [callers.md](./callers.md#which-rights-call) |
| instance (`aws_instance`) | `ec2:CreateSnapshot` (its volumes), `ec2:ModifySnapshotAttribute` (P48, *inference*) | `ssm:SendCommand`, `ssm:StartSession`, `ssm:CreateAssociation` (P48), `ec2-instance-connect:SendSSHPublicKey` (page since P48); `ssm:UpdateAssociation`, `ec2-instance-connect:SendSerialConsoleSSHPublicKey` (P48), `ec2:ModifyInstanceAttribute` (user data): *inference*; since P51a `ec2:CreateReplaceRootVolumeTask` and `ssm:CreateAssociationBatch` (page), and `ssm:RegisterTaskWithMaintenanceWindow`, `ssm:UpdateMaintenanceWindowTask` and `ssm:ResumeSession` (*inference*, matched against the maintenance windows and the sessions of the instance's account and Region, [compute-roles.md](./compute-roles.md#five-rows-on-an-instance)) | `ec2:TerminateInstances` (page since P48) | SSM page (levels), the API references |
| RDS, Aurora, ElastiCache | `rds-db:connect`, `rds:ModifyDBInstance`, `rds:ModifyDBCluster` (a new master password), `rds:ModifyTenantDatabase` (the same for a tenant database, only on an Oracle CDB that may be in the multi-tenant configuration), `rds:CreateDBSnapshot`, `rds:StartExportTask`; the restores, `rds:ModifyDBSnapshotAttribute`, `ModifyDBClusterSnapshotAttribute`, `CopyDBSnapshot` (P48, *inference*, matched against the database's snapshots and backups; since P50d a restore makes a copy and is no `read` on its own, [Decision 10](./data-policies.md#decision-10-restore-and-the-data-api)); `rds-data:ExecuteStatement` (P48, clusters only; since P50d with a secret the caller may read); `elasticache:Connect`, `elasticache:ModifyReplicationGroup` | the same, except snapshots, exports, restores and copies | `rds:DeleteDBInstance`, `rds:DeleteDBCluster`, `rds:DeleteTenantDatabase` (where `ModifyTenantDatabase` counts), `elasticache:DeleteReplicationGroup` | `rds:ModifyDBInstance`, `StartExportTask`, the deletes: page since P48; the rest *inference* |
| ECS service, task definition (P51b; the sources of these rows are in `data/rows.tsv` of `prototype/permissions/compute/`, and the conditions in [Decision 4](./compute-roles.md#decision-4-the-rows)) | none | `ecs:ExecuteCommand`, `ssm:StartSession`; `ecs:RegisterContainerInstance` on EC2; `ecs:UpdateExpressGatewayService` | `ecs:UpdateService`, `ecs:DeleteService`, `ecs:UpdateTaskSet`, `ecs:DeleteTaskSet` | page and *inference* |
| Auto Scaling group (P51b), and an instance that may be a host for the `ecs` actions | none | the actions that write an instance; `ecs:RunTask`, `ecs:StartTask`, `ecs:UpdateService`, `ecs:CreateService`, `ecs:CreateTaskSet`, `ecs:CreateDaemon`, `ecs:UpdateDaemon` on its cluster; `ec2:CreateLaunchTemplateVersion`, `ec2:ModifyLaunchTemplate`, which are also `pass` of each role that EC2 may take | `autoscaling:UpdateAutoScalingGroup`, `DeleteAutoScalingGroup`, `SetDesiredCapacity`, `PutScheduledUpdateGroupAction`, `BatchPutScheduledUpdateGroupAction` | the same |
| CodeBuild project (P51b) | none | `codebuild:StartBuild`, `StartBuildBatch`, `StartSandbox`, `StartCommandExecution`, `StartSandboxConnection`, `UpdateProject` | `codebuild:DeleteProject` | the same |
| CloudFormation stack (P51b) | none | `cloudformation:UpdateStack`, `cloudformation:ExecuteChangeSet` | `cloudformation:DeleteStack` | the same |
| Glue job (P51b) | none | `glue:StartJobRun`, `UpdateJob`, `UpdateJobFromSourceControl`, `CreateTrigger`, `UpdateTrigger` | `glue:DeleteJob` | the same |
| Batch job definition (P51b) | none | `batch:SubmitJob` | `batch:DeregisterJobDefinition` | the same |
| Step Functions machine (P51b) | none | `states:UpdateStateMachine` | `states:DeleteStateMachine` | the same |
| bucket of S3 that holds code (P51h, [the rows](./compute-roles.md#a-bucket-whose-name-somebody-takes)) | | `s3:DeleteBucket`, only beside `s3:DeleteObject`, `s3:DeleteObjectVersion` or `s3:PutLifecycleConfiguration` | | *inference* |
| repository of ECR (P51g, [the rows](./compute-roles.md#the-rows-of-the-repositories)) | `ecr:GetDownloadUrlForLayer`, `PutReplicationConfiguration` | `ecr:PutImage`, `ReplicateImage`, `CreatePullThroughCacheRule`, `UpdatePullThroughCacheRule`; where the tags are immutable, `PutImage` only beside what frees a tag or turns the setting off | `ecr:BatchDeleteImage`, `DeleteRepository`, `PutLifecyclePolicy`, `ReplicateImageDelete` | page, five by *inference*. `SetRepositoryPolicy` and `PutRegistryPolicy` are `grant` |
| repository of ECR Public (P51g) | everyone | `ecr-public:PutImage` | `ecr-public:BatchDeleteImage`, `DeleteRepository` | page |

| EKS cluster and node group (P51d) | none | `eks:AssociateAccessPolicy`, `CreateAccessEntry`, `UpdateAccessEntry`, `AssociateIdentityProviderConfig`, `UpdateCapability`, `CreateAddon`, `UpdateAddon`, `UpdateNodegroupVersion` (with `ec2:CreateLaunchTemplateVersion`), and the actions that write an instance, on its nodes. An access entry or `aws-auth` gives `write` without any action | cluster: `eks:DeleteCluster`, `eks:DeleteFargateProfile`; node group: `eks:DeleteNodegroup`, `eks:UpdateNodegroupConfig`, and the actions that empty its Auto Scaling group | the same |

The actions on compute that have no row give nothing, and since P51a a note says what they may do ([compute-roles.md](./compute-roles.md#a-note-on-the-actions-a-set-holds)).

Control-plane reads (`Describe*`, `List*`, `Get*Attributes`), tagging actions and (P48) `ssm:StartAutomationExecution` map to nothing. A tag changes no data. Writing them as `write` on compute would make every `ec2:CreateTags` a takeover.

<!-- constrained-by ./callers.md#which-rights-call -->

**To call a function is a `write` of its calls, and not of the function** (P54b). `lambda:InvokeFunction` is a `write` on the channel `<Function>Calls` and `lambda:InvokeFunctionUrl` one on the channel of the URL. Neither changes the code of the function, so `cannot(X, "write", Fn)` does not see them, as before. Whoever may say who calls has a `grant` on the same channels. The table is in [callers.md](./callers.md#which-rights-call).

**GCP permissions** (a role maps to the deeds of the permissions it holds; the role-to-permission rows come from Google's roles pages, as S3c built its Pub/Sub table):

| Permission | Deed | Target |
|---|---|---|
| `iam.serviceAccounts.actAs` | `pass` | the account |
| `iam.serviceAccounts.getAccessToken`, `implicitDelegation`, `signBlob`, `signJwt`; `iam.serviceAccountKeys.create` | `assume` | the account. `getOpenIdToken` gives nothing (P47 Decision 10) but, since P54d, a marked `write` on the calls of the Cloud Run services that the account may call |
| `iam.serviceAccounts.create` | a created set `ServiceAccountCreated<Project>` | every project the grant reaches (P47) |
| `iam.serviceAccounts.setIamPolicy` | `assume` (the caller grants itself a token role) | the account (*inference*, D-indirect) |
| `resourcemanager.projects.setIamPolicy`, `folders.setIamPolicy`, `organizations.setIamPolicy` | `grant` of that `Account`; a folder or organization grant reaches the projects below by `partOf`, or by a direct `grant` where the state does not say what lies above them (P47, O1 and O2; P50e) | the project, folder or organization |
| `pubsub.topics.publish` / `pubsub.subscriptions.consume` / `pubsub.topics.delete` / `pubsub.topics.setIamPolicy` (P54d) | `write` / `read` / `delete` / `grant` | the topic (subscriptions fold into it, as in S3c) |
| `pubsub.topics.update`, `pubsub.subscriptions.update` (P54d) | `write`, marked | the topic, and that of the subscription: a transformation rewrites its messages |
| `storage.*` | the rows of [data-policies.md, Decision 11](./data-policies.md#decision-11-cloud-storage) (P50) | the bucket |
| `secretmanager.*`, `cloudkms.*` | the rows of [data-policies.md, Decision 12](./data-policies.md#decision-12-which-other-stores) and [Implemented (P50e)](./data-policies.md#implemented-p50e) | the secret; the key, or every key of the ring |
| `run.services.update` / `run.services.delete` | `write` (takeover, only with `actAs` on every account the service runs as, P47 Decision 9) / `delete` | the Cloud Run service |
| `cloudfunctions.functions.update`, `.sourceCodeSet` / `.delete` | `write` (takeover) / `delete` | the function |
| `compute.instances.setMetadata`, `.setServiceAccount`; `compute.projects.setCommonInstanceMetadata` (every instance of the project) / `compute.instances.delete` | `write` (takeover: SSH keys and startup scripts are metadata, *inference*) / `delete` | the instance |
| `compute.instanceGroupManagers.update` (P51c) | `write` and `delete`; with `compute.instanceTemplates.create` or `.useReadOnly` also `pass` of every service account of the project | the managed instance group |
| `compute.instanceGroupManagers.delete` (P51c) | `delete` | the group |
| the three permissions that write an instance (P51c) | `write`, only with `actAs` on an account of the group | the group |
| `run.jobs.runWithOverrides`, `.setIamPolicy`, `.update` (only with `actAs`) / `.delete`, `.setIamPolicy` (P51c) | `write` / `delete` | the Cloud Run job |
| `run.services.setIamPolicy` (P51c) | `write` (only with `actAs`) and `delete` | the Cloud Run service |
| `run.routes.invoke` / `run.services.setIamPolicy` (P54d) | `write` / `grant` | the calls of the Cloud Run service, or of the function above it ([callers.md](./callers.md#which-grants-call)) |
| `run.services.update`, `cloudfunctions.functions.update` (P54d) | `grant`, marked, where anyone may call the service but for its ingress | the same |
| `run.services.update`, `.setIamPolicy` / `run.services.delete`, `.setIamPolicy`, on the service below a function (P54d) | `write` / `delete`, marked | the function |
| `composer.environments.executeAirflowCommand`, `.update` / `.delete` (P51c) | `write` / `delete` | the Composer environment |
| the `container.*` permissions that run a pod or change who may, some only beside `bind`, `escalate` or `create` / those that delete a workload, a node or the cluster (P51d, [the rows](./compute-roles.md#the-rows-of-a-cluster)) | `write` / `delete` | the GKE cluster and its node pools |
| the permissions that get or list compute, its templates, its revisions, the secrets, config maps and pods of a cluster, and the metadata of a project (P51e, [the rows](./compute-roles.md#who-may-read-the-settings-of-a-component)) | `read` | the compute |
| `storage.buckets.delete` (P51h, [the rows](./compute-roles.md#a-bucket-whose-name-somebody-takes)) | `write`, only beside `storage.objects.delete` or `storage.buckets.update` | the bucket of Cloud Storage, where it holds code |
| `artifactregistry.repositories.uploadArtifacts`, `artifactregistry.tags.update`, `.create` / `.downloadArtifacts`, `.exportArtifacts`, `artifactregistry.files.download` / those that delete, and `.update` / `.setIamPolicy` (P51g, [the rows](./compute-roles.md#the-rows-of-the-repositories)) | `write` / `read` / `delete` / `grant` | the repository of images |
| `cloudsql.instances.export` / `cloudsql.instances.import` / `cloudsql.users.create`, `.update` / `cloudsql.instances.delete` | `read` / `write` / `read` and `write` (a new database password) / `delete` | the Cloud SQL instance |
| `cloudsql.instances.connect` | nothing: the database login decides, and the network check reads the connection | |
| `cloudsql.instances.login` (P48) | `read` and `write`, unless the state lists the instance's IAM users and none is the member | the Cloud SQL instance |
| the `alloydb.*` permissions that export, import, make or change a user, open a session or delete (P85, [the rows](#the-rows-of-alloydb)) | `read` / `write` / `delete` | the AlloyDB instance, each of the cluster |
| `iam.roles.update` / `iam.roles.undelete` (P48) | `grant` of each member of a custom role (a deleted one, for undelete) | the project or organization of the role |
| `cloudbuild.builds.create` / `deploymentmanager.deployments.create`, `.update` (P48) | `assume` of the legacy Cloud Build service account / the Google APIs Service Agent, each holding its default role | the project |

### The rows of AlloyDB

<!-- constrained-by ./managed-templates.md#decision-13-cloudsqlinstanceslogin -->
<!-- constrained-by ./managed-templates.md#decision-14-the-new-rows-and-decision-16 -->

Since P85. The roles are granted on a project, a folder or an organization, and not on a cluster or an instance, so each permission reaches the role of every instance there, read pools too. The instances of a cluster share one storage.

| Permission | Deed | The page | Tag |
|---|---|---|---|
| `alloydb.clusters.export` | `read` | ["Exports data from the cluster."](https://docs.cloud.google.com/alloydb/docs/reference/rest/v1/projects.locations.clusters/export) It asks for no other permission, and [the service agent writes the file](https://docs.cloud.google.com/alloydb/docs/export-sql-file) | page |
| `alloydb.clusters.import` | `write` | ["Imports data to the cluster."](https://docs.cloud.google.com/alloydb/docs/reference/rest/v1/projects.locations.clusters/import) | page |
| `alloydb.users.create`, `.update` | `read`, `write` | [A user has a `password` and `databaseRoles`](https://docs.cloud.google.com/alloydb/docs/reference/rest/v1beta/projects.locations.clusters.users), which the caller sets | inference: a new password, then a login |
| `alloydb.users.login` | `read`, `write` | [Listed for who authenticates as an IAM-based user](https://docs.cloud.google.com/alloydb/docs/reference/iam-roles-permissions) | inference: what the user may do is in the database |
| `alloydb.instances.executeSql` / `.executeSqlReadOnly` | `read`, `write` / `read` | [Listed for who runs SQL in AlloyDB Studio](https://docs.cloud.google.com/alloydb/docs/reference/iam-roles-permissions), which [asks for a user of the database](https://docs.cloud.google.com/alloydb/docs/manage-data-using-studio), by a password or by IAM | inference, as for a login |
| `alloydb.instances.delete` | `delete` | [The permission that `instances.delete` asks for](https://docs.cloud.google.com/alloydb/docs/reference/rest/v1beta/projects.locations.clusters.instances/delete) | page |
| `alloydb.clusters.delete` | `delete` | [`force`: "Whether to cascade delete child instances for given cluster."](https://docs.cloud.google.com/alloydb/docs/reference/rest/v1/projects.locations.clusters/delete) | page |
| `alloydb.instances.connect` | nothing | The login decides, and the network check reads the connection, as for Cloud SQL | |

- **Who logs in** is read as by [Decision 13 of the templates](./managed-templates.md#decision-13-cloudsqlinstanceslogin). Where the state lists the IAM users of the cluster (`google_alloydb_user`) and the member is none of them, the three permissions of a session give nothing. A group may hold anybody.
- **The flag is not read.** [`alloydb.iam_authentication` is off by default](https://docs.cloud.google.com/alloydb/docs/database-users/manage-iam-auth), and without it nobody logs in by IAM. The import reads the permission as if it were on, toward reachable, as it does for Cloud SQL.
- **No deny closes `read` or `write`,** since the [permissions that a deny policy takes](https://docs.cloud.google.com/iam/docs/deny-permissions-support) do not have `alloydb.users.login`. One that names both permissions that delete closes `delete`.
- **Deleting an instance leaves the storage:** ["it does not automatically delete the data in the storage layer"](https://docs.cloud.google.com/alloydb/docs/instance-delete). It is `delete` all the same, as the component is the instance, and nobody is served without it.
- **What `can` takes:** the deletion of a read pool. ["You cannot delete the primary instance if the cluster contains any read pool instances"](https://docs.cloud.google.com/alloydb/docs/instance-delete), and the state does not show that there is none.
- **Not read:** a copy of the data in a new cluster, by a backup or by [`clusters.restore`](https://docs.cloud.google.com/alloydb/docs/reference/rest/v1/projects.locations.clusters/restore), for which the page names `alloydb.clusters.create` only. Of the predefined roles that hold that one, two service agents and `roles/alloydb.backupDrAdmin` do not hold the export.

**Measured** (2027-01-03) with [`gcp.py`](../prototype/permissions/datastores/gcp.py), which writes Google's rules a second time and now draws an AlloyDB instance, its cluster, its users and the number of its project. On 2,400 random states with 226,227 questions, no `met` was false and no `unmet` was without a reason, nor on 900 states where only a number that the state may not explain names the project (`LOST=1`). The build that read no rights on AlloyDB gave 89 false `met` on 300 states.

### Conditions

P44 conditions are the source network only (`.from`, `.notFrom`). Each condition key of a statement is read on its own:

| Condition | Reading |
|---|---|
| `aws:SourceVpc` with `StringEquals` or `StringLike`, value the `id` of an `aws_vpc` in the state | `.from(Vpc<Name>)`. Several values: `.from(A, B)` |
| The same with `StringNotEquals` or `StringNotLike` | `.notFrom(Vpc<Name>)`. This is the common guardrail "deny unless through our endpoint". AWS leaves the key out of the request when no endpoint is used, a negated operator is then true, and a request from `elsewhere` is "from none of them" in P44. The two agree |
| `aws:SourceVpce`, value the `id` of an `aws_vpc_endpoint` in the state | As `aws:SourceVpc`, with the endpoint's VPC (*inference*: an endpoint is reached from its VPC; peered or TGW-attached VPCs are not added) |
| `aws:SourceIp` with `IpAddress` / `NotIpAddress` | Not read, as the keys below. The key holds a **public** address, so a request from a private subnet arrives with its NAT's address, and the model ties no VPC or subnet to it. Until 2026-12-28 a value that a security group of the state admits too was written as `.from(External<CIDR>)`. That is a component and no network, so `check` refused the file. A network of these addresses would not do either: when they are those of the user's own NAT, a `cannot` from the VPC behind it would be `met`, although its requests show them |
| `iam:PassedToService` | With `StringEquals` or `StringLike`, `pass(T)` only for a role whose trust names a matching service, and otherwise nothing for that role, with a note; with any other operator, no `pass`. Under every operator but the `…IfExists` ones and those qualified by `ForAllValues`, the statement also gives nothing for any action but `iam:PassRole` (P47 Decision 11, [Implemented](./grant-scope.md#implemented)) |
| A value naming nothing in the state, `...IfExists` operators, and every other key (`aws:PrincipalOrgID`, `aws:MultiFactorAuthPresent`, tags, time, `aws:ViaAWSService`) | Not read, as in S3b: an `Allow` keeps its other conditions and loses this one; a `Deny` with it is dropped. One `// note:` per statement, naming the keys in lower case and name order |
| GCP `condition` (CEL) | Not read, as in S3c: the grant counts, with a `// note:` naming the condition's `title` |

The P45 reading of `iam:PassedToService` (not limiting, no note) is replaced by the row above.

### What is left as a `// note:`

- A statement, or part of one, whose resource names nothing the import declares: an S3 bucket, a DynamoDB table, a KMS key, a secret ([D-targets](#decision-d-targets-arns-that-name-no-modeled-component)). One note per set and service, listing the ARNs or patterns.
- An unread condition (above), an unread trust condition.
- A managed policy not in the table ([D-managed](#decision-d-managed-managed-policies-not-in-the-table)), a custom GCP role not in the state.
- A permissions boundary, a `NotResource` on a deny ([D-not](#decision-d-not-notaction-notresource-boundaries-scps)).
- A role nothing in the state runs as or assumes (CI, a person): no note. The set is written and is the natural subject of `cannot`. S3b's note "no part of the state takes the role" stays, since it concerns `senders`. Since P51f an ECS service or other compute that runs as the role is a sender, and the note is gone there ([compute-roles.md](./compute-roles.md#senders)).
- A component kind that runs as a role but is not modeled (a SageMaker notebook; the ECS task role until P51b, and the pods of EKS and GKE until P51d).
- A policy that is not JSON, as S3b reads it today.

Note sentences follow the S3b and S3c style. Their text is fixed by the implementation, as S3b's were by its prototype.

### Names and order

Set names come from the address, as every generated name does (`aws_iam_role.admin` becomes `IamRoleAdmin`; `google_service_account.app` becomes `ServiceAccountApp`). Identities are `Identity` plus the S3c name rule: `user:ops@example.com` becomes `IdentityOpsExample`, `arn:aws:iam::444455556666:root` becomes `IdentityAccount444455556666`. The prefix keeps them apart from S3b's and S3c's external components (`Account<ID>`, `Principal<Name>`), which share the one namespace ([D-names](#decision-d-names-names-of-identities)). Sets are written after every other declaration: roles and users in state order, service accounts in state order, then identities in name order. Since P47 the `Account` declarations come first, each `Policy` right before its set, and the created sets come after the service accounts and before the identities ([grant-scope.md](./grant-scope.md#implemented)). `runsAs` goes after `fulfils` and before `terraform` in the component it belongs to.

### Where P45 reuses S3b and S3c, and where it diverges

- **The same policy union and matcher.** A role's policies are read by the code S3b uses for `senders` (`channels.rs`, `Iam::load`), and statements are matched by `iam.rs`. The two readings stay independent: P44 Decision 5 keeps `senders` as it is, and a set's `write` on a channel adds no sender.
- **Conditions need their values.** `iam.rs` keeps only the lower-cased keys of a `Condition`. P45 needs the operator, the key and the values (`aws:SourceVpc = vpc-…`), so `Statement::condition` grows. S3b's reading of it (any condition means "not read") does not change.
- **The managed-policy table holds whole documents.** S3b's table keeps only send-related statements of five policies. P45 needs every statement, and more policies. Growing the shared table changes S3b output too ([D-managed](#decision-d-managed-managed-policies-not-in-the-table)).
- **Deny is read.** S3b reads identity-policy denies, and so does P45. Since P50 a deny in a resource policy is a `Guardrail` ([data-policies.md, Decision 4](./data-policies.md#decision-4-what-a-resource-policy-gives)); before, it was a note.
- **More resources are read.** Users, groups and their policies, trust policies, `google_service_account_iam_*`, `google_project_iam_policy` and the resource-level grants above. Each leaves `// not modeled:` (users, groups) or becomes `folded` in the registry.
- **The S3c role table grows** from two permissions (`pubsub.topics.publish`, `pubsub.subscriptions.consume`) to the GCP rows above, built the same way: for each permission, the roles Google lists as holding it.
- **Outside principals become identities, not only components.** S3b's `Account<ID>` and S3c's `Principal<Name>` answer the network question; the `Identity…` set answers the credential question. Since P47 the external component carries `runsAs: [IdentityX]` and `account`, and both come from one reading of the policy ([grant-scope.md, Outsiders](./grant-scope.md#outsiders-and-anonymous-callers)).

### `drift`

`drift` compares, by `terraform` address (identities by `label`):

- a set's `allow`, `deny`, `trusts`, `account` and `policies`, and a `Policy`'s `allow`, `deny` and `account`. Statements are compared as sets, a multi-target statement being one per target, names replaced by their declarations' `terraform` addresses, patterns as text;
- a component's `runsAs`, as a set of addresses. Since P51f also that of the compute of [compute-roles.md](./compute-roles.md#proved-and-assumed), where a role the state does not prove may be left out. Since P51g also its `codeFrom`, by the same rule ([compute-roles.md](./compute-roles.md#notes-and-drift-of-the-code)). Since P50 also its `shareable`, and its `account` when the state gives it a policy of its own, since `grant` reaches only the sets of that account. Since P50c also `encryptedWith`, and the `admits` of an `aws_kms_key`. Where the state gives a plain key and the model writes `caller(K)`, that is the user's claim and no difference ([data-policies.md](./data-policies.md#implemented-p50c)). Since P50d also the `unlocks` of a secret, where a login the state does not prove may be left out ([data-policies.md](./data-policies.md#implemented-p50d)). The `account` of any other component, and `anyone` and `createdBy`, are not compared (P47). Since P50e the same holds for the secrets, the keys and the customer keys of Google Cloud.

Since P53 a `Guardrail` is compared too, on `deny`, `allow`, `bounds`, `over` and `managedFrom`, keyed by address and label; without a `cannot` only `DriftMissing` and `DriftUnmodeled` remain for them, as for sets ([guardrail-import.md, Decision 15](./guardrail-import.md#decision-15-drift-of-guardrails)). A role or service account gone from the state is `DriftMissing`. An IAM role, user or service account no declaration names is `DriftUnmodeled`, since they become declared kinds. When the comparison runs is [D-existing](#decision-d-existing-existing-output-and-when-drift-compares). Each set gives at most one diagnostic, with its fields joined by `; ` as S3b does.

| State change (AWS pattern) | Diagnostic |
|---|---|
| Delete `aws_iam_role_policy.deployer` | One `DriftMismatch` (`allow` of `IamRoleDeployer`) |
| Remove `aws_iam_role.worker`'s ARN from deployer's trust policy | One `DriftMismatch`: `trusts` of `IamRoleDeployer` (two before P47, which also wrote `assume` on worker) |
| Empty `aws_instance.app`'s `iam_instance_profile` | One `DriftMismatch` (`runsAs` of `InstanceApp`) |
| Delete `aws_iam_role.insights` and its attachment | One `DriftMissing` |
| Remove the `cannot` checks (under the recommended D-existing) | Only `DriftMissing` and `DriftUnmodeled` remain |

## Decisions

The user took every recommended option, all twelve Decisions (2026-12-20).

Each Decision has a tag (`D-…`). The expected files of the checks name, after each declaration, the Decisions its text depends on, so a different choice points at the lines it changes. [Checks](#checks) lists the verdicts each alternative flips.

### Decision D-table: the action table's scope and where it lives

**Recommended: explicit rows in code, per target kind, for the kinds the import declares** (queues, topics, functions, instances, RDS, Aurora, ElastiCache, Cloud SQL, Memorystore, Cloud Run, functions, Pub/Sub, permission sets), as data next to the managed-policy table (`terraform/iam_actions.rs`). Each row says whether a page states it or it is an inference. A new modeled kind adds its rows. The P44 vocabulary has no "control plane": a row maps to a deed only when the action reads, changes or destroys the data or the code, or changes who holds what.

Alternatives:

- **Derived from the Service Authorization Reference's access levels** (Read → `read`, Write → `write`, Permissions management → `grant`), generated for every action. Complete by construction, but the levels do not say what the deeds need: there is no delete level (`s3:DeleteObject` is Write), Read includes metadata (`lambda:GetFunction` aside, most Read actions read configuration), and Write on compute would make `ec2:StopInstances` or `ec2:CreateTags` a takeover.
- **A table outside the binary** (a JSON file the user can extend). It is flexible, but the import's output would then depend on a file next to the state, and `import --check` in CI would need it too.

### Decision D-unmapped: unknown actions and wildcards

**P48 changed the GCP half** ([managed-templates.md](./managed-templates.md), Decisions 6 and 7): a predefined role is read from the generated role data, and a `roles/` name the data does not list holds every permission of the action table, with a note naming the data's date. A role the data lists that holds none of the table's permissions still gives nothing, with no note. The AWS half stands.

**Recommended: an action pattern is matched against the rows, so wildcards cover exactly the rows they match** (`sqs:*` covers every SQS row, `"*"` every row). The table also lists actions known to give nothing (`Describe*`, `List*`, `Get*Attributes`, tagging, `logs:*`). A literal action in neither list gives nothing and leaves a `// note:` when the statement's resource covers a declared component. A GCP predefined role that holds none of the table's permissions gives nothing, with no note, because Google publishes the roles per permission and the table lists them all (S3c's reading).

Alternatives:

- **An unknown action on a declared component reads as `write`** (and as `delete` when its name starts with `Delete`), toward reachable. Nothing is missed, but every unlisted action becomes damage, and on compute a takeover.
- **An unknown action reads as `any`** on the components its resource covers. As above, wider.

In the fixture, worker's `sqs:GetQueueAttributes`, reports' `logging.logWriter` and the logs statements of `AWSLambdaBasicExecutionRole` give nothing; deployer's `lambda:GetFunction` gives `read(LambdaFunctionWorker)` (the function's code). No verdict of the probes rests on this Decision.

### Decision D-managed: managed policies not in the table

**P48 replaced the table of 14** ([managed-templates.md](./managed-templates.md), Decisions 1 to 5): every policy of the AWS Managed Policy Reference Guide is generated data, matched by exact ARN in the `aws` partition; the state's `data "aws_iam_policy"` wins over it; a table document carries a note with its version, edit time and fetch date. A policy outside the table still reads as `any("*")`, with a note giving the reason. `CloudWatchLambdaInsightsExecutionRolePolicy` is now in the table, so the fixture's `insights` reads as nothing and its probe is `met`, and qsecure's `reporter` left the S3b senders, as foreseen below.

**Recommended: a table of whole AWS managed policy documents for the common ones** (`AdministratorAccess`, `PowerUserAccess`, `ReadOnlyAccess`, `AWSLambdaBasicExecutionRole`, `AWSLambdaVPCAccessExecutionRole`, `AWSLambdaSQSQueueExecutionRole`, `AmazonSSMManagedInstanceCore`, `AmazonSQSFullAccess`, `AmazonSNSFullAccess`, `AmazonS3ReadOnlyAccess`, `AmazonS3FullAccess`, `AmazonEC2ContainerRegistryReadOnly`, `AmazonECSTaskExecutionRolePolicy`, `CloudWatchAgentServerPolicy`, each with its version and the date read). **A policy not in the table reads as `any("*")`**, with a note, as S3b reads it as "allows every send". This one table replaces S3b's.

The fixture's `insights` role carries `CloudWatchLambdaInsightsExecutionRolePolicy` (also qsecure's `reporter`). Read as `any("*")`, its `cannot(IamRoleInsights, "hold", IamRoleAdmin).from(Corp)` is `unmet`. Read as nothing, it is `met`.

Consequence for S3b: one table means S3b's senders change for a role whose managed policy becomes known. `AdministratorAccess` and `PowerUserAccess` still allow every send, so only notes change. A known `ReadOnlyAccess` stops being read as a sender. qsecure's `reporter` stays out of the table, or its senders change too.

Alternatives:

- **Not in the table reads as nothing**, with a note. It is quiet, but a role with an unknown admin-like policy then looks harmless: the opposite of the house rule.
- **Two tables**, S3b's unchanged and P45's whole documents. Existing S3b output stays byte for byte, at the cost of two lists of the same policies that can disagree.
- **`any("*")` minus `grant` and `pass`** for an unknown policy (most managed policies are service policies). Fewer false escalations, but the cut is a guess with no source.

### Decision D-principals: which principals become sets

**Recommended: roles, users (with their groups folded in), service accounts, and outside identities. No set for a group or for the account root.**

- A group is not a principal (AWS: "You cannot identify a user group as a principal"). A stolen credential is a user's. Its policies are its members'.
- The account root is not in a state, and its credential is outside what an import can see. A trust that names the account is written by leaving `trusts` out, as P44 says.
- An outside identity (another account, an OIDC provider, a person) is the most common start of a real breach, so it is a set the user can name in `cannot`.

Alternatives:

- **Roles and service accounts only.** Smallest, and it matches P44 Decision 6's sketch. It drops `IamUserCi` and `IdentityOpsExample`, the long-lived credentials most likely stolen.
- **Groups as sets too**, with users `runsAs`-like members. It needs a language change (a set holding sets), which P44 Decision 2 declined.
- **The account root as a set with `any("*")`.** True, but it adds one set that reaches everything to every model.

### Decision D-not: NotAction, NotResource, boundaries, SCPs

**Changed by P47:** guardrails (boundaries, SCPs, GCP deny policies) have a shape, `Guardrail`, and their import is a later stage ([grant-scope.md, Guardrails](./grant-scope.md#guardrails)).

**Changed by P53** ([guardrail-import.md](./guardrail-import.md)): a permissions boundary whose document the state or the managed table gives is a `Guardrail` with an `allow` ceiling (Decision 8); SCPs and RCPs are read with their attachments and the organization's structure, from the imported state or from states given with `--guardrails`, whose IAM is read with these rules too (Decisions 1 to 7, 14); GCP deny policies likewise (Decisions 11 to 13). The bullets below are the P45 reading.

**Recommended:**

- **`NotAction`** is matched against the rows like `Action`: `PowerUserAccess` covers every row but `iam:*`, `organizations:*` and `account:*`, so it gives `read`, `write`, `delete` on everything and `assume("*")`, but no `pass` or `grant`.
- **`NotResource`** expands to the generated declarations whose ARNs it does not match (step 1). On an allow, hand-written declarations are then not covered, with a note. On a deny it is dropped, with a note.
- **Permissions boundaries** are not read. Each role with `permissions_boundary` leaves a note. A boundary only removes damage.
- **SCPs and RCPs** are not read. They are normally not in a workload's state (`aws_organizations_policy` lives in the organization's).

Alternatives:

- **A boundary as `deny` statements**: the complement of what the boundary allows, expanded over the generated declarations. This is precise for generated targets. Two catches: under P44's Decision 4 as taken, a `grant` lifts it, which AWS does not (only `iam:DeleteRolePermissionsBoundary` does), and the boundary's own content must be known (a customer policy, or the managed table).
- **`NotResource` on an allow as `d("*")`** plus a deny of the excluded names: shorter, but a deny would also bind the set's other allows on those names, which AWS does not.
- **SCPs read when the state has `aws_organizations_policy` and its attachments**, as a deny on every set of the account. A state that holds both the organization and the workload is rare.

### Decision D-targets: ARNs that name no modeled component

**Recommended: such a statement, or the part of it, leaves a `// note:` and writes nothing.** The import declared no S3 bucket, DynamoDB table, KMS key or secret then; since P50 it declares each ([data-policies.md, Decision 1](./data-policies.md#decision-1-what-a-store-is-in-the-model)), and the note stays for one the state does not hold. A note per set and service lists what it could reach (`aws_iam_role.app: s3:GetObject on arn:aws:s3:::orders-exports/* names nothing the import declares`). The fixture's `app` role has one such statement.

Alternatives:

- **A stand-in component per ARN** (`const S3OrdersExports: Component = { type: "external", ... }`). Damage on data stores the import does not model would then show in the set blocks. But it is a component with no placement and no figures, it changes `avail`'s view of the model, and the ARN may be a pattern (`orders-*`) that names several resources or none.
- **Declare the data stores themselves** (S3, DynamoDB, KMS) as components. That is the real fix, and it belongs to T5 ([terraform.md](./terraform.md#t5-managed-data-stores)), not to IAM.
- **Write the ARN as a pattern target** (`read("arn:aws:s3:::orders-exports/*")`). Patterns match declaration names, so this matches nothing and gives `UnmatchedPattern` on every generated model.

Also part of this Decision: **`"*"` versus names** (step 2). The recommended rule writes `d("*")` only for a service-agnostic `Action` on `Resource: "*"`. The alternative, `d("*")` for any `Resource: "*"`, is shorter, but it turns `sqs:SendMessage` on `"*"` into `write` on every component, functions included, which P44 reads as a takeover.

Even under the recommended rule, a pattern matches every declaration **name** of the kind, across accounts and clouds, so `"*"` reaches further than the provider's `"*"`:

- In the fixture, `IamRoleAdmin`'s `any("*")` includes `pass` on `IdentityAccount444455556666`. So eight `holds:` lines of `aws.expected` list the partner account's identity under this account's roles, which AWS would not allow. No verdict of the probes depends on it.
- In a state that joins AWS and GCP (as `pgq` does), an AWS role with an unknown managed policy (`any("*")`) would hold every GCP service account, since those write no `trusts`, and would delete Cloud SQL.

The alternative for set targets is **names instead of `"*"` for `assume`, `pass` and `grant`**: the sets of the same account or project, listed. Generated output stays exact across accounts and clouds, at the cost of long lists, and a hand-written set in `intent.infra` is then not covered. A second alternative is to write `trusts` on GCP service accounts as the list of grantees (who holds a token or `actAs` role on them), so an AWS `assume("*")` cannot take them on. It costs a second reading of each grant.

### Decision D-trust: a same-account trust without an identity allow

**Changed by P47:** a same-account trust that names the caller is enough on its own, and no `assume` is written on the caller ([grant-scope.md, Decision 6](./grant-scope.md#decision-6-a-same-account-trust-is-enough-on-its-own)).

**Recommended: a trust policy that names a role or user of the same account lets it assume the role on its own, so the import writes `assume(T)` on that set as well as `T`'s `trusts`.** The evaluation page says a resource policy naming a role ARN is limited only by a boundary or session policy, and a trust policy is a resource policy. That it needs no identity allow is an *inference* from those quotes. No page says it in one sentence.

In the fixture, deployer's trust names `worker`, whose policies never mention deployer. Under the recommended reading, `cannot(IamRoleWorker, "hold", IamRoleAdmin)` is `unmet`.

Alternative: **both sides are needed** (`assume` only when the caller's policy allows it, as P44 evaluates it). Then that check is `met`, and worker holds only itself. If AWS honours the trust alone, this alternative hides a real path. If AWS does not, the recommended reading adds a false one. The recommended reading errs toward reachable.

### Decision D-pass: pass and takeover preconditions

**Changed by P47:** on GCP a takeover needs `actAs` held by the same member, and on AWS `iam:PassedToService` is read ([grant-scope.md, Preconditions](./grant-scope.md#preconditions-of-a-takeover-p4)).

**Recommended:**

- **`iam:PassRole` on `T` writes `pass(T)` when `T`'s trust names some service**, whatever launch actions the caller has. The launch actions are many (EC2, Lambda, ECS, Glue, SageMaker, CloudFormation, CodeBuild, …), and leaving one out would hide the path.
- A role whose trust names no service cannot be passed to anything. `iam:PassRole` on it writes nothing, with a note.
- **GCP: `run.services.update` and `cloudfunctions.functions.update` are `write` on the service, and P44 reads them as a takeover**, whether or not the caller also holds `actAs` on the runtime account.

Alternatives:

- **`pass(T)` only with a launch action** from a table, matching a service `T` trusts. More exact. In the fixture, deployer has no launch action, so every path through `pass(IamRoleAdmin)` disappears: five verdicts flip to `met` ([Checks](#checks)).
- **`pass` also when `T` trusts no service.** Simpler, and wider.
- **GCP: an update is a takeover only with `actAs` on the runtime account**, for Cloud Run and functions (`run.services.update`, `cloudfunctions.functions.update`) and for instances (`compute.instances.setMetadata`, whose takeover is itself an *inference*). If Google checks `actAs` there (not verified), this is the exact reading. In the fixture, with only the instance rule changed, `cannot(ServiceAccountWorker, "hold", ServiceAccountApp)`, `cannot(ServiceAccountWorker, "delete", SqlDatabaseInstanceOrders)` and `cannot(ServiceAccountDeployer, "hold", ServiceAccountApp)` become `met`. With only the Cloud Run rule changed, the last of the three becomes `met`.

### Decision D-conditions: which conditions become `.from`

**Recommended: the table in [Conditions](#conditions).** `aws:SourceVpc` and `aws:SourceVpce` map to the VPC. `aws:SourceIp` is not read. Every other condition is not read: an allow loses it, a deny is dropped. GCP conditions are not read.

In the fixture, deployer's `iam:PassRole` is limited to the VPC, and app's deny on `sqs:SendMessage` binds outside it. Every `.from(Corp)` verdict rests on these two.

Alternatives:

- **Conditions ignored** (S3b's reading, extended: an allow is unconditional, a deny binds). In the fixture, five `.from(Corp)` checks flip from `met` to `unmet`, among them `cannot(IamRoleApp, "write", SqsQueueJobs).from(Corp)`, whose guardrail is ignored.
- **A conditional statement is dropped** (an allow with an unread condition gives nothing). This is the opposite of the house rule. In the fixture it removes the pass to admin and the partner's send: six verdicts flip from `unmet` to `met`.
- **`aws:SourceIp` on a private CIDR mapped to the subnet with that CIDR.** It reads like what people mean, but AWS says the key holds public addresses, so it would be wrong.

### Decision D-names: names of identities

**Recommended: `Identity` + the S3c principal name** (`IdentityOpsExample`, `IdentityAccount444455556666`, `IdentityOidcTokenActionsGithubusercontent`, `IdentityAnyone`), and `IamRole…`, `IamUser…`, `ServiceAccount…` from the address. A service account with no resource (the Compute Engine default, another project's account) is an identity.

Alternatives:

- **`Principal…` for both the component and the set**, with a suffix on one of them (`PrincipalOpsExampleCreds`). Then the two declarations of one person sort together, but one of them gets an awkward name.
- **One declaration for both**: the external component writes `runsAs` and the set is implicit. P44 has no implicit sets.

### Decision D-indirect: actions the seven do not name

Some escalations have no action of their own in P44: rewriting a trust policy, minting a user's access key, adding oneself to a group, granting oneself a token role on a service account.

**Recommended: write each as the deed whose effect P44 already has:**

- `iam:UpdateAssumeRolePolicy` on `T`, and `iam:CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile` on a user: `pass(T)`. P44's `pass` means "holds `T`, whatever its trust".
- `iam:AddUserToGroup`: `grant` on every user set.
- GCP `iam.serviceAccounts.setIamPolicy`: `assume`. GCP sets have no `trusts`, so `assume` holds them.

Each leaves a note naming the provider action.

Alternatives:

- **New actions in the language** (`takeover`, `mint`). Exact names, but a language change, which P45 means to avoid.
- **Not read**, with a note. It misses well-known escalations (`iam:CreateAccessKey` on an admin user).

### Decision D-existing: existing output and when `drift` compares

Eight states the repository pins carry IAM resources: `qsecure`, `pgsecure`, `gsecure` and `cfsecure` (`prototype/terraform/`), the patterns `aws-serverless`, `aws-eks` and `gcp-cloudrun-sql`, and `prototype/distributed/loki-aws`. So do the joined expected outputs (`pgq.expected.infra`) and the tests that pin them (`terraform_qsecure.rs`, `terraform_pgsecure.rs`, …). Once the import writes sets, `compromise` on those models prints a set block per set and appends the permissions clause to `bounds:`.

**Recommended: the import always writes permission sets when the state has IAM**, and every pinned output is updated in the same change, each diff reviewed. **`drift` compares the permission fields only when the model has a `cannot`**, as S2a and S3b compare only with `resistsCompromise`. `DriftMissing` and `DriftUnmodeled` hold always.

Alternatives:

- **A flag, `import terraform --permissions`.** Existing output stays byte for byte, but a CI that forgets the flag never sees an escalation, and `import --check` would need the same flag.
- **Write sets only when the state has a trust or a user** (something beyond S3b's reading). Arbitrary: an instance role with `iam:PassRole` matters as much.
- **`drift` always compares** the permission fields. Simpler, but a model that never asks a permission question fails CI on a policy edit.

## Checks

Written before the implementation and independent of it, from this document alone, in [`prototype/terraform/patterns/p45-checks/`](../prototype/terraform/patterns/p45-checks/run.sh):

- **Two patterns.** [`aws-iam-escalation`](../prototype/terraform/patterns/aws-iam-escalation/main.tf) has eight roles, a user in a group, an instance, a Lambda function, an RDS instance and a queue. It exercises a chain through assume, takeover and a conditional pass, a self-grant that lifts a deny, `PowerUserAccess` (`NotAction`), an unknown managed policy, another account with an external id, a `SourceVpc` allow and guardrail, a `SourceIp` allow, a bucket the import does not model, and a trust that names a role with no identity allow. [`gcp-iam-escalation`](../prototype/terraform/patterns/gcp-iam-escalation/main.tf) has five service accounts, an instance, Cloud Run, Cloud SQL and a topic, with a token-creator chain, `serviceAccountUser`, project-level `run.developer`, `compute.instanceAdmin` and `cloudsql.admin`, and a person with a conditional project grant.
- **States.** `mockstate.py` (providers aws 6.x and google 7.x under `terraform test` mocks), then each pattern's `fixstate.py`. It writes the ARN forms AWS documents (`role/<name>`, `function:<name>`, `db:<id>`, ids of the form `vpc-…`), and the service-account email, name and member the provider documents, replacing every reference, inside policy documents too.
- **Expected sets.** `aws.expected.infra` and `gcp.expected.infra` give the `PermissionSet` declarations and the `runsAs` overrides under the Recommended options, each tagged with its Decisions. `compare.py` compares them with the import's output, ignoring order.
- **Expected answers.** `aws.probe.infra` (16 `cannot`) and `gcp.probe.infra` (8) extend the generated file. `aws.expected` and `gcp.expected` give the `holds:` line of each set block of `compromise` and every verdict, derived by hand from [permissions.md](./permissions.md#escalation).
- **`run.sh`** imports with the binary under test, compares the sets, runs both probes, and diffs against the expected files. Exit 1 on a difference.
- **`run.sh --selfcheck`** does not test the import. It appends the expected sets to today's import and runs the probes on that, so the P44 solver checks the hand-derived answers. On `1cc2b52` both diffs are empty.
- **Today** (`1cc2b52`), `run.sh` exits 1: every set is missing, `runsAs` is empty on the four components, and both probes stop at `UnknownReference` on each set they name.

Verdicts that flip under an alternative, measured with `--selfcheck` and the expected declaration changed as the alternative would write it:

| Alternative | Verdicts that change |
|---|---|
| D-trust: both sides needed | `cannot(IamRoleWorker, "hold", IamRoleAdmin)` unmet → met |
| D-managed: unknown reads as nothing | `cannot(IamRoleInsights, "hold", IamRoleAdmin) from Corp` unmet → met |
| D-conditions: ignored | `from Corp` checks of `IamRoleApp` (delete, write), `IamRoleDeployer`, `IamRoleReports`, `IamUserCi`: met → unmet |
| D-conditions: conditional statements dropped | `IamRoleApp` delete, `IamRoleDeployer`, `IamRoleWorker`, `IamRoleReports` hold, `IdentityAccount444455556666` write, `IamUserCi` delete: unmet → met |
| D-pass: launch action needed | as the row above, without the partner's write |
| D-pass (GCP): a Cloud Run update needs `actAs` | `cannot(ServiceAccountDeployer, "hold", ServiceAccountApp)` unmet → met |
| D-pass (GCP): instance metadata needs `actAs` | `cannot(ServiceAccountWorker, "hold", ServiceAccountApp)`, `cannot(ServiceAccountWorker, "delete", SqlDatabaseInstanceOrders)`, `cannot(ServiceAccountDeployer, "hold", ServiceAccountApp)` unmet → met |
| D-conditions (GCP): conditional grant dropped | `cannot(IdentityOpsExample, "delete", SqlDatabaseInstanceOrders)` unmet → met |
| Project-level grants not read (GCP) | every `unmet` of `gcp.probe.infra` → met |

To be added with the implementation, as for S3b: the drift table above as tests; `import --check` and `drift` clean on both generated files; every other state imports byte for byte except the eight states of [D-existing](#decision-d-existing-existing-output-and-when-drift-compares), whose diffs are reviewed one by one.

## Implemented

<!-- derived-from #design -->

The design is implemented as written, with the recommended option of every Decision. The code is `crates/infracle-core/src/terraform/`: `iam_sets.rs` (the driver: names, order, merging statements), `iam_aws.rs`, `iam_gcp.rs`, `iam_actions.rs` (the AWS rows, each tagged page or inference), `gcp_roles.rs` (the roles that hold each GCP permission of the table, from Google's pages, which S3c now reads too), `iam.rs` (conditions with operator and values, `Principal` with `Federated`, and the table of 14 whole managed policy documents in `managed/`, read 2026-12-20). `drift.rs` compares `allow`, `deny`, `trusts` and `runsAs` only when the model has a `cannot`.

Where the implementation reads the design differently:

- **Groups and users are `folded`, not `// not modeled:`.** A user is a set with `terraform`, and a group is read into its members, so neither is left unread. The registry also folds the memberships, the user and group policies, `google_project_iam_policy`, `google_pubsub_subscription_iam_policy` and the `_iam_member`/`_iam_binding` types of service accounts, Cloud Run, functions and instances. Since P54d also `google_cloud_run_service_iam_*`, which names the same services.
- **A note S3b or S3c already writes is written once.** The GCP condition note of a set takes S3c's text (`the condition <title> is not read; read as granting <role> to <member>`), and a member S3c does not read (`principal://…`) is named once. S3b's note on a managed policy outside the table ("read as allowing every send") stays beside the D-managed note ("read as any("*")"): they say different things.
- **Two identities with one base name** take it in label order, `group:` before `user:`, as S3c's principals do (`IdentityOpsExample`, `IdentityOpsExample2`).
- **A service account value that is not an email** (`serviceAccount:x@…` in a Cloud Run template) is read literally: an identity labelled `serviceAccount:serviceAccount:x@…`, as S3c reads it as no account of the state.
- **The D-indirect note is one per target.** `iam:UpdateAssumeRolePolicy` on `"*"` leaves a note for each role it reaches.
- **A service other than EC2 and Lambda in a trust** (`eks.amazonaws.com`, `ecs-tasks.amazonaws.com`) leaves `<service> may run code as the role; that is not modeled`.
- **`resourcemanager.projects.setIamPolicy`** gives `grant` on every service account of the project; an identity is not under a project.

Pinned outputs: every diff is a class D-existing foresees. `runsAs` on each instance, function and service whose role or account the state names; the sets after every other declaration; the D-managed note (`CloudWatchLambdaInsightsExecutionRolePolicy` in qsecure, the EKS policies in `aws-eks` and `loki-aws`); the D-targets note (DynamoDB in `aws-serverless`); in `palone`, the accounts of `app` and `reports` as identities, since that state does not hold their resources. `compromise` on those models prints a set block per set and the permissions clause of `bounds:`; no verdict changes. The `generated.infra` of the `aws-eks` and `gcp-cloudrun-sql` experiments were not the import's output at `1cc2b52` already (no P21 entry), so they are left as they were: `drift` on their `intent.infra` now adds `DriftUnmodeled` for the IAM resources they do not declare.

Measured:

- `p45-checks/run.sh` with the P45 binary: both clouds equal to `aws.expected` and `gcp.expected`. `--selfcheck` passes with the `1cc2b52` binary. With the P45 binary it cannot pass by construction: it appends the expected sets to an import that now writes them, so every set is declared twice.
- `p41-checks/run.sh`: the same 42 lines as with the `1cc2b52` binary. `prototype/permissions/oracle.py` (1,000 models, seed 7): `diffs 0`.
- `import terraform` on the 30 state files under `samples/` and `prototype/`: 13 change, the states with IAM (the eight of D-existing, both escalation patterns, and their mock states). `import --check` is clean on the four secure samples, and a re-import of `pgq` over its own output is byte for byte.
- `avail`, `cuts`, `paths`, `verify` and `compromise` on 1,021 models (5,105 runs): the two binaries agree on every run over the same files. Against the `1cc2b52` tree: 76 differences, 40 from the `p45-checks` files that tree lacks, 32 `compromise` runs that gain set blocks and the `bounds:` clause, and 4 where `CloudRunV2ServiceApi` of `terraform-memorystore` is no longer `OrphanComponent` (it has `runsAs`).
- `drift` on 41 model and state pairs: the two differences above (`aws-eks`, `gcp-cloudrun-sql`).
- Mutants, each caught: a deny that writes `"*"` (a test added after the first run), no `assume(T)` from a same-account trust, `pass` on a role no service trusts, `drift` comparing permissions without a `cannot`, `StringNotEquals` read as `from`, a GCP project grant reaching every project.

Left open: other compute that runs as a role (a note; ECS tasks and other AWS kinds are read since P51b, three kinds of Google Cloud since P51c, and EKS and GKE since P51d, [compute-roles.md](./compute-roles.md#implemented-p51b)); trust conditions, CEL conditions, permissions boundaries and SCPs (notes, as designed); resource policies other than queues' and topics' (read since P50, [data-policies.md](./data-policies.md#implemented-p50a-and-p50b)); the regeneration of the two stale experiment files; and joining an outside identity with S3b's or S3c's external component, which P44 Decision 5 leaves to a later stage.

## Follow-ups to P47 (2026-12-21)

<!-- derived-from ./grant-scope.md#implemented -->

The user decided three questions [grant-scope.md, Implemented](./grant-scope.md#implemented) left open. Each is described there in full; the import rules they change:

- **Accounts, IAM or not.** The `Account` declarations and the `account` of components are written from the same attributes whether or not the state holds a permission set: the account field of an AWS component's ARN, S3b's external `Account<ID>` in `AwsAccount<ID>`, every GCP project a resource names with its folder ancestry, and a GCP component's `project`. A state without IAM writes no set, so nothing runs as the external component. A component whose account the state does not give has none, as before. Only the kinds the action table names were placed; [Account scope](#account-scope-2026-12-21) widens that to every component.
- **`IdentityAccount<ID>` beside `IdentityAnyone`.** A queue or topic policy that lets anyone send and also names another account writes both sets, in one statement or in two. That was already the behavior; it is kept and pinned.
- **A role or user of another account named by a resource policy** gets the policy's item in each of its documents whose allow matches: its merged deny-free documents (its `allow`) or a `Policy`. Before, the item always went into the set's `allow`. Its own denies then bind the item as they bind its other allows: a `Policy` that denies the request must be revoked, and revoking it removes the allow that `Policy` held, which a cross-account request needs. A principal some set may grant (by name, or by `grant("*")` or `any("*")` in its scope) keeps the item in its own `allow`, even with no allow of its own yet: a grant can give it a document without the deny, and the granted `any("*")` does not reach a channel of another account. Source for both ("The request is allowed only if both evaluations return a decision of `Allow`", [cross-account policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html), read 2026-12-21). A `Deny` with an unread condition or `NotResource` is still dropped with its note ([Conditions](#conditions), [D-not](#decision-d-not-notaction-notresource-boundaries-scps)), and the conditions of the matching allow are not compared: both err toward reachable.

Verification: the tests of the first and third were written first and failed on `b816efc`; the second's test passes on `b816efc` by design. Re-importing the 30 state files under `samples/` and `prototype/` and the composed `qalone`, `palone` and `pgq`: 13 states without IAM gain `Account` declarations and `account` fields, and nothing else changes: `edge`, `gshop`, `cortex-gcp`, and the patterns `aws-3tier-asg`, `aws-ecs-aurora-redis`, `aws-multiregion-dr`, `aws-single-az`, `aws-single-nat`, `aws-tgw-hub-spoke` and its `control-no-tgw-routes`, `aws-tgw-isolated-egress`, `cloudflare-front-aws`, `gcp-global-lb-2region`. Four of them (`aws-3tier-asg`, `aws-ecs-aurora-redis`, `gcp-global-lb-2region`, `cortex-gcp`) gain only the `Account`: no component of theirs is of a placed kind, or it is a database preset, whose parts carry no account (the question in grant-scope.md); no state of the repository has a role of another account named by a resource policy, so the third changes none.

## Account scope (2026-12-21)

<!-- derived-from ./grant-scope.md#implemented -->

The user decided the two questions the follow-ups left ([grant-scope.md, Implemented](./grant-scope.md#implemented) has each in full, with its sources):

- **Every component whose own resource gives its account carries it**, IAM or not: an AWS resource by the account field of its `arn`, or its `owner_id` when it has no ARN; a GCP resource by its `project`, or the project of its `self_link`. Two attributes that disagree give none, and so does a resource with neither. A part of a role that no resource of its own backs (a Multi-AZ database's primary and standby, a cache's nodes, a Cloud SQL or Memorystore primary) lives in the account of the role's resource. `Network`, `Firewall`, `Link` and `Role` declarations cannot carry `account`, so VPCs, subnets, security groups, target groups and GCP networks, subnetworks and firewalls stay without; that is a question left in grant-scope.md. No `Account` is now declared that nothing references.
- **A cross-account name needs both sides.** A role's or user's own allow of a component of another account gives its deed only where the component's side also allows that principal: for a queue or a topic, an `Allow` of its policy naming the principal, its account, or anyone, for the same action, the item carrying both sides' conditions (a policy the state does not give, null or not JSON, is read as allowing, with a note); for a function, the three actions its resource policy may allow are read as allowed (the policy is not in the state), with a note, and `UpdateFunctionConfiguration` gives nothing; for an instance, a database or a cache, nothing, with a note, since no resource-based policy can allow those actions. S3b reads the senders the same way. A role's `assume` across accounts was already both-sided in the solver. GCP is unchanged: every GCP grant is on the resource or above it, which is the resource side.

Verification: the ten tests in `terraform_iam.rs` for the two rules were written first and failed on `37faafd` (the unknown-policy test on `15c44d4`); one more pins the note on an unread condition of the queue's side. Re-importing the 30 state files under `samples/` and `prototype/`, the composed `qalone`, `palone` and `pgq`, and five states with their IAM removed: 21 change, and every change is an `account` on a component line (an internet gateway, a load balancer, an Aurora instance, a Cloud NAT, a forwarding rule, a part of a database or cache preset); no `Account` declaration is added or removed, and each output equals the `37faafd` output with the account rule applied by an independent script. The cross-account rule changes no state.

## Names and accounts

"Names of users, groups, roles, and instance profiles must be unique within the account" ([IAM and AWS STS quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html), read 2026-12-24). A state may hold several accounts, and most resources that name a role, a user or a group carry none: an `aws_iam_role_policy` has a role name and a policy name. The import looked every such name up in one map and kept the last resource of the name. An instance then ran as the role of another account, a `Deny` was put on both roles of a name, and of two inline policies of one name only one was read. Each gave a wrong `met`. Every lookup by a name of IAM now goes through one file (`iam_names.rs`), which S3b's senders, the logins of [data-policies.md](./data-policies.md) and the notes of [compute-roles.md](./compute-roles.md) use too.

**The rule.**

| The state | The reading |
|---|---|
| gives both accounts | The name is matched within the account. With none there, it is a thing the state lacks, also where another account has one of the name: an instance then has no `runsAs`, and there is no note, as before for a role the state lacks |
| does not, and holds one thing of the name | It is that one, as before |
| does not, and holds several | The resource may be of each. What it allows is read on each, and an instance or a function runs as each. What it denies closes nothing. A note on the resource names the candidates, once |

A document whose `Deny` closes nothing is no `Policy` declaration: its allows are in the `allow` of each set. So no resource is the `terraform` of two declarations, and `drift` and `import --check` follow the file as they follow any set.

**What decides the account** of a resource that carries none, from a documented limit or, where the table says so, by an inference:

| Evidence | Why it is proof |
|---|---|
| The account in the ARN of a customer policy it attaches | "Customer managed policies are standalone policies that you manage in your own AWS account. You can then attach the policies to identities (users, groups, and roles) in your AWS account" ([Define custom IAM permissions with customer managed policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_create.html)) |
| The other roles and users it names | An inference, as no page states it: the resource calls IAM by names alone, with the credentials of one account. So an `aws_iam_policy_attachment` or a membership is of an account that holds all of them: a user the state holds once places the role beside it. This holds as far as that user is the one meant (the assumption below). The group a sure user is in is the one of the user's account |
| The account of an instance, for its profile, and of the profile, for its role | "You can only use the `PassRole` permission to pass an IAM role to a service that shares the same AWS account" ([Grant a user permissions to pass a role](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)). That the profile is of the account of its role is an inference: it names the role by its name, which means one thing within an account only |
| Another thing of the same name whose account the state gives | A role whose ARN the state lacks is not of that account, by the rule of unique names |
| Two inline policies of one name for one name of a role | "Policy names for inline policies must be unique to the user, group, or role they're embedded in" (quotas, above). They are of two accounts, so neither is sure on the one role the state holds, and both are read |
| The block of a role | `inline_policy` and `managed_policy_arns` of the role itself are on it. A block keeps its `Deny`, unless a resource of its name that may be on the role has another document: it may have taken its place |

The provider alias is not in a state (`provider_name` has none), and a module or an address proves nothing, so neither is read. An access key id is not decoded: no page documents what is in it.

**A group the state lacks.** The import has always read the policies of a group that only a membership names. Where the state holds the group in another account only, a user of this account is in one that the state lacks, and a policy of the name may be of either.

**What stays an assumption.** One thing of a name is taken as the one meant, although a role of the name may exist in an account the state does not show. With no second candidate in the state, nothing would tell the two apart, and every state would lose its denies. The same holds for a group whose ARN the state lacks and a user of one account: they are read as of one account, though the user may be in another group of the name.

**What the rule gives up.** It looks at each resource on its own. The `Deny` of a document that may be on a role is dropped even for what the same document allows, and two roles with two policies of one name and the same `Deny` are not read as each having it: that needs every account to be in the state. Both err toward reachable, and the note says so.

`prototype/permissions/compute/names.py` checks the rule on random states against AWS's evaluation.

**Google Cloud.** A name of a Cloud Run service, a function or an instance is of one project and one location or zone, so two projects of a state may both have an `api`. A grant on one (`google_cloud_run_v2_service_iam_*`, `google_cloudfunctions2_function_iam_*`, `google_compute_instance_iam_*`) was put on the first resource of the short name: a wrong `met` on the one granted, and a wrong `unmet` on the other. It is now matched by its full name, or by its short name with the `project` and the `location` or `zone` beside it, as the grants on secrets and keys are ([data-policies.md](./data-policies.md), P50e). Where the state leaves a part out, the grant is read on each resource it may be on, with a note. A grant on one that the state lacks is on none, and a note says so; before, there was no note.

## Implemented in P46

<!-- derived-from ./audit-permissions-2026-12.md#decisions-taken-2026-12-20 -->

P46 removes the places where the import dropped a permission without a word ([audit](./audit-permissions-2026-12.md), O3, O5, O7, O9, O11 and the vacuous subject). It does not touch the meaning of `grant`, scope, patterns, resource-policy principals or folder and organization IAM, which P47 redesigns. Checks first: the tests in `terraform_iam.rs` and `permissions.rs` failed on `bd08371` before any code changed.

| Finding | What the import does now | Source |
|---|---|---|
| O5 `rds-db:connect` | The statement is matched against the database users of the instance, `arn:<partition>:rds-db:<region>:<account>:dbuser:<resource id>/<user>`, the id from `resource_id` (`DbiResourceId`) or, for Aurora, the cluster's `cluster_resource_id` (`DbClusterResourceId`). The model knows no database user, so an Allow covers the instance when **some** user matches and a Deny binds only when it covers **every** user; a Deny that covers some is dropped with a note. The matching is exact: the patterns and the template are explored together as automata (`iam.rs`, `Template`). A null id is read as any id, with a note. A statement that names the instance's own ARN gives nothing, with a note | RDS User Guide, "Creating and using an IAM policy for IAM database access" (read 2026-12-20): "The ARN format is as follows. `arn:aws:rds-db:region:account-id:dbuser:DbiResourceId/db-user-name`"; "If you are using Amazon Aurora, specify a `DbClusterResourceId` instead of a `DbiResourceId`" |
| O7 `aws_iam_policy_attachment` | Its `roles`, `users` and `groups` each get the policy, as if each had its own attachment, in the permission sets and in S3b's reading of senders. A customer policy attached this way has holders for `iam:CreatePolicyVersion` | |
| O9 federated members | `principal://` and `principalSet://` members are identities, one per member as written, labelled with the member. The name is `IdentityWorkload` or `IdentityWorkforce`, the pool, and the words of what the member names (`subject/`, `group/` and `attribute.` left out): `IdentityWorkloadGithubRepositoryAcmeApp`. S3c still does not read them for who may publish; its note now says so (`is not read for who may publish`) | |
| O3 and its GCP twin | One note per set names every service prefix with no row whose actions its Allows name (`the actions of dynamodb, kms, s3 have no row in the action table; read as giving nothing`), and a Deny's in a second note. An action with no service (`*`) and a `NotAction` are read against every row and name no service; an action the table knows gives nothing (`logs:*`, `Describe*`) is not named. A managed policy of the table that names actions beyond those and gives nothing says so (`AmazonS3FullAccess gives no deed of the action table`). GCP: one note per set names every role it is granted that holds no permission of the table. This replaces D-unmapped's "with no note" for GCP roles, as the audit's Decisions took it | |
| O11 project number | A project grant whose `project` is all digits names a project number (a project id starts with a letter). It is the `google_project` with that `number`; with none, every project of the state whose number the state does not give, with a note (toward reachable). A project whose `google_project` gives another number is not one of them | Resource Manager, "Creating and managing projects": a project ID "must start with a letter"; "A project number is an automatically generated unique identifier for your project" |
| O11 `_iam_policy` | `google_cloud_run_v2_service_iam_policy`, `google_cloudfunctions2_function_iam_policy` and `google_compute_instance_iam_policy` are read like their `_member` and `_binding` types | |
| Vacuous subject | `VacuousSubject`: `cannot` on a component with no `runsAs`. `HeldFromStart`: a `"hold"` whose target matches a set the attacker holds from the start. Both are warnings; no verdict changes | |

Choices, each the faithful reading over a quicker one:

- **`rds-db:connect` is matched as a language question**, not against one stand-in user name. Matching `…dbuser:<id>/x` would miss `…/jane_doe`, and a Deny on one user would wrongly bind every user. The model does not know who the database users are, so the Allow asks "some user" and the Deny "every user".
- **`cannot(X, "hold", "*")` warns; the pattern is not changed to leave the subject out.** [permissions.md](./permissions.md#the-check-cannot) defines `"hold"` over every set held, the start included ("A `"hold"` of the subject itself prints no step"), and the oracle reads it so. Leaving the subject out of a pattern would be a new meaning for the target of `cannot`, in sections P47 rewrites, and would break the oracle's agreement with the document. The warning makes the always-`unmet` verdict visible. Whether the language should ask "comes to hold any **other** set" is left to P47 or P52 (X3). **Corrected (P47):** a pattern now leaves out the sets held from the start, so the sentence asks just that ([grant-scope.md, Decision 14](./grant-scope.md#decision-14-hold-with-a-pattern)).
- **A null `resource_id` matches any id**, with a note, rather than nothing: what the state does not say resolves toward reachable.
- **A project number no `google_project` names** reaches every project whose number the state does not give, with a note, rather than nothing, for the same reason; the audit's O2 fallback is of the same form.
- **One identity per federated member, not per pool**: two members of one pool (one repository, all of them) are different credentials, and an AWS trust's provider is one identity because the trust names it so. Several members of one pool are several identities.
- **The service-prefix note is one per set**, its services in name order; a Deny's services go in a second note, since "giving nothing" is not what a Deny of them means.

Verification (against the `bd08371` binary):

- The tests written first (`terraform_iam.rs`: 13; `permissions.rs`: 2) failed on `bd08371` and pass. Unit tests: `iam.rs` (templates covered by some or every value), `iam_gcp.rs` (names of federated members).
- Audit probes, `t_aws.py`: 13 optimistic to 11; `aws-40` and `aws-70` flip to agree. `aws-41` stays `unmet`. `aws-94` (and `aws-47`) stay `met`, since S3 and the other stores are not modeled, and now carry the note. `t_gcp.py`: 13 optimistic to 12; `gcp-34` flips; `gcp-23` (its subject now the identity's name) gives `unmet`; the new `34b` and `34c` agree; `gcp-07` stays `unmet`. `core/c1.infra`: the two warnings, no verdict changed. `t_aws2.py`: unchanged.
- `p45-checks/run.sh`: both clouds equal to the expected files. `prototype/permissions/oracle.py` (500 models, seed 7): `diffs 0`.
- `import terraform` on the 30 state files under `samples/` and `prototype/`: 8 change, every line a note or the shift of `// not modeled:` lines below the notes. The service-prefix note on `aws-eks` and `loki-aws` (`ecr`, and `AmazonEC2ContainerRegistryReadOnly` gives no deed), `aws-serverless` (`dynamodb`), both escalation patterns and their mock states (`s3` on `app`, `account` on `reports`; `roles/logging.logWriter` on `reports`), and `pgsecure` (`roles/monitoring.metricWriter`, `roles/logging.logWriter`). No set, `runsAs` or other declaration changes. The pinned `pgsecure`, `palone` and `pgq` expected files and `samples/terraform-pubsub-secure/generated.infra` take the notes. `import --check` and `drift` are clean on the four secure samples, as before.
- `avail`, `cuts`, `paths`, `verify` and `compromise` on the 1,056 models under `samples/` and `prototype/` (5,280 runs): 5 differ, all `prototype/permissions/audit/core/c1.infra`, by the two warnings.

Left open: the rest of the audit's P46 list moved to P47 with the meaning of `grant` (O1, O2, O8, the two boundary rows, the doc drift); S3c's reading of who may publish still matches a project grant by the project's id only, so a grant that names the project by number gives no sender there; S3c does not read federated members for senders.

## Marks (P52b)

<!-- derived-from ./permission-questions.md#decision-2-how-an-assumption-reaches-the-verdict -->
<!-- constrained-by ./guardrail-import.md#decision-14-guardrails-held-in-another-state -->

The import reads a state toward reachable: where the state does not decide, it writes the right and leaves out the denial. That is safe for `cannot`. For `can` it would be a false `met`. Since P52b the import says which is which.

```ts
const IamRoleOps: PermissionSet = { label: "aws_iam_role.ops", allow: [read(SqsQueueJobs), delete(DbInstanceOrders).uncertain()],
  trusts: [], account: AwsAccount111111111111, marked: true, terraform: "aws_iam_role.ops" }
const UnreadGuardrails: Guardrail = { label: "service control policies of 111111111111, not in the state",
  deny: [any("*").uncertain()], bounds: [AwsAccount111111111111], unseenIn: [AwsAccount111111111111], marked: true }
```

`can` (P52c) reads the marks. A check on an import that rests on one is `not decided` and names it ([language-reference.md](./language-reference.md#permission-sets)).

**What makes a right proven.** All of these hold, or it is marked:

- The state shows that the set has the policy or the grant, and holds its document or the content of the role.
- Each condition of the statement is read as it is. A condition on `aws:SourceVpc` or `aws:SourceVpce` that becomes a `.from` is read wider than it is, so it is marked.
- The statement covers the whole component. `s3:GetObject` on `data/public/*` does not, nor does a table's index.
- The action does the deed by itself. Each row of the action tables says so in its column `proves`, and `crates/infracle-core/src/terraform/proves.tsv` holds the page and the sentence. `rds:CreateDBSnapshot` gives an attacker the data and does not give an operator `read`. Some rows need a fact of the state: `secretsmanager:DeleteSecret` proves `delete` of a secret that has no replica.
- A `delete` stays in the account of the set. AWS KMS and Amazon SQS refuse it across accounts.

One statement that proves a right is enough, whatever the others say. A pattern is proven for `assume`, `pass`, `grant` and `revoke` only. For `read`, `write` and `delete`, the names it proves are written beside it, since some kinds of component have no action that does the deed alone.

**What a component runs as** is marked where the state does not prove that it is the one, and also where it is the one and its code may not get the rights:

- An instance, or a group with a template, whose `metadata_options` disable the endpoint that hands out the credentials.
- A role whose trust policy does not surely let in the service: it does not name it, names it under a condition, or holds a Deny.
- A machine or a node of Google Cloud whose access scopes lack `cloud-platform`. The nodes that GKE makes with its default account have such scopes. The identities of a workload pool have none.

Here the component does run as the set, so `drift` wants it in `runsAs`, marked or not. A set that the state only may give can be left out.

**What becomes a marked `deny`.** It covers at least everything the unread denial may cover, for everyone it may bind:

| What the state does not show, or the import does not read | Where the marked `deny` is |
|---|---|
| A Deny of a policy of the set with an unread condition or a `NotResource`, or one that takes a part of the actions of a deed | The set, or the `Policy` of the document |
| A policy that is attached and in no state, a boundary that is in no state | `any("*")` on the set |
| Policies that another state attaches: every IAM user, and a role whose `inline_policy` or `managed_policy_arns` the state does not hold | `UnreadAttachmentsOfUsers` and `UnreadAttachmentsOfRoles` |
| A service account whose `disabled` is not shown to be `false` | `any("*")` on the set |
| A Deny of a resource policy that is not read, and one with `NotPrincipal` | `UnreadDeniesOf<component>` |
| The policy of a Lambda function or a CodeBuild project; that of an ECR repository, its registry or a DynamoDB table when no resource holds it | `UnreadPolicies` |
| Any other resource policy that is not read: one that is not valid, one that a refresh would show, whom a key with an unknown policy or a multi-Region key lets in | `UnreadPolicyOf<component>` |
| A Google Cloud deny policy without its rules | `UnreadDeny<policy>` |
| A Deny of a trust policy | `UnreadTrusts` |
| A rule of a Google Cloud deny policy that is read in part | `UnreadDeny<policy>` |
| Which key a store is under | `UnreadKeyOf<component>` |
| Service control policies and resource control policies, deny policies above a project, principal access boundaries, VPC Service Controls | `UnreadGuardrails` |

**What settles a mark.**

- `UnreadGuardrails` goes away with `--guardrails` and the states of the organization, when they show where the account or the project lies. In AWS it also goes away when the state itself lists what is attached at every level (`aws_organizations_policies_for_target`, for both types of policy). A Google state never settles it alone, because no resource lists the deny policies of a project.
- **`override AwsAccount111111111111 { noUnseenDenials: true }`** says, for one account and what lies below it, that no denial is missing that no state shows: no service control policy, resource control policy, deny policy or perimeter above it, and no Deny in the policy of a function, a repository or a table. It settles each guardrail whose `unseenIn` names only such accounts. The import writes `unseenIn` on `UnreadGuardrails...` and `UnreadPolicies` alone. It leaves it out where it does not know the account of a component, and [where the state holds a trace](./permission-questions.md#a-trace-in-the-state) of a guardrail that it does not read or place. So the claim never settles an attached policy, a trust policy or a Deny that the state shows in part ([permission-questions.md, Decision 12](./permission-questions.md#decision-12-the-short-way-to-say-that-no-denial-is-missing)). A `can` that takes the account at its word prints which guardrails it took as denying nothing.
- `override UnreadGuardrails { deny: [] }` says the same of one guardrail: nobody is denied anything there. It is a claim of the model, as is `override UnreadAttachmentsOfUsers { deny: [] }`: no other state attaches a policy with a Deny to a user. For a role, refresh the state.
- **Do not empty the `deny` of a set itself** without reading its notes. It holds the Denies that the state shows and that are read in part, and those of a policy or a boundary that is in no state.

The state has to be a refreshed one. An attribute that is missing proves nothing.

### Drift of the marks

<!-- constrained-by #drift -->

With a `cannot` or a `can` in the model, `drift` compares the marks with those the state calls for.

- **A generated declaration as it is:** each right and each denial has the mark that the state calls for, or none. Anything else is `DriftMismatch`, with the marks in both lists.
- **A field that an `override` writes:** what the state does not prove may be left out, or written with or without its mark. What the state proves has to be there, and what it does not hold may not be.
- **`Unread...` guardrails:** one that the state calls for and the model lacks is `DriftUnmodeled`, found by its label. An `override` that settles its `deny` is no difference, nor is the `noUnseenDenials` of an account. An `unseenIn` with more accounts than the state gives is `DriftMismatch`: a claim would settle too much by it. A file without `unseenIn` is no difference for `drift`, and `import --check` asks to write it again.
- **A declaration without `marked: true`** is from a file that was generated before P52b. It is compared as it was then, without marks, and its rights and denials are still compared. One line at the end says how many there are and which command writes the file again. `import --check` fails for such a file and says that it was written before the import marked anything.
