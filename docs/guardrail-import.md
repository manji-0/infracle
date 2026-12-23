# Reading guardrails from Terraform: SCPs, RCPs, permissions boundaries, GCP deny policies (P53)

<!-- derived-from ./grant-scope.md#guardrails -->
<!-- constrained-by ./grant-scope.md#decision-12-where-a-guardrail-applies -->
<!-- constrained-by ./grant-scope.md#scope -->
<!-- constrained-by ./iam-import.md#conditions -->

Status: **implemented** on branch `guardrail-import` (not merged); where the implementation reads the memo differently is in [Implemented](#implemented). **The user took every recommended Decision (2026-12-21)**, Decisions 1 to 16, and also asked that identity-policy denies follow Decision 16's rule (see [Open questions](#open-questions)). The design stage changed nothing in `crates/`. The checks in [`prototype/permissions/guardrails/`](../prototype/permissions/guardrails/README.md) fail on the binary of `b816efc` for the reason each one states, and pass on the oracle with the declarations this memo says the import must write.

## Overview

P47 gave the language a `Guardrail`: a `deny`, an optional ceiling `allow`, `bounds` (the callers it binds), `over` (the targets it covers) and `account`. A guardrail is lifted only by `revoke(G)` by name, or by the patterns of sets whose scope covers its account. P47 also fixed a table of what the import would write for each provider resource ([What the import writes](./grant-scope.md#guardrails)). The import itself still reads no guardrail: `permissions_boundary` leaves the note "the permissions boundary … is not read; it could only remove damage", and `aws_organizations_*` and `google_iam_deny_policy` are listed as not modeled.

This memo designs that import. Reading the provider pages against P47's table showed that several rows of the table would claim protection the provider does not give:

- **SCP ceilings.** An `Allow` must be present at every level of the path, the SCPs of one level join, and `FullAWSAccess` is attached everywhere by default. One ceiling per SCP intersects SCPs that AWS joins ([Decision 2](#decision-2-scp-ceilings)).
- **Who lifts an SCP.** A delegated administrator is a member account, and a member account may leave the organization. P47's "lifted only from the management account" misses both ([Decisions 4](#decision-4-who-may-lift-an-organization-guardrail) and [5](#decision-5-what-each-organizations-action-lifts)).
- **GCP exceptions.** P47 reads an exception that is not a modeled set as nothing. A group exception may hold the attacker, so the rule binds too much ([Decision 11](#decision-11-gcp-deny-rules-principals-exceptions-and-conditions)).
- **The anonymous set under an RCP.** Binding `IdentityAnyone` also cuts the in-organization sets that reach a resource only through it ([Decision 7](#decision-7-rcps-and-the-anonymous-set)).

The house rule decides every Decision: the import never claims a protection it cannot know. A guardrail whose reach, content or completeness the state does not show is not written, and a note says why. Not writing a guardrail only adds reachable damage.

## What the providers document

The pages were read on 2026-12-21. Quotes are verbatim. A quote marked *excerpt* is a verbatim part of a longer sentence; a reading marked *inference* is this memo's own.

### AWS Organizations: SCPs and RCPs

| Rule | Source and quote |
|---|---|
| SCPs grant nothing and bind member accounts, root user included | "SCPs do not grant permissions to the IAM users and IAM roles in your organization." "An SCP restricts permissions for IAM users and roles in member accounts, including the member account's root user." ([SCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)) |
| Who SCPs leave out | "SCPs don't affect users or roles in the management account. They affect only the member accounts in your organization." "SCPs do not affect any service-linked role." "They also don't affect users or roles from accounts outside the organization." (same page) |
| An SCP does not reach outside users granted by a resource policy | "The bucket policy (a resource-based policy) grants access to users from account B outside the organization. Account A has an SCP attached. That SCP doesn't apply to those outside users in account B. The SCP applies only to users that are managed by account A in the organization." (same page) |
| An `Allow` at every level; a `Deny` at any level | "For a permission to be allowed for a specific account, there must be an explicit Allow statement at every level from the root through each OU in the direct path to the account (including the target account itself)." "For a permission to be denied for a specific account, any SCP from the root through each OU in the direct path to the account (including the target account itself) can deny that permission." ([SCP evaluation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html)) |
| `FullAWSAccess` is attached by default | "AWS Organizations attaches an AWS managed SCP named FullAWSAccess to every root, OU and account when it's created. This policy allows all services and actions." (same page) |
| SCPs of one level join | Scenario 7: "SCP_1 allows IAM and Amazon EC2, SCP_2 allows Amazon S3 and Amazon CloudWatch", with the result "effectively limiting access to only IAM, EC2, S3, and CloudWatch services" (same page). The page shows the union by example and does not state it as a rule: *inference* |
| What an SCP statement may hold | Elements table: `Action`, `NotAction`, `Resource`, `NotResource` and `Condition` each with "`Allow`, `Deny`". "The following elements aren't supported in SCPs:", followed by a list of `NotPrincipal` and `Principal`. "In statements where the `Effect` element has a value of `Allow`, you can specify only "\*" in the `Resource` element of an SCP." ([SCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html)) |
| RCPs grant nothing, bind by resource, reach outsiders | "No permissions are granted by an RCP." "RCPs impact the effective permissions of principals trying to access resources in a member account with an applicable RCP, regardless of whether the principals belong to the same organizations or not. This includes root users." "They don't affect resources from accounts outside the organization." ([RCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)) |
| Who RCPs leave out | "RCPs don't affect resources in the management account." "RCPs do not impact the effective permissions of any service-linked role." (same page) |
| RCPs cover listed services only | "RCPs apply to actions for the following AWS services:" followed by a list that includes Amazon S3 (`s3`), Amazon SQS (`sqs`), Amazon SNS (`sns`), AWS STS (`sts`), AWS KMS (`kms`), AWS Secrets Manager (`secretsmanager`), Amazon DynamoDB (`dynamodb`) and Amazon CloudWatch Logs (`logs`). It does not list Amazon RDS, Amazon EC2, AWS Lambda or IAM (same page) |
| RCP statements | "For RCPs that you create, the value must be `Deny`." "You can only specify "`*`" in the `Principal` element of an RCP. Use the `Conditions` element to restrict specific principals." "In a customer managed RCP, you can't use `"*"` as the entire `Action` value." "The following elements are not supported in RCPs:", followed by a list of `NotPrincipal` and `NotAction` ([RCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html)) |
| `RCPFullAWSAccess` | "It is automatically attached to the organization root, every OU, and every account in your organization, when you enable resource control policies (RCPs). You cannot detach this policy." ([RCP evaluation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_evaluation.html)) |
| Who may change policies | "You can only call this operation from the management account or a member account that is a delegated administrator." (each of [AttachPolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html), [DetachPolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DetachPolicy.html), [UpdatePolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_UpdatePolicy.html), [DeletePolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DeletePolicy.html), [DisablePolicyType](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DisablePolicyType.html)) |
| Detach and delete | "Every root, OU, and account must have at least one SCP attached." (DetachPolicy). "Before you perform this operation, you must first detach the policy from all organizational units (OUs), roots, and accounts." (DeletePolicy) |
| Delegation | "From the management account, create a resource-based delegation policy for your organization and add a statement that specifies which member accounts can perform actions on policies." Its supported actions include `AttachPolicy`, `DetachPolicy`, `UpdatePolicy`, `DeletePolicy` and `DisablePolicyType`. "Additionally, you must grant roles and users in the delegated administrator account the corresponding IAM permissions to the required actions." ([delegating policy management](https://docs.aws.amazon.com/organizations/latest/userguide/orgs-policy-delegate.html)) |
| Leaving the organization | "You can leave an organization as a member account only if the account is configured with the information required to operate as a standalone account." "The account that you want to leave must not be a delegated administrator account for any AWS service enabled for your organization." "You must wait until at least four days after the account was created." "The management account in an organization with all features enabled can set service control policies (SCPs) that can restrict what administrators of member accounts can do. This includes preventing them from successfully calling `LeaveOrganization` and leaving the organization." ([LeaveOrganization](https://docs.aws.amazon.com/organizations/latest/APIReference/API_LeaveOrganization.html)) |

### IAM: permissions boundaries and evaluation

| Rule | Source and quote |
|---|---|
| A boundary is a ceiling; its denies bind | "An entity's permissions boundary allows it to perform only the actions that are allowed by both its identity-based policies and its permissions boundaries." "The effective permissions are the intersection of both policy types. An explicit deny in either of these policies overrides the allow." ([boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)) |
| A boundary and resource policies | "Within the same account, resource-based policies that grant permissions to an IAM user ARN (that is not an AWS STS federated user principal session) are not limited by an implicit deny in an identity-based policy or permissions boundary." "IAM role – Resource-based policies that grant permissions to an IAM role ARN are limited by an implicit deny in a permissions boundary or session policy." "Within the same account, resource-based policies that grant permissions to an IAM role session ARN grant permissions directly to the assumed role session. Permissions granted directly to a session are not limited by an implicit deny in an identity-based policy, a permissions boundary, or session policy." (same page) |
| A wildcard principal with `aws:PrincipalArn` | "Permissions boundaries and session policies do not limit permissions granted using the `aws:PrincipalArn` condition key with a wildcard(\*) in the Principal element, unless the identity-based policies contain an explicit deny." ([evaluation, deny/allow](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)) |
| SCPs, boundary and identity policy together | "An IAM entity (user or role) can make a request that is affected by an SCP, a permissions boundary, and an identity-based policy. In this case, the request is allowed only if all three policy types allow it." (boundaries page) |
| SCP and RCP allows are required | "If the enforcement code does not find any applicable `Allow` statements in the SCPs, the enforcement code returns a final decision of **Deny**." The same sentence is given for RCPs (evaluation, deny/allow) |
| Removing a boundary, and a boundary's document | P47's sources: the boundaries page's delegation example protects a boundary with a `Deny` of `iam:DeleteUserPermissionsBoundary`, `iam:CreatePolicyVersion` and `iam:SetDefaultPolicyVersion` ([grant-scope.md](./grant-scope.md#what-the-providers-document)) |

### Google Cloud: deny policies

| Rule | Source and quote |
|---|---|
| Attachment and inheritance | "Each deny policy is attached to an organization, folder, or project." *Excerpt:* "deny policies are inherited by all lower-level resources in that project, folder, or organization." ([deny overview](https://docs.cloud.google.com/iam/docs/deny-overview)) |
| Deny before allow | "IAM always checks relevant deny policies before checking relevant allow policies." (same page) |
| Exceptions | *Excerpts:* "These principals are not denied the specified permissions even if they are listed in `deniedPrincipals`" … "or are part of a group listed in `deniedPrincipals`." The page's example excepts the group `eng-prod` from a denied group `eng`, whose members may act "even if they are also a member of the `eng` group." (same page) |
| Denial conditions | "Denial conditions have the same structure as IAM Conditions. However, they primarily recognize resource tag functions." The page then adds other attributes for deny rules that only deny `mcp.googleapis.com/tools.call`. "If the condition evaluates to `true` or cannot be evaluated, the deny rule applies and the principals are unable to use the specified permissions." (same page) |
| Principal formats | The table "Principal identifiers for deny policies" lists `principal://goog/subject/USER_EMAIL_ADDRESS`, `principal://iam.googleapis.com/projects/-/serviceAccounts/SA_EMAIL_ADDRESS`, `principalSet://cloudresourcemanager.googleapis.com/RESOURCE_TYPE/RESOURCE_NUMBER/type/ServiceAccount`, `principalSet://goog/group/GROUP_EMAIL_ADDRESS`, `principalSet://goog/public:all`, `principalSet://goog/cloudIdentityCustomerId/CLOUD_IDENTITY_CUSTOMER_ID`, and the workforce and workload pool forms. It warns: "Don't deny permissions for service agents—doing so might cause some Google Cloud services to stop working properly." ([principal identifiers](https://docs.cloud.google.com/iam/docs/principal-identifiers)) |
| Permission names | "Deny policies require the fully qualified domain name format for permissions, which is `SERVICE_FQDN/RESOURCE.VERB`. This is different from the format used in the IAM `v1` API, which is `SERVICE_ID.RESOURCE.VERB`." "The value of `SERVICE_FQDN` is typically the value of `SERVICE_ID` from the `v1` permission format, followed by `.googleapis.com`. … Exceptions are documented on this page." ([deny permissions support](https://docs.cloud.google.com/iam/docs/deny-permissions-support)) |
| Only some permissions; wildcards | "Only some permissions can be denied." Groups `SERVICE_FQDN/RESOURCE.*`, `SERVICE_FQDN/*.*` and `SERVICE_FQDN/*.VERB`: "You can only use wildcards in supported permission groups. Using wildcards in other permission names is not supported." (deny overview) |
| Who changes a deny policy | The `iam.denypolicies.update` row lists only "Deny Admin (`roles/iam.denyAdmin`)", granted at the lowest on "Organization" (P47's source, [IAM roles](https://docs.cloud.google.com/iam/docs/roles-permissions/iam)) |
| Principal access boundaries | "Principal Access Boundary policies can only block or not block access—they can't grant access." "Principal Access Boundary policies can block all permissions that are included in the policy's *enforcement version*." ([PAB policies](https://docs.cloud.google.com/iam/docs/principal-access-boundary-policies)) |

### Terraform resources

From the provider docs (`hashicorp/terraform-provider-aws` and `terraform-provider-google`, `website/docs/`):

- `aws_organizations_policy`: `content`, `name`, `type` ("Defaults to `SERVICE_CONTROL_POLICY`."; `RESOURCE_CONTROL_POLICY` among the others), `id`, `arn`.
- `aws_organizations_policy_attachment`: `policy_id`, `target_id` ("Unique identifier (ID) of the root, organizational unit, or account number that you want to attach the policy to.").
- `aws_organizations_organization` (resource and data source): `accounts` ("List of organization accounts including the master account."), `non_master_accounts`, `master_account_id`, `roots` with `policy_types`. The data source page says `accounts` and `roots` are exported only for the management account or a delegated administrator, and are empty otherwise (paraphrased).
- `aws_organizations_organizational_unit`: `parent_id` ("ID of the parent organizational unit, which may be the root"), `accounts` ("Does not return account information for child Organizational Units."). `aws_organizations_account`: `parent_id`, `id` ("AWS account ID").
- `data.aws_organizations_policies_for_target`: `target_id`, `filter`, `ids` ("List of all the policy IDs found."). That `ids` holds the policies attached to the target itself, not those inherited, is *inference* from the underlying `ListPoliciesForTarget` call; Decision 2 reads one data source per level.
- `aws_organizations_resource_policy`: `content`, the delegation policy.
- `aws_iam_role` and `aws_iam_user`: `permissions_boundary` ("ARN of the policy that is used to set the permissions boundary").
- `google_iam_deny_policy`: `parent` ("The attachment point is identified by its URL-encoded full resource name."), `name`, `rules[].deny_rule` with `denied_principals`, `exception_principals`, `denied_permissions`, `exception_permissions`, `denial_condition` (`expression`, `title`).

Not settled by a page, each marked *inference* where the memo leans on it:

- Whether the account in an Organizations policy ARN is the management account. The ARN format was read only through a summary, and no sentence says which account appears. The import does not rely on it ([Decision 3](#decision-3-which-accounts-an-attachment-binds)).
- Whether a policy can be attached directly to the management account. The attach page is silent. Under Decision 3 it does not matter: the management account is never bound.
- How a principal key reads for an anonymous request, which carries none. That an `…IfExists` operator is true when the key is absent is *inference* here: the IAM condition-operator page was not read for this memo ([Decision 6](#decision-6-conditions-on-a-guardrails-statements)).
- That the delegation policy is the only way a member account may call `AttachPolicy`, `DetachPolicy` or `UpdatePolicy`. The API pages say "the management account or a member account that is a delegated administrator", and the delegation page describes the policy; that no other route makes a member account a delegated administrator for policies is *inference* ([Decision 4](#decision-4-who-may-lift-an-organization-guardrail)).
- The full table of permissions a deny policy supports is generated from the page in the implementation ([Decision 12](#decision-12-gcp-permission-names), [Implemented](#implemented)).

## What the import writes

<!-- constrained-by ./grant-scope.md#guardrails -->
<!-- constrained-by ./grant-scope.md#adds-and-removes -->

**One rule for all of them:** a guardrail is written only when the state shows its content, the sets it binds and the targets it covers. Otherwise the import writes nothing for that part, and one note per resource names what is missing.

| Provider resource | Guardrails written | `deny`, `allow` | `bounds`, `over` | `account`, `managedFrom` | `terraform` |
|---|---|---|---|---|---|
| `aws_organizations_policy` (SCP) with an `aws_organizations_policy_attachment` | One per attachment and member account below its target, for each group of statements with one principal condition ([Decision 1](#decision-1-one-scp-guardrail-per-attachment-and-account), [6](#decision-6-conditions-on-a-guardrails-statements)) | `deny` = the `Deny` statements the import reads ([Conditions](./iam-import.md#conditions)); no `allow` | `bounds` = that account, or the sets a principal condition selects; no `over` | `account` none; `managedFrom` ([Decision 4](#decision-4-who-may-lift-an-organization-guardrail)) | the attachment |
| The SCPs of one level, when the state lists all of them | One ceiling per level and member account below it, when no SCP of the level allows everything ([Decision 2](#decision-2-scp-ceilings)) | `allow` = the union of the `Allow` statements of the level's SCPs; no `deny` | `bounds` = that account | as above | the `policies_for_target` data source |
| `aws_organizations_policy` (RCP) with an attachment | One per attachment and member account, per statement group ([Decision 7](#decision-7-rcps-and-the-anonymous-set)) | `deny` = the `Deny` statements, on the services RCPs cover | `bounds` = the sets the conditions select (`"*"` with none); `over` = that account | as above | the attachment |
| `permissions_boundary` on `aws_iam_role` or `aws_iam_user` | One per role or user ([Decision 8](#decision-8-the-permissions-boundary)) | `allow` = the document's allows, joined with what same-account resource policies give a user ([Decision 9](#decision-9-a-boundary-and-grants-that-name-a-user)); `deny` = its denies | `bounds` = that set | `account` = the set's account | the role or user |
| `iam:PermissionsBoundary` on `iam:CreateRole` or `CreateUser` | One per created set it forces ([Decision 10](#decision-10-a-boundary-forced-at-creation)) | as a boundary | `bounds` = that created set | the account | the boundary document |
| `google_iam_deny_policy` | One per rule the import can read ([Decision 11](#decision-11-gcp-deny-rules-principals-exceptions-and-conditions)) | `deny` = the denied permissions minus the exceptions, mapped by the action table ([Decision 12](#decision-12-gcp-permission-names)) | `bounds` = the denied principals minus the exceptions; `over` = the parent | `account` none; `managedFrom` = the organization above the parent ([Decision 13](#decision-13-who-may-lift-a-deny-policy)) | the deny policy |

**The organization's structure** comes from `aws_organizations_organization`, `aws_organizations_organizational_unit` and `aws_organizations_account` (resources or data sources). The root, each OU and each account become an `Account` with `partOf`: `AwsRoot<Id>`, `AwsOu<Name>`, `AwsAccount<ID>`. The management account is labelled so. On GCP, the projects, folders and organization are already `Account` declarations (P47, O2).

**Revokes** come from the action table ([Decision 5](#decision-5-what-each-organizations-action-lifts)):

| Provider action | Deeds |
|---|---|
| `organizations:DetachPolicy` | `revoke` of each SCP or RCP deny guardrail made from the attachment |
| `organizations:UpdatePolicy` | `revoke` of every guardrail made from the policy, ceilings included |
| `organizations:AttachPolicy` | `revoke` of each ceiling guardrail at a target it may attach to: the holder may attach `FullAWSAccess` |
| `organizations:DisablePolicyType` | `revoke` of every guardrail of that type below the root |
| `organizations:DeletePolicy` | nothing: an attached policy cannot be deleted |
| `organizations:LeaveOrganization` (a member account) | `revoke` of every SCP and RCP guardrail of the holder's account |
| `iam:DeleteRolePermissionsBoundary`, `PutRolePermissionsBoundary` (and the `User` pair) | `revoke` of the target's boundary guardrail (P47's row, now with something to revoke) |
| `iam:CreatePolicyVersion`, `SetDefaultPolicyVersion` on a boundary document | `revoke` of every boundary guardrail made from it (P47's row) |
| `iam.denypolicies.update`, `.delete` held on the organization | `revoke` of the deny guardrails below it |

The import writes the organizations rows only for a holder in an account of the guardrail's `managedFrom`, and `LeaveOrganization` only for a holder in the bound account.

**Language:** one field, `managedFrom: [Account]` on a `Guardrail` ([Decision 4](#decision-4-who-may-lift-an-organization-guardrail)). A pattern of set `s` matches a guardrail with `managedFrom` when one of its accounts is `within(s.account)`, or `s` has no account. The guardrail's own patterns are still scoped by its `account`. Without the field, P47's rule stands. The P47 oracle reads the field (`prototype/permissions/p47/oracle.py`); every P47 check is unchanged by it.

**Notes the import writes** (text fixed by the implementation, in the style of the existing notes):

- an attachment whose target the state does not place, or whose accounts it does not list;
- an organization whose management account the state does not name;
- an allow-list SCP whose level is not shown complete (no ceiling);
- a member account that may be a delegated administrator because the delegation policy is not in the state;
- a `Deny` with an unread condition (dropped, as in [Conditions](./iam-import.md#conditions));
- a boundary document in neither the state nor the managed-policy table;
- a deny rule with a denial condition, an exception whose members are unknown, a principal no set stands for, or a permission the supported table does not hold;
- `LeaveOrganization` read as possible though its preconditions (payment method, age of the account) are not in the state.

## Decisions

Each Decision gives its options, what each costs, and a recommendation. Every recommendation is the option that is semantically right, never the one that is quick. **A Decision that changes something the user decided earlier says so in bold at its top**: Decisions 1, 2, 3, 4, 5, 7, 9, 10, 11 and 13 change rows of P47's [What the import writes](./grant-scope.md#guardrails) table or its action table, and Decision 10 also changes P47 [Decision 8](./grant-scope.md#decision-8-principals-the-attacker-creates). Decision 14 revises the reasoning of P45 [D-not](./iam-import.md#decision-d-not-notaction-notresource-boundaries-scps). Decision 16 departs, for guardrails only, from P45's rule for reading a deny ([Reading a statement](./iam-import.md#reading-a-statement)).

### Decision 1: one SCP guardrail per attachment and account

**This changes P47's table row for SCPs: `bounds` = "the attached accounts and OUs".**

`revoke(G)` lifts `G` for every set it binds. Detaching lifts one attachment, and leaving the organization lifts every SCP for one account.

| Option | Effect | Cost |
|---|---|---|
| (a) One guardrail per SCP, `bounds` = every target it is attached to | Detaching from one OU lifts it everywhere; one account leaving lifts it for all | Fewest declarations |
| (b) One per attachment, `bounds` = the target | Detach is exact; leaving lifts the SCP for the whole OU | One per attachment |
| **(c) One per attachment and member account below the target** | Detach revokes the attachment's guardrails, leaving revokes the account's; both exact. The management account is never in `bounds` (Decision 3) | One per account below each attachment; a root attachment in a large organization writes many. Only accounts the state lists are written |

**Recommended: (c).** (a) and (b) err toward reachable, which is safe but not faithful; (c) is exact for every lifting action of Decision 5.

### Decision 2: SCP ceilings

**This changes P47's table row "ceiling = its `Allow` statements unless they are `FullAWSAccess`".**

| Option | Effect | Cost |
|---|---|---|
| (a) P47's row: a ceiling per SCP | Two SCPs at one level intersect, where AWS joins them: protection claimed that AWS does not give (`g-scp-16`'s wrong import) | none |
| (b) A ceiling per level, the union of the level's allows, read from the attachments in the state | `FullAWSAccess` is attached by default and is rarely in a state: a level that still holds it is read as narrower than it is | Per-level grouping |
| **(c) As (b), written only when the state lists every SCP of the level** (`data.aws_organizations_policies_for_target` with `filter = "SERVICE_CONTROL_POLICY"` for that target, every listed id a policy whose content the state holds or `p-FullAWSAccess`) | No ceiling is claimed without proof. A level with an SCP that allows `"*"` on `"*"` writes none | A ceiling only for states that carry the data sources. A note names each allow-list level left out |
| (d) Never read ceilings | Safe, but discards allow lists the state proves | none |

**Recommended: (c).** Denies need no such proof: a `Deny` holds whatever else the level holds. A ceiling's `Allow` with a condition the import does not read is kept without it, which widens the ceiling: toward reachable. `NotAction` is matched as in [D-not](./iam-import.md#decision-d-not-notaction-notresource-boundaries-scps).

### Decision 3: which accounts an attachment binds

**This changes P47's SCP row, whose `bounds` named the attached OUs and so, through `partOf`, every account below them, the management account included.**

| Option | Effect | Cost |
|---|---|---|
| **(a) An account is bound when the state shows it below the target (`parent_id` chains, an OU's `accounts`, the organization's `accounts` for the root) and the state names the management account (`master_account_id`), which is never bound** | Nothing is bound on a guess. A workload state without the organization reads no SCP, with a note | Needs the organization in the state, or Decision 14's second input |
| (b) Take the management account from the account field of the policy's ARN | Works without the organization resource | No page says which account that field holds |
| (c) Bind an account named directly as `target_id` even when the management account is unknown | Covers a common layout | If that account is the management account, the SCP does nothing: protection claimed that AWS does not give |

**Recommended: (a).** Service-linked roles are left out by the same page; the import writes no set for them today (`aws_iam_service_linked_role` is not read), so `bounds` by account stays exact. If a later stage writes them, `bounds` must leave them out.

### Decision 4: who may lift an organization guardrail

**This changes P47's table, `account: none: lifted only from the management account`, and Decision 3's (a) "lifted only by a named `revoke`, or by patterns in its own account". It adds a field to the language.**

The management account and every delegated administrator may detach, update and attach policies. An SCP guardrail cannot take the management account as its `account`: its own patterns (a `Deny` of `"*"`) would then match only the management account's declarations.

| Option | Effect | Cost |
|---|---|---|
| (a) P47: `account` none, and `revoke` written by name on the holders of the actions | A set granted `any("*")` in the management account or a delegated account cannot lift the SCP, though AWS lets it: a missed escalation | none |
| **(b) A field `managedFrom: [Account]`: the management account and the delegated accounts. Patterns of sets in those accounts reach the guardrail. Without the delegation policy in the state, every member account may be delegated, and is listed** | A grant into an administering account reaches the guardrail, as in AWS. A state without the delegation policy reads SCPs as liftable by any member account whose sets hold the actions, with a note | A field, and in the encoding a guardrail's reach tested against a list. The oracle has it |
| (c) `account` as a list | Same answers | Overloads `account`, whose single value also scopes the guardrail's own patterns |

**Recommended: (b).** That the delegation policy is the only way a member account administers policies is *inference* from the pages ([What the providers document](#what-the-providers-document)); `g-scp-08`, `12` and `13` rest on it. The delegation policy is read for its principals (account roots) and its `organizations:PolicyType` condition; an account that it allows any lifting action of Decision 5 joins `managedFrom`. A condition the import does not read is dropped from the allow, toward reachable.

### Decision 5: what each organizations action lifts

**This changes P47's action-table row "`organizations:UpdatePolicy`, `DetachPolicy`, `DeletePolicy` → `revoke` of the SCP `Guardrail`; only a set in the management account".**

| Option | Effect | Cost |
|---|---|---|
| (a) P47's row | `DeletePolicy` alone reads as a lift, though AWS refuses to delete an attached policy; `AttachPolicy`, `DisablePolicyType` and `LeaveOrganization` lift nothing, though each can | none |
| **(b) The rows in [What the import writes](#what-the-import-writes)** | Each action lifts what its page says. `DetachPolicy` lifts the attachment's denies but no ceiling: removing one SCP of a level only narrows the union, and the last one cannot be detached. `AttachPolicy` lifts ceilings by attaching `FullAWSAccess`. `LeaveOrganization` lifts the account's guardrails | Rows matched against each guardrail's policy, attachment and level |

**Recommended: (b).** `LeaveOrganization`'s preconditions are not in the state: a payment method, four days since creation, and not being a delegated administrator "for any AWS service enabled for your organization". The last is about services, not the policy-delegation policy, so the state never rules it out. Leaving is read as possible, with a note. A guardrail's `Deny` writes `revoke(G)` only when its denied actions cover every route that lifts `G` for the sets it binds ([Decision 16](#decision-16-which-deeds-a-guardrails-deny-covers)): `LeaveOrganization` from the bound account, and `DetachPolicy`, `UpdatePolicy` and `DisablePolicyType` (and `AttachPolicy` for a ceiling) from an account of `G`'s `managedFrom`. So an SCP that denies `LeaveOrganization` alone denies the revoke only when the bound account is outside `managedFrom`, which needs the delegation policy in the state, not naming that account (`g-scp-10b`); otherwise the administering actions must be denied too (`g-scp-10`). **Corrected 2026-12-21 (the user):** the first version read a `Deny` of leaving as denying the revoke whatever else lifts the SCP, which claimed protection AWS does not give when the bound account may be a delegated administrator.

### Decision 6: conditions on a guardrail's statements

SCP and RCP denies carry conditions far more often than identity policies: the break-glass exception (`aws:PrincipalArn`), the data perimeter (`aws:PrincipalOrgID`), regions.

| Option | Effect | Cost |
|---|---|---|
| (a) As [Conditions](./iam-import.md#conditions): a `Deny` with an unread condition is dropped | Never claims too much. Drops nearly every RCP and every SCP with an exception | none |
| **(b) Read the principal keys into `bounds`; drop the rest as (a)** | `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalOrgID` and `aws:PrincipalIsAWSService` with the string, ARN and boolean operators, `IfExists` included, select which sets the statement binds; each group of statements with one such condition becomes its own guardrail | A guardrail per condition group |

**Recommended: (b).** Each key is known for the sets the import writes:

- An in-state role or user has its ARN and account. A created set's ARN is the pattern its `Create…` statement allows. It is left out of a `Deny` whose exception that pattern could match (`g-scp-12`), toward reachable.
- `aws:PrincipalOrgID`: a set is in the organization when its account is in the organization's `accounts`. With no `accounts` in the state, an outside account's membership is unknown, and the statement binds no outside set.
- The anonymous set has none of the keys. Under an `IfExists` operator the condition holds and the statement binds it (*inference*, see [What the providers document](#what-the-providers-document); `g-rcp-01`'s flip rests on it). Under the same operator without `IfExists`, the pages read for this memo do not settle the result, so the statement does not bind it.
- `aws:PrincipalIsAWSService` is false for every set the import writes.

Other keys (`aws:RequestedRegion`, `aws:SourceVpce`, tags) are read as [Conditions](./iam-import.md#conditions) reads them for identity denies, or the statement is dropped (`g-scp-11`).

### Decision 7: RCPs and the anonymous set

**This changes P47's [Outsiders](./grant-scope.md#outsiders-and-anonymous-callers) reading, where a `"*"` grant of a resource policy is written on `IdentityAnyone` alone.**

An RCP binds by target (`over` = the account), on the services it covers, for callers its conditions select. The common RCP denies callers outside the organization. That binds `IdentityAnyone`. But an in-organization set reaches a queue open to `"*"` today only by holding `IdentityAnyone`, which is now denied, while AWS evaluates its request as its own and lets it through.

| Option | Effect | Cost |
|---|---|---|
| (a) Bind `IdentityAnyone` and change nothing else | `cannot(IamRoleAtk, "write", SqsQueueJobs)` reads `met` where AWS allows the write (`g-rcp-01`'s wrong import) | none |
| **(b) When a guardrail binds an `anyone` set and leaves some set `X` out, the import also writes the `anyone` set's allow on `X`** | `X`'s request through the `"*"` grant is then `X`'s own, bound by `X`'s guardrails, as in AWS. A model with no such guardrail is unchanged | More statements in states with an RCP or a deny policy that excepts a set |
| (c) An `anyone` set per organization, held by every attacker who holds a set in it | Same answers for RCPs | A new kind of start set; GCP exceptions need it per exception |

**Recommended: (b).** The same rule covers a GCP deny rule on `principalSet://goog/public:all` that excepts a modeled set. An RCP statement on a service outside the list gives nothing, with a note. An RCP never has a ceiling, since its only `Allow` is `RCPFullAWSAccess`.

### Decision 8: the permissions boundary

| Option | Effect | Cost |
|---|---|---|
| **(a) One guardrail per role or user: ceiling = the document's allows, deny = its denies, `account` = the set's account, written only when the document is an `aws_iam_policy` of the state or in the managed-policy table** | P47's row, with the house rule for an unknown document | none beyond P47's shape |
| (b) A boundary as `deny` statements on the set | The complement of the ceiling over the generated declarations | A grant would lift it (P45 D-not's own objection), and created sets miss it |

**Recommended: (a).** An `Allow` with an unread condition is kept without it (a wider ceiling); a `Deny` with one is dropped, as for identity policies. An `Allow` of `"*"` on `"*"` writes no ceiling. `iam:DeleteRolePermissionsBoundary` on the set revokes it (`g-pb-03`).

### Decision 9: a boundary and grants that name a user

**This changes P47's note "for a user named directly by a same-account resource policy, the import writes the boundary without its ceiling and leaves a note".**

| Option | Effect | Cost |
|---|---|---|
| (a) P47: no ceiling for such a user | Toward reachable: the user's identity allows past the boundary count (`g-pb-04`'s delete would read `unmet`) | none |
| **(b) The ceiling also holds every deed a same-account resource policy or trust policy gives that user's ARN** | AWS's rule exactly: the resource policy's grant passes the boundary's implicit deny, the identity allow does not, and the boundary's explicit denies bind both | The user's guardrail lists those deeds |

**Recommended: (b).** The same holds for a role session ARN; since P50c the import writes it for a policy that names a session, whose name the one who assumes the role chooses. A grant to `"*"` with an `aws:PrincipalArn` condition is written on `IdentityAnyone` (the condition is not read) and so is never limited by a boundary, as the evaluation page says.

### Decision 10: a boundary forced at creation

**This changes P47 [Decision 8](./grant-scope.md#decision-8-principals-the-attacker-creates) ("one created set per account and kind") and its note "the condition on `iam:PermissionsBoundary` … is not read".**

| Option | Effect | Cost |
|---|---|---|
| (a) P47: one created set, no boundary | Toward reachable | none |
| (b) Bind the shared created set with the boundary | A second creator with no condition would be bound too: protection claimed that AWS does not give | none |
| **(c) One created set per account, kind and forced boundary. A `Create…` with `iam:PermissionsBoundary` under `StringEquals` or `ArnEquals` naming a document the import can read creates the set for that boundary, bounded by a guardrail from it** | Each creator's roles carry what its policy forces (`g-pb-06`) | One more created set per forced boundary |

**Recommended: (c).** A value the import cannot read keeps the unbounded created set and the note. `iam:DeleteRolePermissionsBoundary` or `PutRolePermissionsBoundary` on the created ARN pattern revokes that guardrail.

### Decision 11: GCP deny rules: principals, exceptions and conditions

**This changes P47's table: "An exception principal that is a modeled set is left out; other exceptions are not read, with a note".**

| Option | Effect | Cost |
|---|---|---|
| (a) P47: unread exceptions ignored | A group exception that holds the attacker is read as binding it: protection claimed that Google does not give (`g-gd-04`'s wrong import) | none |
| **(b) A rule binds no set an exception might hold. A modeled set named as an exception leaves `bounds`; an exception whose members are unknown (a group, a Cloud Identity customer, a pool's set) drops the rule; a denial condition drops the rule** | Never claims a denial the state cannot show | Rules with group exceptions or tag conditions are not modeled, with a note |

Since P50e a rule with exceptions leaves `allUsers` unbound where somebody may set the policy of what it denies, and a deny of a folder or an organization closes nothing in a project the state does not prove to lie in it ([data-policies.md](./data-policies.md#implemented-p50e)).

**Recommended: (b).** Denied principals map through the member reader the allow side uses:

- `principal://goog/subject/E` is the identity set of `user:E`; `principal://iam.googleapis.com/projects/-/serviceAccounts/E` is that service account;
- `principalSet://goog/group/G` binds only the group's own identity set, since its members are unknown;
- `principalSet://goog/public:all` is `"*"`;
- `principalSet://cloudresourcemanager.googleapis.com/projects/N/type/ServiceAccount` binds every service account of the project numbered `N`, the created set included (folder and organization forms: the projects within);
- pool forms bind the federated identity sets P46 writes for the same string;
- `cloudIdentityCustomerId` binds nothing, since the state does not map a customer to a domain.

A tag condition "that cannot be evaluated" makes Google apply the rule, but the import does not know the tag values, so it cannot say which requests the rule covers.

### Decision 12: GCP permission names

| Option | Effect | Cost |
|---|---|---|
| (a) Strip `.googleapis.com` and replace `/` with `.` | Right for most names | Wrong for the exceptions the page documents, and a denial of a permission deny policies do not support would be claimed |
| **(b) A generated table of the supported permissions, v2 name to v1 name, with the page's exceptions, as P48 generates role data; wildcard groups expanded over its rows; anything not in it denies nothing, with a note** | Exact against the page | A table to generate and date |

**Recommended: (b).** `exception_permissions` are removed before the action table maps the rest.

### Decision 13: who may lift a deny policy

**This changes P47's table, `account: none` for `google_iam_deny_policy`.**

| Option | Effect | Cost |
|---|---|---|
| (a) P47: no account, revoke by name only | A member who may change the organization's allow policy can grant itself `roles/iam.denyAdmin`, but its granted `any("*")` never reaches the guardrail (`g-gd-09`'s wrong import) | none |
| **(b) `managedFrom` = the organization above the parent; nothing when the state does not show it, with a note** | Only a grant on the organization reaches it, since the role is granted at the lowest on an organization. A project or folder grant does not (`g-gd-08`) | Uses Decision 4's field |

**Recommended: (b).** Holders of `iam.denypolicies.update` or `.delete` on the organization also get `revoke` by name.

### Decision 14: guardrails held in another state

**This revises P45 [D-not](./iam-import.md#decision-d-not-notaction-notresource-boundaries-scps)'s reasoning ("a state that holds both the organization and the workload is rare"), which P47 already set aside.**

SCPs and deny policies usually live in the organization's state, not the workload's.

| Option | Effect | Cost |
|---|---|---|
| (a) Read guardrails only from the state being imported | Faithful for that state, but SCPs rarely apply to anything | none |
| **(b) `import terraform STATE --guardrails ORG_STATE…`: the extra states are read only for organization structure, SCPs, RCPs, the delegation policy, deny policies and the GCP hierarchy; `drift` takes them the same way** | The two states meet in one model, each guardrail with its own address | A CLI option and a merge of two readings |
| (c) Hand-written guardrails in the intent file (P20's layout) | Possible today | Drift cannot check them |

**Recommended: (b).** (c) stays possible.

**Extended in the implementation (the coordinator's ruling, 2026-12-21):** the extra states are also read for their IAM, with the import's rules: AWS roles, users, groups and their policies and trusts; GCP service accounts and the IAM of service accounts, projects, folders and the organization. Reading the guardrails without the IAM that may lift them would claim protection the provider does not give: a role of the management account that a workload role may assume, or a `roles/iam.denyAdmin` granted to a workload principal on the organization, lifts the guardrail (Decisions 5, 13). The IAM of a resource (a bucket's, a topic's) is still not read, since its resource is not, and a warning names it. A resource at an address the imported state has is read inside the module `guardrails_<n>`, and an AWS principal named as one of the imported state's of its type is read with `.guardrails_<n>` after its name in the references to it, since an inline policy finds its role by name; both with a warning.

### Decision 15: drift of guardrails

| Option | Effect | Cost |
|---|---|---|
| **(a) Compare each `Guardrail` by `terraform` address and label: `deny`, `allow`, `bounds`, `over`, `managedFrom`, as statements are compared for sets. A guardrail gone from the state is `DriftMissing`; a resource the import would write a guardrail for that no declaration names is `DriftUnmodeled`. Compared only for a model with a `cannot`, as today** | An edited SCP, a removed attachment or a changed boundary is reported. An SCP's or RCP's guardrails carry the attachment's address, so the finding names the attachment, and the label names the policy | Copies of one attachment share its address and differ by label, as P41's zone copies do |
| (b) Compare only that the guardrail exists | Misses a changed policy | none |

**Recommended: (a).** A resource for which the import writes no guardrail (unknown accounts, a dropped rule) is not `DriftUnmodeled`; its note says why.

### Decision 16: which deeds a guardrail's deny covers

**This departs from P45's [Reading a statement](./iam-import.md#reading-a-statement), step 1, for guardrails.** Today a statement covers `(d, X)` when some row of the action table that gives `d` matches its actions. For an allow that errs toward reachable; for a deny it claims too much: a `Deny` of `cloudsql.googleapis.com/instances.import` would deny `write` on the instance, though `cloudsql.users.update` still gives it.

| Option | Effect | Cost |
|---|---|---|
| (a) P45's rule for every deny | A guardrail denies a deed while another action still gives it (`g-gd-07`'s wrong import) | none |
| **(b) A guardrail's `Deny` writes `d(X)` only when it covers every row that gives `d` on `X`'s kind; a ceiling keeps `d(X)` when it allows any such row** | Never claims a denial the provider does not make | Rows grouped by deed and kind |

**Recommended: (b).** The same fault exists in P45's reading of identity-policy denies (app's `Deny` of `sqs:SendMessage` denies `write` on the queue). Changing that is outside this stage; it is listed under [Open questions](#open-questions) for the user.

**Which rows give `d` on `X` (taken 2026-12-21, the user).** The rows are those whose action can act on `X`'s resource type. For an `aws_db_instance`, `rds:DeleteDBCluster` and `rds:ModifyDBCluster` are left out: both take a cluster, "DBClusterIdentifier The DB cluster identifier for the DB cluster to be deleted", "Constraints: Must match an existing DBClusterIdentifier" ([DeleteDBCluster](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBCluster.html)), and "The DB cluster identifier for the cluster being modified" ([ModifyDBCluster](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html)), read 2026-12-21. An `aws_rds_cluster` keeps every Database row, since its declaration is a role whose parts are the instances; a cache keeps every Cache row. Both lean toward reachable. Since P48 the same rule applies to an Allow ([managed-templates.md](./managed-templates.md), Decision 10: "A row whose resource types do not include the declaration's kind gives nothing on it"), and `rds-data:ExecuteStatement` joins the two cluster rows.

## Fixes written against these decisions

<!-- derived-from #decisions -->

| Part | Fix | Probes that flip (`unmet` → `met`) | Controls that stay `unmet` |
|---|---|---|---|
| SCP denies | Decisions 1, 3 | `g-scp-01` (account), `02` (OU), `03` (root) | `g-scp-04` (another OU), `05` (no organization in the state), `06` (the management account) |
| Who lifts | Decisions 4, 5, 16 | `g-scp-08` (the delegation policy names another account), `10b` (the SCP denies leaving, and the delegation policy leaves atk's account out of `managedFrom`) | `g-scp-07` (no delegation policy: atk may detach), `09` (atk may leave), `10` (the SCP denies leaving, but with no delegation policy detaching is still a route) |
| Conditions | Decision 6 | `g-scp-12` (atk, under a `aws:PrincipalArn` exception for admin) | `g-scp-11` (region condition), `g-scp-12` (admin, excepted) |
| Created sets | P47 Guardrails, Decision 4 | `g-scp-13` | |
| Ceilings | Decision 2 | `g-scp-15` | `g-scp-14` (no proof of the level), `16` (two SCPs join) |
| RCPs | Decisions 6, 7 | `g-rcp-01` (the anonymous caller) | `g-rcp-01` (atk, in the organization) |
| Boundaries | Decisions 8, 9, 10 | `g-pb-01`, `05` (a deny in the boundary), `04` (the user's delete), `06` (forced at creation), `g-aws-67` (the audit's case `67-boundary-blocks`) | `g-pb-02` (unknown document), `03` (may delete its boundary), `04` (the user's write through the queue policy) |
| Deny policies | Decisions 11, 12, 13 | `g-gd-01`, `02`, `08` (a project IAM admin cannot lift it) | `g-gd-03` (tag condition), `04` (group exception), `05` (another project), `06` (another permission), `07` (a denied permission whose deed another still gives, Decision 16), `09` (an organization administrator lifts it) |
| Drift | Decision 15 | the edited SCP is named | the unchanged state names nothing |

## Pinned outputs

<!-- derived-from #fixes-written-against-these-decisions -->

No tracked model or state holds a guardrail today. Every state under `samples/` and `prototype/` that has a `permissions_boundary` attribute (`aws-iam-escalation`, `aws-serverless`, `aws-eks`, `qsecure`, `loki-aws`) has it `null`, and none has an `aws_organizations_*` resource or a `google_iam_deny_policy`. So every existing import, `compromise`, `verify` and `drift` output stays byte for byte; the implementation confirms it over all of them. `managedFrom` is new and no model uses it.

Two pinned expectations do change:

- `prototype/permissions/audit/t_aws.py`, case `67-boundary-blocks`: the audit's real verdict is `met`, and today's import reads `unmet` ("boundary allows only sqs: pessimistic by design"). After this stage the import agrees with the audit. `checks.py` asserts it as `g-aws-67`.
- `crates/infracle-cli/tests/terraform_iam.rs`, `a_permissions_boundary_is_not_read_and_leaves_a_note`: its boundary document is not in the state, so the role still gets a note, with the new text of [Decision 8](#decision-8-the-permissions-boundary). The test is renamed and its assertion follows.

The expected declarations for each probe are in `prototype/permissions/guardrails/expected/`, derived by hand from this memo; their verdicts are computed by the P47 oracle.

## Checks

<!-- derived-from #fixes-written-against-these-decisions -->

Written before the implementation, in [`prototype/permissions/guardrails/`](../prototype/permissions/guardrails/README.md):

- **`checks.py`** builds 34 cases with the audit labs, imports each with the binary, appends the `cannot` lines and runs `verify`.
  - **Default:** asserts the verdicts after this stage: 17 flips, 20 controls and the drift check.
  - **`--today`:** asserts the verdicts of the binary before it, which checks the script. Every state imports without an error on `b816efc`, so each flip fails for the stated reason (no guardrail read), not because the import fails.
  - **`--selfcheck`:** lays `expected/<case>.infra` over the binary's import and computes the verdicts with `../p47/load.py`. Each `expected/<case>.wrong.infra` is a rejected option (a P47 row, or a quick reading); it must change the control it names. That gives the controls teeth, since today's binary passes them by reading no guardrail at all.
- **The P47 oracle** gains `managedFrom` and nothing else; `run_core.sh --oracle`, `run_p45.sh --selfcheck` and `oracle.py` (`diffs 0` against the binary on 300 models, seed 4242) are unchanged.

## Left out

- **Organization policy constraints (GCP).** The `iam.managed.*` constraints restrict creating keys and service accounts, and which members allow policies may name ("This constraint, when enforced, blocks service account key creation." [constraints](https://docs.cloud.google.com/organization-policy/reference/org-policy-constraints)). Two of them block actions the action table reads (`iam.serviceAccountKeys.create`, `iam.serviceAccounts.create`). Leaving them out errs toward reachable. They are a later stage, because the page read for this memo gave the legacy constraint IDs only through a summary, and whether they are retroactive is not stated.
- **Principal access boundary policies (GCP).** They block access outside a set of resources for the principals of a set, and can only block. Leaving them out errs toward reachable. They need the enforcement version's permission list, which was not read.
- **Other AWS policy types** (`DECLARATIVE_POLICY_EC2`, `TAG_POLICY`, `BACKUP_POLICY` and the rest): they do not act on IAM permissions, so they are listed as not modeled, as today.
- **Session policies** and role session principals, as in P47.

## Open questions

- Whether a policy ARN's account field is the management account. If a page says so, Decision 3 could read the management account without the organization resource.
- How `aws:PrincipalOrgID` reads for an anonymous request under an operator without `IfExists` (Decision 6).
- ~~The supported deny permissions for the `iam`, `pubsub`, `cloudresourcemanager` and `run` rows the action table uses (Decision 12).~~ **Generated in the implementation** ([Implemented](#implemented)): every permission of the GCP action table is supported.
- Whether a member account can administer policies by any route other than the delegation policy (Decision 4).
- ~~Whether `--selfcheck`'s wrong files should redeclare every declaration the wrong option touches.~~ **Ruled (2026-12-21): yes**, done.
- ~~Whether `--guardrails` should also read the IAM of the extra states.~~ **Ruled (2026-12-21): yes**, done ([Decision 14](#decision-14-guardrails-held-in-another-state)).
- ~~**Raised by the implementation:** an AWS principal read as creating sets in every account the state names.~~ **Fixed (the coordinator, 2026-12-21)**; see [Implemented](#implemented).
- ~~Whether an identity-policy `Deny` should also follow Decision 16's rule.~~ **Decided (the user, 2026-12-21): yes.** An identity-policy or resource-policy `Deny` also writes `d(X)` only when it covers every row that gives `d` on `X`'s kind. This changes P45's [Reading a statement](./iam-import.md#reading-a-statement), step 1, for denies, and is implemented in this stage; every verdict it changes is classified.
- **Rechecked on 2026-12-21, before the implementation:**
  - `data.aws_organizations_policies_for_target` calls `ListPoliciesForTarget` (provider source, `internal/service/organizations/policies_for_target_data_source.go`), which "Lists the policies that are directly attached to the specified target root, organizational unit (OU), or account" and "doesn't include policies that apply to the account because of inheritance from its location in an OU hierarchy" ([ListPoliciesForTarget](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListPoliciesForTarget.html)). Decision 2's per-level proof reads it per level, as written.
  - The policy ARN's account field: still not stated on any page. The `PolicySummary` `Arn` pattern has a 12-digit account, and the `ListPoliciesForTarget` example shows `111111111111` for a policy attached to `444444444444`; that is only suggestive, so Decision 3 keeps not relying on it.
  - The management account: "SCPs affect only ***member*** accounts in the organization. They have no effect on users or roles in the management account." ([SCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)). Whether one can be attached there is not stated, and does not matter: Decision 3 binds it never.
  - Two allow SCPs at one level: still shown only by Scenario 7 ("effectively limiting access to only IAM, EC2, S3, and CloudWatch services"), not stated as a rule. Joining them is the reading that claims less protection, so Decision 2 stays.
  - Member-account administration: "you can delegate policy management for Organizations to specified member accounts to perform policy actions that are by default available only to the management account" ([delegation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_delegate_policies.html)); `AttachPolicy`: "You can only call this operation from the management account or a member account that is a delegated administrator." This supports Decision 4.
  - `...IfExists` with a missing key: "If the key is not present, evaluate the condition element as true." ([condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)), as `g-rcp-01` assumes.
- The quotes were first read through a fetching agent. **Rechecked in the implementation (2026-12-20 UTC):** every quote was searched in downloaded copies of the pages; 71 of 79 were verbatim, and the eight that were not are corrected above (the boundaries page's user-ARN sentence names "an identity-based policy or permissions boundary"; the deny overview says denial conditions "primarily recognize" tag functions; three excerpts are now quoted whole; the two lists of unsupported elements are lists on the page; the provider says "Defaults to"). The organization policy constraints page moved; the link follows it.

## Implemented

<!-- derived-from #decisions -->

The implementation is on branch `guardrail-import`. Each item is a place where the memo was silent or wrong, how the implementation reads it, and why.

- **Supported deny permissions (Decision 12).** `scripts/gen-gcp-deny-permissions.py` generates `crates/infracle-core/src/terraform/gcp_deny_permissions.tsv` from the [deny permissions page](https://docs.cloud.google.com/iam/docs/deny-permissions-support) (fetched 2026-12-20 UTC; the header names the source and the date). The page gives a v1 name of its own in a per-row note ("In the IAM v1 API, this permission is named …") for 73 rows, among them every `cloudresourcemanager.googleapis.com` row (`resourcemanager.…`); every other row follows the page's rule (the FQDN without `.googleapis.com`). The page states no v1 name for a wildcard group; the 15 groups in services with renamed rows take the service id their rows share, which is derived, and the header says so. Every permission of the GCP action table is supported. `iam.googleapis.com/denypolicies.update` and `.delete` are not on the page: no deny rule can deny them, which blocks nothing, since the import reads them only as the allow side's `revoke` (Decision 13).
- **Identity denies (Decision 16, Open questions).** The `Deny` statements of one document are read together: each row that gives `d` on `X` must be covered by some statement of the document. A document is removed whole, so its statements stand or fall together; reading each statement alone would drop a deny split over several statements, which claims less protection than AWS gives but not more. A statement with conditions joins the unconditioned statements under its own conditions. Statements of two documents are read apart, since removing one lifts its part. The memo says "a `Deny`"; this reading is the one that matches how a document is evaluated and revoked.
- **A document whose `Deny` now denies nothing stays a `Policy`.** Whether a document is a `Policy` still depends on whether it holds a `Deny` the import reads (an unread condition or `NotResource` drops it), not on what that `Deny` covers. Its `deny` is then empty. The verdicts are the same either way; keeping the declaration keeps names and `drift` keys stable when a statement is added.
- **Resource-policy denies** were not read for permission sets, so Decision 16 changed nothing there. Since P50 each is a guardrail of its own ([data-policies.md, Decision 4](./data-policies.md#decision-4-what-a-resource-policy-gives)). The rewrites of a queue's or a topic's policy are now `grant`, so a Deny of `sqs:SendMessage` alone covers `write` again.
- **Ceilings list only the deeds some row gives.** A ceiling is read with the allow reader, so it holds `d(X)` only when some row gives `d` on `X`. The hand-written `expected/` files of `g-pb-01`, `g-pb-04`, `g-scp-15` and `g-scp-16` also list `read(InstanceApp)`, which no AWS row gives; no verdict depends on it, and the files are left as written.

- **`deny: []` is not written.** The `expected/` files write an empty `deny` on a ceiling-only guardrail; the import leaves the field out, as it does for sets. The two read the same.
- **A deny rule that denies nothing under its parent writes no guardrail** (`g-gd-05`, the rule of another project). `expected/g-gd-05.infra` writes one, inert through `over`; the verdicts are the same, and a guardrail that binds no deed would only be noise in `drift`.
- **An account named directly as `target_id`** binds itself, when the management account is known and it is not that account. Decision 3 speaks of roots and OUs; an account target is the one-account case of the same rule.
- **Three data sources are read** (`aws_organizations_organization`, `aws_organizations_organizational_unit`, `aws_organizations_policies_for_target`), since a workload state often reads its organization rather than managing it. `infracle-cli`'s state reader keeps those three data sources and drops every other.
- **An unknown ARN lifts on the allow side, not on the deny side (Decision 5).** When the state does not give a policy's or a target's ARN, an Allow of the action counts as covering it and a Deny counts only when its `Resource` is `"*"`, so that both lean toward reachable. Likewise a delegation policy whose `organizations:PolicyType` condition is under another operator than `StringEquals` or `StringLike` is read as delegating every type.
- **`managedFrom` with no delegation policy in the state** is every member account the organization lists, or, when it lists none, every account the state names plus the bound one, with a note (Decision 4): which accounts are delegated is not known, so every one may be.
- **Who holds `iam.denypolicies.delete` (Decision 13).** The import treats a custom role holding `iam.denypolicies.update` or `.delete`, or a custom role it cannot read, like `roles/iam.denyAdmin`; `grant-scope.md`'s row for `denyAdmin` is the only predefined role read as holding them.
- **The label is part of a guardrail's identity.** `drift` keys a guardrail by `terraform` address and label (Decision 15), so the declaration's identity carries both. An account is compared by its label, so the management account's `(management)` suffix does not differ between model and state. A guardrail's `account` is not compared: its patterns' scope is the set's account, compared at the set.
- **`--guardrails` reads the IAM of the extra states too** ([Decision 14](#decision-14-guardrails-held-in-another-state), as extended): the first implementation read only the types Decision 14 lists, which left out who may lift the guardrails. `checks.py` gained `g-org-01` and `g-gdorg-01` (flips: the guardrails of another state bind) and `g-org-02` and `g-gdorg-02` (controls: a management role atk may assume, and a deny administrator granted to atk on the organization, lift them), each control with a wrong file that reads no IAM. A binary without `--guardrails` imports the workload's state alone. The names `module.guardrails_<n>.…` and `<name>.guardrails_<n>` are not Terraform's and follow the order of the states on the command line, so `drift` must be given the states in the order `import` was.
- **Without a `cannot`,** a guardrail's fields are not compared, but one gone from the state is `DriftMissing` and one no declaration names is `DriftUnmodeled`, as P45's [D-existing](./iam-import.md#decision-d-existing-existing-output-and-when-drift-compares) does for sets; that is the "as today" of Decision 15.
- **`--selfcheck` first gave 3 failures on the implementation** (`g-pb-03`, `g-pb-06`, `g-rcp-01`): those wrong files redeclared only the guardrail and left to the import the sets the rejected option also changes. By the coordinator's ruling, each now encodes the whole rejected option ([README](../prototype/permissions/guardrails/README.md)); `--selfcheck` gives failures 0 on both binaries.
- **An AWS principal creates roles and users only in its own account** (a fix to P47's created principals, by the coordinator's ruling). `iam:CreateRole` and `iam:CreateUser` act on the caller's account, so a set gets `assume`, `pass` and `grant` of `IamRoleCreated<A>` and `IamUserCreated<A>`, and stands in their `createdBy` and `trusts`, only for its own account `A`. Before, an IAM allow on `"*"` reached the created sets of every account the state names, which showed once `--guardrails` brought a management-account principal in. GCP is unchanged: a service account is created in every project the grant reaches. A principal whose ARN names no account still creates in every account of the state, which errs toward reachable. In `g-org-02`, `cannot(IamRoleAdmin, "delete", DbInstanceOrders)` loses the chain through `IamRoleCreated999999999999` but stays `unmet`: the break-glass admin may pass `IamRoleAtk`, which may assume the management role and revoke the SCP. That route is real (atk is trusted by EC2), so the verdict is right.
