# What a grant gives, guardrails, and the scope of a set (P47)

<!-- derived-from ./audit-permissions-2026-12.md#decisions-taken-2026-12-20 -->
<!-- constrained-by ./permissions.md#escalation -->
<!-- constrained-by ./iam-import.md#design -->
<!-- constrained-by ./compromise.md#reading-aws-permissions -->
<!-- constrained-by ./compromise.md#reading-gcp-permissions -->

Status: implemented (2026-12-20), with every Decision as taken. [Implemented](#implemented) lists where the implementation reads this memo differently or fills a gap it leaves. The checks in [`prototype/permissions/p47/`](../prototype/permissions/p47/README.md) were written before the implementation, failed on the binary before it, and pass on it.

**Why this is a separate memo.** [permissions.md](./permissions.md) and [iam-import.md](./iam-import.md) describe what the binary does. With P47 implemented, the sections that changed are rewritten in place: [Escalation](./permissions.md#escalation), [Evaluation of one request](./permissions.md#evaluation-of-one-request), the encoding, the [action table](./iam-import.md#the-action-table) and [Conditions](./iam-import.md#conditions). The doc drift the audit lists is fixed in that same change (`permissions.md:9` and `:165`, and `iam-import.md:10`). This memo then gains a `supersedes` line in those sections and becomes the record of the Decisions.

## The problem

The audit ([Decisions taken](./audit-permissions-2026-12.md#decisions-taken-2026-12-20)) found three faults in how P44 and P45 read permissions. Each has a quick fix and a semantically right one, and the user chose the right one.

1. **`grant` means "everything, with the denies lifted"** (P44 [Decision 4](./permissions.md#decision-4-which-escalations), as the user took it). AWS does not work that way. An added `Allow` never beats an explicit `Deny` in another policy. A policy can be removed only by an action that removes policies, and some denies cannot be removed from inside the account at all. Because the current reading treats every permissions-management action as `grant`, three things go wrong:
   - **Too pessimistic:** cases `aws-92` (`PutRolePermissionsBoundary`) and `aws-93` (`DeleteRolePolicy`) are false alarms. The audit also lists `aws-91` (`PutRolePolicy` against a deny in an attached policy). This memo reads that case as a real escalation, not a false alarm ([below](#adds-and-removes)).
   - **No guardrail possible:** a guardrail cannot be written at all (X1). A set with `any("*")` grants itself and so lifts its own denies (`core/c1.infra`).
2. **No scope.** A pattern matches declaration names across accounts, projects and clouds:
   - In `p45-checks/aws.expected`, eight roles hold the partner account's identity (P3).
   - A project `setIamPolicy` held by a person reaches nothing, because the grant is written onto the project's service accounts (O1).
   - Folder and organization grants are not read (O2).
3. **Outsiders and created principals are missing:**
   - A resource policy that names another account or `"*"` gives that caller nothing (O8). S3b reads the same policy as open, so the network check and the permission check disagree.
   - A principal the attacker creates is not modeled (O10).
   - GCP takeovers are counted without the `actAs` Google requires, and `iam:PassedToService` is ignored (P4).

This memo sets out the semantics of each part (adds versus removes, guardrails, scope, outsiders and created principals) and writes the fixes against them.

## What the providers document

These pages were read on 2026-12-20. Quotes are verbatim. The Google pages were downloaded and searched for each sentence, and the AWS pages were read whole. A reading marked *inference* is this memo's own; the page does not state it.

| Rule | Source and quote |
|---|---|
| An explicit deny in any policy wins | "In all those policies, the enforcement code looks for a `Deny` statement that applies to the request. ... If the enforcement code finds even one explicit deny that applies, the enforcement code returns a final decision of **Deny**." "Those policies" are listed as "AWS Organizations SCPs and RCPs, resource-based policies, identity-based policies, IAM permissions boundaries, and session policies" ([evaluation logic, deny/allow](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)) |
| Same account: a resource policy alone is enough | "For most resources, you only need an explicit `Allow` for the principal in either an identity-based policy or a resource-based policy to grant access. IAM role trust policies and KMS key policies are exceptions to this logic, because they must explicitly allow access for principals." (same page) |
| A resource policy naming a role, and the boundary | "Resource-based policies that grant permissions to an IAM role ARN are limited by an implicit deny in a permissions boundary or session policy." For a user: "resource-based policies that grant permissions to an IAM user ARN ... are not limited by an implicit deny in an identity-based policy or permissions boundary." (same page) |
| `PutRolePolicy` also replaces | "Adds or updates an inline policy document that is embedded in the specified IAM role." ([PutRolePolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePolicy.html)) |
| A boundary gives nothing and removing it is a separate action | "it limits the user's permissions but does not provide permissions on its own"; "An entity's permissions boundary allows it to perform only the actions that are allowed by both its identity-based policies and its permissions boundaries." The page's delegation example blocks removal with a `Deny` of `iam:DeleteUserPermissionsBoundary`, and blocks editing with a `Deny` of `iam:CreatePolicyVersion` and `iam:SetDefaultPolicyVersion` on the boundary policy ([boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)) |
| A created principal escapes the creator's limits | "Zhang's policies allow him to create a user that can then access Amazon S3 resources that he can't access." (same page, after a boundary that denies Zhang every S3 action) |
| SCPs grant nothing and bind the whole member account | "SCPs do not grant permissions to the IAM users and IAM roles in your organization." "An SCP restricts permissions for IAM users and roles in member accounts, including the member account's root user." "even if the account administrator attaches the `AdministratorAccess` IAM policy with \*/\* permissions to the user." "SCPs don't affect users or roles in the management account." "SCPs ***do not*** affect any service-linked role." "They also don't affect users or roles from accounts outside the organization." ([SCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)) |
| PassRole stays within the account | "You can only use the `PassRole` permission to pass an IAM role to a service that shares the same AWS account." ([PassRole](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)) |
| `iam:PassedToService` | "Specifies the service principal of the service to which a role can be passed. This condition key applies to only the PassRole action in a policy." "if a user with the preceding policy attempts to create a service role for Amazon EC2, the operation will fail ... because the user does not have permission to pass the role to Amazon EC2." "Some services do not support this condition key." ([IAM condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html)) |
| Cloud Run deploy needs `actAs` on the runtime account | "To get the permissions that you need to deploy Cloud Run services, ask your administrator to grant you the following IAM roles: Cloud Run Developer (`roles/run.developer`) on the Cloud Run service Service Account User (`roles/iam.serviceAccountUser`) on the service identity ..." and "To deploy a new revision, send a `PATCH` HTTP request" ([deploying](https://docs.cloud.google.com/run/docs/deploying)) |
| Compute: metadata and SSH need `actAs` on the instance's account | "When granted together with the Compute Instance Admin (v1) role (`roles/compute.instanceAdmin.v1`), the Service Account User role (`roles/iam.serviceAccountUser`) gives members the ability to create and manage instances that use a service account. Specifically, granting `roles/iam.serviceAccountUser` and `roles/compute.instanceAdmin.v1` together gives members permission to do the following: Create an instance that runs as a service account. Attach a persistent disk to an instance that runs as a service account. Set instance metadata on an instance that runs as a service account. Use SSH to connect to an instance that runs as a service account. Reconfigure an instance to run as a service account." ([Compute IAM](https://docs.cloud.google.com/compute/docs/access/iam)) |
| Cloud Functions deploy needs `actAs` | "Service Account User role (`roles/iam.serviceAccountUser`) on the runtime service account and the Cloud Build service account. Note: If the user has the Service Account User permission on the project itself, that automatically grants the Service Account User permission to the runtime service account also." ([Functions roles](https://docs.cloud.google.com/functions/docs/reference/iam/roles)) |
| An ID token is not an access token | "A user (or service) can generate an OpenID Connect (OIDC)-compatible JWT token ... that represents the identity of the service account using the `iam.serviceAccounts.getOpenIdToken` permission. These tokens are not directly accepted by most Google APIs without your organization deploying additional identity federation to grant access to Google." ([service account permissions](https://docs.cloud.google.com/iam/docs/service-account-permissions)) |
| Who holds project `setIamPolicy` | The `resourcemanager.projects.setIamPolicy` row lists "Admin (`roles/admin`) Owner (Legacy) (`roles/owner`) Security Admin (`roles/iam.securityAdmin`) Folder Admin (`roles/resourcemanager.folderAdmin`) Organization Administrator (`roles/resourcemanager.organizationAdmin`) Project IAM Admin (`roles/resourcemanager.projectIamAdmin`)" ([resourcemanager roles](https://docs.cloud.google.com/iam/docs/roles-permissions/resourcemanager)). This settles the row `iam-import.md` marked "not verified". |
| Inheritance down the hierarchy | "Allow, deny, and organization policies are inherited through the hierarchy"; "IAM roles granted on a folder resource are inherited by all project and folder resources in that folder." ([resource hierarchy](https://docs.cloud.google.com/resource-manager/docs/cloud-platform-resource-hierarchy)) |
| `DetachRolePolicy` removes an attached policy | "Removes the specified managed policy from the specified role." ([DetachRolePolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DetachRolePolicy.html)) |
| GCP deny policies | "IAM always checks relevant deny policies before checking relevant allow policies." "When a deny policy is attached to one of these resources, the principals in the policy can't use the specified permissions to access the resource, or any of the resource's descendants." ([deny overview](https://docs.cloud.google.com/iam/docs/deny-overview)) |
| Who may change a GCP deny policy | The `iam.denypolicies.update` row lists only "Deny Admin (`roles/iam.denyAdmin`)", and that role's "Lowest-level resources where you can grant this role: Organization" ([IAM roles](https://docs.cloud.google.com/iam/docs/roles-permissions/iam)). `roles/owner` does not hold it. |

Not settled by a page, so left as they are, each marked *inference*:

- `iam:DeleteRolePolicy` and `RemoveUserFromGroup` remove what their names say. Their own API pages were not read (`DetachRolePolicy`'s was, see the table). The IAM actions page gives them only the level "Permissions management, Write".
- `compute.projects.setCommonInstanceMetadata`: the page lists the permission in roles but says nothing about `actAs`. It follows the instance rule, as an inference.
- `iam.roles.update` and the O6 rows belong to P48 ([audit stages](./audit-permissions-2026-12.md#decisions-taken-2026-12-20)).

## Semantics

<!-- constrained-by #what-the-providers-document -->

### Overview

**A set is a stack of layers.** A request by set `s` is permitted when all of the following hold:

- some allow covers it;
- no deny that still holds covers it;
- the request stays inside every ceiling that still holds;
- the request stays inside the set's scope, unless the target admits it.

Each deny and ceiling sits in a **layer**. The layer says which deed lifts it:

| Layer | Written as | Lifted by | Provider |
|---|---|---|---|
| The set's own denies | `deny` on the `PermissionSet` | `revoke(S)` | hand-written models; the import writes none ([Decision 2](#decision-2-where-a-deny-lives)) |
| A document attached to the set | a `Policy`, named in the set's `policies` | `revoke(P)`; lifting removes the whole document, its allows included | an AWS inline or managed policy that holds a `Deny` |
| A guardrail | a `Guardrail` that `bounds` the set | `revoke(G)`, by name only; no pattern and no grant lifts it | an SCP or RCP, a permissions boundary, a GCP deny policy |

**Adding is separate from lifting.**
- `grant` adds an allow and lifts nothing.
- `revoke` lifts one layer and adds nothing.

An administrator's `any("*")` still holds both deeds on the declarations in its scope, so it may still remove its own documents. It does not reach a guardrail that has no account.

### Additions to the language

| Addition | Attaches to | Value | Meaning |
|---|---|---|---|
| Type `Account` | (root type) | | A unit of IAM scope: an AWS account, OU or organization; a GCP project, folder or organization. Fields: `label`, `partOf` (another `Account`), `terraform` |
| Field `account` | `PermissionSet`, `Component`, `Policy`, `Guardrail` | `Account` | Where the declaration lives. Left out: in no account (see [scope](#scope)) |
| Type `Policy` | (root type) | | A document attached to one set: `label`, `allow`, `deny`, `account`, `terraform`. It binds the sets whose `policies` name it |
| Field `policies` | `PermissionSet` | List of `Policy` | The documents attached to the set, beyond its own `allow` and `deny` |
| Type `Guardrail` | (root type) | | `label`, `deny`, `allow` (a ceiling; left out: no ceiling), `bounds`, `account`, `terraform`. It grants nothing |
| Field `bounds` | `Guardrail` | List of `PermissionSet`, `Account` or pattern | The sets it binds: each named set, every set whose account is a named account or one of its descendants, every set a pattern matches |
| Field `over` | `Guardrail` | List of `Account` | Optional. The targets it applies to: only declarations within a listed account. Left out: every target ([Decision 12](#decision-12-where-a-guardrail-applies)) |
| Deed `revoke` | statements | `PermissionSet`, `Policy` or `Guardrail` | Lift that layer ([removes](#adds-and-removes)) |
| `grant` on an `Account` | statements | `Account` | The holder may add any allow within that account ([grant on an account](#grant-on-a-set-and-on-an-account)) |
| `trusts` entries | `PermissionSet` | `PermissionSet` or `Account` | An account in `trusts` admits any set of that account whose own allow permits the assume (an AWS trust that names another account's root) |
| Field `anyone` | `PermissionSet` | Boolean | Every attacker holds this set from the start. Used for `"*"`, `allUsers` and `allAuthenticatedUsers` ([outsiders](#outsiders-and-anonymous-callers)) |
| Field `createdBy` | `PermissionSet` | List of `PermissionSet` | A principal these sets may create ([created principals](#created-principals)) |

The deeds become `read`, `write`, `delete`, `assume`, `pass`, `grant`, `revoke` and `any`. `any` covers every deed that applies to the target, `revoke` included.

### Adds and removes

<!-- constrained-by #what-the-providers-document -->
<!-- supersedes ./permissions.md#escalation -->
<!-- supersedes ./permissions.md#evaluation-of-one-request -->
<!-- supersedes ./iam-import.md#the-action-table -->

- **`grant(T)`**, with `T` a set: from then on, `T` has an unconditional `any("*")` within `T`'s scope. It is written as one more document with no deny. Every deny, document and guardrail that binds `T` still binds it.
- **`revoke(S)`**, with `S` a set: `S`'s own `deny` no longer holds. `S`'s own `allow` stays.
- **`revoke(P)`**, with `P` a `Policy`: the holder may remove `P`. A request that treats `P` as gone is no longer bound by its denies and gets none of its allows. A request may also keep `P` attached and use what `P` allows and does not deny, because nothing forces the holder to detach it. Holding more never takes a permission away.
- **`revoke(G)`**, with `G` a `Guardrail`: its denies and its ceiling no longer bind any set.

**A request after lifting.** Set `s` permits request `(a, x)` at position `p` when all four of the following hold. The current rule permits it when an allow covers it and no deny of `s` covers it:

1. **Some document of `s` allows it and does not deny it.** The documents are:
   - `s`'s own `allow`, which is never blocked by a deny of the same document;
   - the granted `any("*")`, if `s` is granted within a scope that covers `x`;
   - a `Policy` of `s` whose `allow` covers `(a, x)` at `p` and whose `deny` does not.
2. **Every deny that covers it is lifted.** For `s`'s own `deny`, `s` is revoked. For each `Policy` of `s` whose `deny` covers `(a, x)` at `p`, that `Policy` is revoked.
3. **Every guardrail that bounds `s` lets it through, or is revoked.** A guardrail lets the request through when the target is outside its `over`, or when its `deny` does not cover the request and, if it has a ceiling, its `allow` does.
4. **The request is in scope** ([scope](#scope)).

Each request picks its own position, as in P44. It also picks which of the revokable documents are gone, which is why a `Policy` whose deny covers the request can never supply its allow. This is the faithful reading of "detaching a policy removes its allows too" ([Decision 2](#decision-2-where-a-deny-lives)).

**One known widening.** The attacker could detach `P` for one request and need `P`'s allow for a later one. With no attach permission it cannot put `P` back, but the rule lets it use both. Since holding is monotone, this matters only when the later request also depends on something the first one won. That is P44's "each request picks its own position" again, and it resolves toward reachable.

**AWS actions** (the import's rows change; [the action table](./iam-import.md#the-action-table)):

| Provider action on `T` | Deeds | Source |
|---|---|---|
| `iam:AttachRolePolicy`, `AttachUserPolicy` | `grant(T)` | PutRolePolicy page ("To attach a managed policy to a role, use `AttachRolePolicy`") |
| `iam:PutRolePolicy`, `PutUserPolicy` | `grant(T)`, and `revoke` of each inline `Policy` of `T` | PutRolePolicy page ("Adds or updates") |
| `iam:DeleteRolePolicy`, `DeleteUserPolicy` | `revoke` of each inline `Policy` of `T` | *inference* from the name; IAM actions page level |
| `iam:DetachRolePolicy`, `DetachUserPolicy` | `revoke` of each attached managed `Policy` of `T` | DetachRolePolicy page (the `User` form by analogy) |
| `iam:AttachGroupPolicy` | `grant` of each member | as today |
| `iam:PutGroupPolicy` | `grant` of each member, and `revoke` of the members' copies of the group's inline documents | PutRolePolicy page, by analogy (*inference*) |
| `iam:DeleteGroupPolicy`, `DetachGroupPolicy` | `revoke` of the members' copies of the group's documents | *inference* |
| `iam:RemoveUserFromGroup` (new row) | `revoke` of that user's copies of the group's documents | *inference* |
| `iam:CreatePolicyVersion`, `SetDefaultPolicyVersion` on document `D` | `grant` of each holder of `D`, and `revoke` of every `Policy` and boundary `Guardrail` made from `D` | boundaries page (the delegation example denies them to protect a boundary) |
| `iam:PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary` (and the `User` pair) | `revoke` of `T`'s boundary `Guardrail`; nothing when `T` has none | boundaries page |
| `iam:AddUserToGroup` | `grant` of every user set | as today (D-indirect) |
| `iam:CreateRole`, `CreateUser` | a created principal ([below](#created-principals)) | boundaries page (Zhang) |
| `organizations:UpdatePolicy`, `DetachPolicy`, `DeletePolicy` | `revoke` of the SCP `Guardrail` | SCP page; only a set in the management account, which no SCP binds |

Case by case:

- **`aws-91`** (put a policy on itself, the deny in an attached policy): `grant(Atk)` adds `any("*")` in `Atk`'s account. That includes `revoke` of the attached `Policy` (`iam:DetachRolePolicy`), which the attached document does not deny. In the next round the deny is gone, so the verdict is `unmet`.
  - **This disagrees with the audit**, which reads the case as `met` ("an added inline Allow never beats the Deny of an attached policy"). The added Allow does not beat the Deny directly. It allows the detach, and the DetachRolePolicy API page says the action "Removes the specified managed policy from the specified role." The quoted evaluation rule still holds; the audit missed the second step. Each step is documented; that an attacker chains them is inference. [Decision 13](#decision-13-the-audits-reading-of-aws-91) records the choice.
  - Today's binary also answers `unmet`, for another reason (P44 Decision 4), so the case is a control, not a flip.
  - It would be `met` only if the attached document also denied `iam:DetachRolePolicy`, `CreatePolicyVersion` and `SetDefaultPolicyVersion` on itself.
- **`aws-92`** (put a boundary on a role with none): nothing, `met`.
- **`aws-93`** (delete its own policy): `revoke` of a document that holds no allow, `met`.
- **`aws-93c`** (one inline document allows the delete and denies it, then `DeleteRolePolicy`): the revoke removes the allow with the deny, `met`.
- **`aws-93d`** (the deny in one attached policy, the allow in another, and only `DeleteRolePolicy`): the inline revoke cannot reach the attached deny, `met`.
- **`aws-61`** (`*` and its own deny): `any("*")` revokes the deny's document, and the set's own allow (`*`) stays. The verdict stays `unmet`.
- **`batch` in `p45-checks`** (puts a policy on itself and denies the delete in the same inline policy): `PutRolePolicy` revokes that inline document, and `grant(Batch)` supplies the allow, so the verdict stays `unmet`.

**A grant includes revokes.** The granted document is `any("*")` in the target's scope, and `any` includes `revoke` of the declarations in that scope: the set's own deny layer and the `Policy` declarations of its account. AWS works the same way: an attached `AdministratorAccess` allows `iam:DeleteRolePolicy` and `iam:DetachRolePolicy`. So where everything is in one scope and the denies cover only data deeds, Decision 1 changes no answer: the grantee revokes its own deny one round later. The P47 oracle confirms this. On 500 random models in P44's syntax, Decision 1 changes 0 answers, and the `grant-lifts-deny` mutant changes 0 of 500 models in the new syntax (`core.infra`'s `Locked` is the case that separates it). Decision 1 matters where adding cannot reach the deny:

- actions that only remove (`aws-92`, `93`, `93c`, `93d`);
- a guardrail, which no pattern matches (X1);
- a deny that also covers `revoke` (`Locked` in `core.infra`, and an imported deny of `iam:*` as in `aws-90`);
- a deny outside the granted scope.

**GCP permissions:** GCP has no deny inside an allow policy. Its denies are deny policies, which are guardrails (see below).

| Permission | Deed | Source |
|---|---|---|
| `resourcemanager.projects.setIamPolicy` (and the `folders` and `organizations` forms) | `grant(<the Account of that project, folder or organization>)` | resourcemanager roles page |
| `iam.denypolicies.update`, `.delete` at a node | `revoke` of the deny-policy guardrails attached there | IAM roles page (only `roles/iam.denyAdmin`) |
| `iam.serviceAccounts.setIamPolicy` | `assume`, as today (D-indirect) | |

### Grant on a set and on an account

- **`grant(T)` on a set:** the granted document is `any("*")` with `T`'s scope (its account, or none). AWS can attach a policy only to a role or user of the caller's own account, so a `grant` by pattern never leaves the subject's account ([scope](#scope)).
- **`grant(A)` on an account:** the set that holds the statement gets the document `any("*")` with scope `A`. That scope covers the declarations in `A` and its descendants. This is GCP's "may change the allow policy of the project, folder or organization". The caller can grant any role there to itself, so one self-grant is the whole effect. Since P50e the import adds a set for another principal where a deny names the caller ([data-policies.md](./data-policies.md#implemented-p50e)).
  - **O1:** `user:eve` with `roles/resourcemanager.projectIamAdmin` gets `grant(GcpProjectPatternsSynthetic)`. She then holds every service account of the project and deletes the database.
  - **O2:** a folder or organization grant of `roles/owner` is `grant(<the folder or organization>)`, and inheritance comes from `partOf`.

### Guardrails

A `Guardrail` is a deny, with an optional ceiling, that binds sets **from outside them**. Three things follow:

- **No grant ever lifts it.** A grant adds an allow, and the guardrail's deny still wins.
- **No pattern matches a guardrail that has no account.** Only a statement that names it can `revoke` it, so `any("*")` never reaches it. A guardrail with an account (a permissions boundary in that account) is in the scope of the account's sets, so an in-account administrator's patterns can lift it. That is AWS's rule: a role with `iam:*` can replace its own boundary.
- **It binds created principals.** A guardrail that bounds an account binds a set the attacker creates in that account.
- **It binds by the caller, and optionally by the target.** `bounds` selects callers; `over` (when present) limits the targets. An AWS SCP or boundary has no `over`: it binds the principals of its accounts wherever they act, and not principals of other accounts. A GCP deny policy has `over` = its attachment point and `bounds` = its denied principals, wherever those principals come from ([Decision 12](#decision-12-where-a-guardrail-applies)).

This answers the audit's `core/c1.infra`:

```ts
const Scp: Guardrail = { label: "organization SCP", deny: [delete(Db)], bounds: ["*"] }
const Admin: PermissionSet = { label: "admin", allow: [any("*")], trusts: [] }
const Dev: PermissionSet = { label: "dev", allow: [read(Db), grant(Dev)] }

cannot(Admin, "delete", Db)   // met: no grant lifts Scp, and no pattern matches it
cannot(Dev, "delete", Db)     // met
```

**What the import writes** comes in a later stage, the guardrail import. P47 fixes the shape, so that the later stage only reads providers. The design of that stage, [guardrail-import.md](./guardrail-import.md#what-the-import-writes) (P53), revises several rows of this table against the provider pages (SCP ceilings, who lifts an SCP, GCP exceptions, a boundary and a resource policy):

| Provider resource | Guardrail | `bounds` | `account` |
|---|---|---|---|
| `aws_organizations_policy` (SERVICE_CONTROL_POLICY) and its `aws_organizations_policy_attachment` | deny = its `Deny` statements; ceiling = its `Allow` statements unless they are `FullAWSAccess` | the attached accounts and OUs, as `Account` declarations with `partOf` | none: lifted only from the management account |
| `permissions_boundary` on `aws_iam_role` or `aws_iam_user` | one guardrail per role: ceiling = the boundary document's allows, deny = its denies | that one set | the role's account |
| `google_iam_deny_policy` | deny = its denied permissions, mapped by the action table; `over` = its `parent` (an organization, folder or project `Account`) | its denied principals, `"*"` for `principalSet://goog/public:all`. An exception principal that is a modeled set is left out; other exceptions are not read, with a note | none |

Two notes on these rows:

- **A boundary and a resource policy.** The AWS evaluation page says a resource policy that names a **user** is not limited by that user's boundary. So for a user named directly by a same-account resource policy, the import writes the boundary without its ceiling and leaves a note. That keeps the reading toward reachable.
- **Who bounds a set.** A guardrail bounds every set it names, including `anyone` and created sets, because an SCP binds the member account's root. The exceptions are sets in another account: the SCP page says "They also don't affect users or roles from accounts outside the organization."

### Scope

<!-- constrained-by ./iam-import.md#decision-d-targets-arns-that-name-no-modeled-component -->

**Where things live.** Every set, component, `Policy` and `Guardrail` may carry an `account`. Accounts nest by `partOf`:

- AWS: an account is `partOf` an OU, and an OU is `partOf` the organization.
- GCP: a project is `partOf` a folder or an organization, and a folder is `partOf` a folder or the organization.

`within(A)` is `A` and every account below it.

**A `Policy` lives in its set's account.** AWS attaches a customer-managed policy only to principals of its own account, so a `Policy` whose `account` differs from that of a set it is attached to is an error (`PolicyAccount`). The patterns of a `Policy` are therefore scoped by the one account that the set and the `Policy` share. The patterns of a `Guardrail` are scoped by the guardrail's own `account`. A guardrail with no account matches targets anywhere, and `over` narrows them (Decision 12).

**Coverage by a pattern.** A pattern in a statement of set `s` matches a declaration `x` of the right kind when either of these holds:

- **In scope:** `x` has no account, or `s` has no account, or `x`'s account is `within(s.account)`. The exception is a `Guardrail` with no account, which no pattern matches.
- **Admitted:** the target's own policy admits `s`. For an `assume`, `x`'s `trusts` names `s` or an account that holds `s`. Nothing admits `grant`, `revoke` or `pass` across accounts. AWS cannot attach a policy in another account, and "You can only use the `PassRole` permission to pass an IAM role to a service that shares the same AWS account".

A set marked `anyone` or `createdBy` is matched by no pattern. An `Account` is a target only of `grant`, and it lies in itself: a pattern of `s` matches account `A` when `A` is `within(s.account)`, or when `s` has no account.

**Coverage by a name.** A name always covers. Whoever writes a name asserts that the provider allows that request. The import writes a name across accounts only when both sides allow it (AWS cross-account: an identity allow **and** a resource policy). On GCP it writes a name wherever the grant on the target allows it, since every GCP grant is on the resource.

**Trust.** `assume(T)` by `s` requires:

| `s` and `T` | Requirement |
|---|---|
| Same account (or either has none) | `s`'s allow covers the assume and `T`'s `trusts` is left out, **or** `T`'s `trusts` names `s` or `s`'s account. Naming `s` is enough on its own ([Decision 6](#decision-6-a-same-account-trust-is-enough-on-its-own)) |
| Different accounts | `s`'s allow covers the assume **and** `T`'s `trusts` names `s` or an account that holds `s`. When `T`'s `trusts` is left out (a GCP service account, which has no trust policy), the allow alone is enough: on GCP the grant on the service account is the target's consent, and the import writes it as a name |

**Granted scope.** The document a grant adds covers the declarations its scope covers. It is `any("*")` read with `s`'s scope replaced by the grant's.

**Hand-written models.** A model that declares no `Account` puts everything in no account, so scope changes none of its answers.

**Effect on P3:** in `p45-checks/aws.expected`, `IamRoleAdmin`'s `any("*")` no longer matches `IdentityAccount444455556666`, which lives in account `444455556666`. The eight `holds:` lines lose it.

### Outsiders and anonymous callers

<!-- constrained-by ./compromise.md#reading-aws-permissions -->

- **An outside identity** (`IdentityAccount<ID>`, `IdentityOidc…`, a GCP `user:`, `group:` or `domain:`, another project's service account) is a set in its own `Account`:
  - for another AWS account, the account `AwsAccount<ID>`;
  - for an OIDC or SAML provider, an account labelled with the provider's host;
  - for a GCP person or group, an account labelled with the domain.
  
  Patterns of in-state sets therefore never reach it.
- **The anonymous caller.** `Principal: "*"` (including `{"AWS": "*"}`), `allUsers` and `allAuthenticatedUsers` become a set with `anyone: true` (`IdentityAnyone`, `IdentityAllUsers`, `IdentityAllAuthenticatedUsers`). **Every attacker holds it from the start**, since anyone may send an anonymous request, and anyone can open an AWS or Google account. The `holds:` line of every set lists it.
- **Resource policies (O8).** A queue or topic policy `Allow` writes its deeds on the principals it names:
  - the anonymous set, for `"*"`;
  - `IdentityAccount<ID>`, for another account, whose own policies are outside the state and read as allowing;
  - a role or user of the state:
    - **in the same account:** a union of the two policies, as today;
    - **in another account:** written only when that principal's own policies also allow the request, into the document of the principal that allows it, so the principal's own denies bind it ([Implemented](#implemented)).
  - The S3b reading of conditions on `"*"` applies too. A condition that limits the caller to a service on behalf of a resource (`aws:SourceArn` and the rest) adds nothing. One that also holds when the key is missing (a negated operator, `...IfExists`, `ForAllValues`, `Null`) is no such limit, and lets everyone in.
- **Joined with S3b and S3c.** The external components `Account<ID>` (S3b) and `Principal<Name>` (S3c) gain `account` and `runsAs: [Identity…]`, so `cannot(Account444455556666, "write", SqsQueueJobs)` can be asked. A channel with `sendersAll: true` corresponds to the anonymous set's `write` on it. Both are written from **one reading** of the policy, so the network answer and the permission answer agree by construction. The checks test the agreement directly: for each channel, its external senders are exactly the external components whose set writes it, and `sendersAll` holds exactly when an anonymous set writes it.
- **`"*"` in a trust policy** (`aws-54`, an O11 item). The import already writes `IdentityAnyone` with `assume(T)`. Every attacker now holds that set, so every attacker holds `T`, which is AWS's answer. The other O11 items stay out of P47: the `SourceVpc` deny, a project named by its number, and the missing `_iam_policy` types.

### One reading of members and projects (S3c)

<!-- constrained-by ./compromise.md#reading-gcp-permissions -->

The join of [Outsiders](#outsiders-and-anonymous-callers) holds only if S3c (who may publish to a topic) and the permission sets read a member and a project the same way. Today they do not: S3c matches a project grant by project ID only, while P46 also matches a project by its number (`google_project.number`); and S3c does not read workload or workforce federation members, which P46 writes as `IdentityWorkload…` and `IdentityWorkforce…` sets. P47 makes S3c use the permission sets' reading ([Decision 15](#decision-15-one-reader-of-members-for-s3c-and-the-permission-sets)):

- **Projects:** a grant on `projects/<number>` or on the bare number applies to the project whose `google_project.number` it is, in S3c as in the sets.
- **Members:** every member the permission sets turn into a set (`user:`, `group:`, `domain:`, `allUsers`, `allAuthenticatedUsers`, federation `principal://` and `principalSet://`) is a sender in S3c. A member outside the state's service accounts becomes an external component whose `runsAs` is that member's set, so S3c's sender and the set's `write` come from one reading.
- **Agreement:** for every channel, each external sender runs as a set that writes it, and `sendersAll` holds exactly when an `anyone` set writes it. `checks.py` asserts this, and asserts that a topic granted to a workload pool gets such a sender (`gcp-24d`).

### Created principals

<!-- constrained-by #guardrails -->

When a set may create a principal (`iam:CreateRole`, `iam:CreateUser`, `iam.serviceAccounts.create`), the import writes **one created set per account and kind**. On AWS the account is the creator's own, since those actions act on the caller's account (**fixed in P53**: before, an allow on `"*"` reached every account the state names; a creator whose ARN names no account still does); on GCP it is every project the grant reaches:

```ts
const IamRoleCreated111111111111: PermissionSet = {
  label: "a role created in 111111111111", allow: [], account: AwsAccount111111111111,
  trusts: [IamRoleAtk], createdBy: [IamRoleAtk],
}
```

- **Trust.** The creator writes the new role's trust policy, so it can name itself. `trusts` lists every creator. Under [Decision 6](#decision-6-a-same-account-trust-is-enough-on-its-own), a creator then holds the role with no `sts:AssumeRole`. A created user has `trusts: []` and is held through `iam:CreateAccessKey` or `CreateLoginProfile`, written as `pass` (D-indirect).
- **What reaches it.** The creators' other statements are matched against the ARN pattern the `Create…` statement allows (`arn:aws:iam::111111111111:role/tmp-*`). `AttachRolePolicy` and `PutRolePolicy` there become `grant(IamRoleCreated…)`, and `iam:PassRole` there becomes `pass`.
- **What binds it.** No document of the creator binds it, and no `deny` of the creator does: the page says Zhang "can create a user that can then access Amazon S3 resources that he can't access". Guardrails that bound its account do bind it.
- **Boundary conditions.** A `Create…` statement with an `iam:PermissionsBoundary` condition would force a boundary onto the new set. That condition is not read: the allow keeps it, with a note. That is toward reachable. **Changed by P53** ([guardrail-import.md, Decision 10](./guardrail-import.md#decision-10-a-boundary-forced-at-creation)): the condition is read, and the forced boundary makes a created set of its own, bound by it.
- **Patterns and drift.** No pattern matches a created set, since it does not exist until someone creates it, and `drift` skips it, since it has no `terraform`.
- **One set per account is enough.** A second creator's grants to the shared set matter only if the attacker holds that creator, and then it can create its own.

Case `aws-6b` (create, attach and assume `tmp-*`) becomes `unmet`. So does a new case `aws-6e`, the same with the creator denied the delete, and a new case `aws-6f`, which also denies the creator `iam:DeleteRolePolicy` and `iam:DetachRolePolicy`. Case `aws-6c` (create a user and its key) becomes `unmet`. Only `aws-6f` separates the created set from the audit's quick form ([Decision 8](#decision-8-principals-the-attacker-creates)): in `aws-6e` a self-grant also reaches the delete, because the granted `any("*")` revokes the creator's own deny.

### Preconditions of a takeover (P4)

<!-- supersedes ./iam-import.md#conditions -->

**GCP: a takeover needs `actAs`** ([Decision 9](#decision-9-where-the-actas-precondition-lives)). The import writes `write(C)` for these permissions only when **the same member** also holds `iam.serviceAccounts.actAs` on every service account `C` runs as, or `C` runs as none:

| Permission | Source |
|---|---|
| `run.services.update` | Cloud Run deploying page |
| `cloudfunctions.functions.update`, `.sourceCodeSet` | Functions roles page |
| `compute.instances.setMetadata` | Compute IAM page ("Set instance metadata on an instance that runs as a service account") |
| `compute.instances.setServiceAccount` | Compute IAM page ("Reconfigure an instance to run as a service account") |
| `compute.projects.setCommonInstanceMetadata` | *inference*, by the same rule |

`delete` rows are unchanged.

**AWS: `iam:PassedToService` is read.** An `iam:PassRole` statement with `iam:PassedToService` under `StringEquals` or `StringLike` writes `pass(T)` only for a role `T` whose trust names a service the values match. Other operators, and values that match no service of the trust, give nothing for that role, with a note. This replaces "read as not limiting, with no note" ([Conditions](./iam-import.md#conditions)). Case `aws-20` becomes `met`, and its control `aws-20b` (the condition names `ec2.amazonaws.com`, and the role trusts EC2) stays `unmet`.

**`getOpenIdToken`** gives nothing ([Decision 10](#decision-10-getopenidtoken)). Case `gcp-31` becomes `met`.

### Fixpoint and encoding

<!-- supersedes ./permissions.md#why-a-solver-and-the-encoding -->

The P44 bound `K = 2n` counted two monotone bits per set (held, granted). P47 has these bits:

- `h[s]` (held);
- `g[s][A]` (granted with scope `A`, for each account and "none");
- `r[s]` (own deny revoked);
- `r[P]` for each `Policy`;
- `r[G]` for each `Guardrail`.

All of them are monotone: nothing the attacker does turns one off. Each round turns on at least one bit, or the closure is fixed. So `K` = the number of bits is complete, and the unrolling still stops at the first round equal to the one before. `perm_k(s, a, x)` is the four-part rule [above](#adds-and-removes), with the bits of round `k`. The formula stays propositional. Since P49, *equal* is read as the same literals for a `cannot` and as the same function of the positions, asked by one solve per round, for a set block ([sat-performance.md, Decision 3](./sat-performance.md#decision-3-when-the-rounds-stop)); `K` is unchanged.

### Output and diagnostics

- **New chain steps:**
  - `S revokes X`, for a set, `Policy` or `Guardrail`;
  - `S grants A`, for an account;
  - `S creates T`, which the chain prints before the first step on a created set.
- **Set blocks:** one block per `PermissionSet`, the `anyone` and created sets included. No block is printed for a `Policy`, a `Guardrail` or an `Account`.
- **The `bounds:` clause:** `; permissions: every escalation, conditions on the source network only` is unchanged.
- **`WrongKind`:** `revoke` on something that is not a set, a `Policy` or a `Guardrail`; `grant` on a component (since P50 a warning, `NotShareable`, and only without `shareable`: [data-policies.md, Decision 5](./data-policies.md#decision-5-rewriting-the-policy-is-grant-on-the-component)); `bounds` holding a component; `account` naming a non-`Account`; `partOf` on an `Account` naming a non-`Account`.
- **`InvalidClause`:** a `Policy` named by two sets ([Decision 2](#decision-2-where-a-deny-lives)); a cycle of `partOf`; `createdBy` naming the set itself.
- **`UnmatchedPattern`:** also for a pattern in `bounds`.

## Decisions

**Taken (2026-12-20):** the user took every recommended option, (a) for Decisions 1 and 3–11 and 13–15, (c) for Decision 2 and (b) for Decision 12. This changes P44 Decision 4 (a grant no longer lifts denies; `revoke` does), P44 Decision 2, the both-sides rule of P44's escalation, and P45 D-trust, D-not and D-pass on GCP.

Each Decision gives its options, what each costs, and a recommendation. Every recommendation follows the user's rule: the option that is semantically right, never the one that is quick. Decisions 1, 3, 6, 7 and 11 change earlier Decisions, and each one says which. Decision 12 refines Decision 3. Decision 13 changes the audit's reading of one case. Decision 14 changes P44's meaning of `hold` with a pattern, and Decision 15 changes S3c's reading of members.

### Decision 1: what `grant` gives

<!-- derived-from ./permissions.md#decision-4-which-escalations -->

This changes P44 Decision 4 as the user took it ("a grant lifts the granted set's denies").

| Option | Effect | Cost |
|---|---|---|
| **(a) `grant` adds only, and a new deed `revoke` lifts one layer** | AWS's rule: an added allow never beats an explicit deny. `aws-92`, `93`, `93c` and `93d` stop being false alarms. A granted `any("*")` includes `revoke`, so a grantee still lifts its own deny unless that deny covers `revoke` ([Adds and removes](#adds-and-removes)) | One deed more. A hand-written deny of `grant("*")` no longer denies removal. `samples/permissions/guardrails.infra` must add `revoke("*")` to `Batch`'s deny to keep the meaning it was written with, and then its `Ops2` verdict flips |
| (b) Keep P44 Decision 4 and add only the guardrail | `aws-92` and `93` stay false alarms. Every permissions-management action keeps meaning "everything" | none beyond the guardrail |
| (c) Keep `grant` as it is, and add a pure-add deed (`attach`) | Old models keep their answers. The import writes `attach` for adds, and `grant` becomes "add and lift everything" | Two deeds that overlap, and `grant` keeps a meaning no provider action has |

**Recommended: (a).** The cost is the `revoke` deed, the per-layer bits in the encoding, and the changed verdicts listed in [Pinned outputs](#pinned-outputs).

### Decision 2: where a deny lives

Whether "deleting a policy" lifts a deny depends on which document holds the deny.

| Option | `aws-93d` (deny in an attached policy, allow in another, then `DeleteRolePolicy`) | `aws-93c` (allow and deny in one inline document, then `DeleteRolePolicy`) | Cost |
|---|---|---|---|
| (a) One deny list per set, and `revoke(S)` lifts all of it | `unmet` (false alarm): deleting the inline policy must lift inline denies, and so lifts the attached one too | `unmet` (false alarm) | none beyond Decision 1 |
| (b) Denies in per-attachment guardrail-like layers; lifting keeps the document's allows | `met` | `unmet` (false alarm): the deleted document's allow is kept | A layer declaration per deny-holding document |
| **(c) Per-attachment `Policy` declarations that hold the document's allows and denies; lifting removes the whole document** | `met` | `met` | As (b), and the allows of a deny-holding document move into its `Policy`. The `perm` rule gets the "some document allows and does not deny" part |

`aws-91` does not separate the options: under all three, the added inline policy allows the detach, and the verdict is `unmet`.

**Recommended: (c).** It is the only option that reads both cases as AWS does.

- **Size:** the import writes a `Policy` only for a document that holds a `Deny`. That is one per attachment, so that detaching from one role leaves the others bound. Documents with no deny stay merged into `allow`, as today, so only states with denies change.
- **Shared documents:** a document shared by two roles becomes two `Policy` declarations. `CreatePolicyVersion` revokes both.
- **Hand-written models:** in these, `deny` on the set stays the set's own layer.

### Decision 3: the guardrail

This changes P44 [Decision 2](./permissions.md#decision-2-the-shape-of-the-language) ("a guardrail that must bind every set is written into each set's `deny`") and P45 [D-not](./iam-import.md#decision-d-not-notaction-notresource-boundaries-scps) (boundaries and SCPs not read).

| Option | Effect | Cost |
|---|---|---|
| **(a) A `Guardrail` root type with `deny`, an optional ceiling, `bounds` and `account`; lifted only by a named `revoke`, or by patterns in its own account** | X1 can be written. SCPs, permissions boundaries and GCP deny policies share one shape. Created and anonymous sets are bound too | A type and the `r[G]` bits |
| (b) A `guardrails` field of deny statements on each set | Simple, but an SCP must be copied into every set. It cannot bind a created set, and it cannot be lifted as one thing (`CreatePolicyVersion` on a boundary) | Duplication |
| (c) Boundaries only (a `boundary` field) | No SCPs or GCP deny policies | Leaves X1 for hand-written models |

**Recommended: (a).** The import of SCPs, boundaries and deny policies comes in the guardrail-import stage. P47 implements the type and the semantics, and the import writes only the boundary note it writes today.

### Decision 4: scope as an `Account` declaration

This changes P45 [D-targets](./iam-import.md#decision-d-targets-arns-that-name-no-modeled-component) on "`"*"` versus names", the audit's Decision 5 in its careful form.

| Option | Effect | Cost |
|---|---|---|
| **(a) An `Account` root type with `partOf`, a field `account`, and the [pattern rule](#scope): in scope, or admitted by the target** | Patterns stop at the account. GCP folders and organizations nest. Cross-account trust works by pattern only where the trust admits. Hand-written models with no account keep their answers | Every imported set and component in a state with IAM gains `account:`, and each account is declared |
| (b) A string field (`account: "111111111111"`) | No ancestry for GCP folders, so O2 cannot use inheritance | GCP needs a second mechanism |
| (c) The audit's quick form: no pattern or grant reaches an `Identity…` set | P3's eight lines are fixed. Cross-account in-state roles (`aws-5a`) and AWS joined with GCP (`pgq`) stay wrong | none, but the user rejected it |

**Recommended: (a).** The import writes `Account` declarations and `account:` only when it writes permission sets, so states without IAM do not change.

**Changed after P47 (user's decision, 2026-12-21):** the import writes the `Account` declarations and the components' `account` whenever the state gives the account, IAM or not, so a topic reads the same with or without a permission set beside it ([Implemented](#implemented)).

A naming sub-choice: `Account` is used for AWS accounts and GCP projects alike, and is named `AwsAccount<ID>`, `GcpProject<Name>`, `GcpFolder<ID>` or `GcpOrganization<ID>`. The alternative is a provider-neutral word (`Realm`, `Tenancy`). That reads worse in an AWS model, and the label carries the provider's word anyway.

### Decision 5: does a name cross accounts unchecked

| Option | Effect | Cost |
|---|---|---|
| **(a) A name always covers, and the import writes a cross-account name only where both sides allow** | GCP grants (which are resource-side) need no extra field. The solver does not need the target's resource policy | A hand-written cross-account name asserts the other side's consent |
| (b) A name across accounts also needs the target's admission (`admits` on components) | The resource policy becomes language | A new field on every component a resource policy covers, and GCP must write `admits` for every grant |

**Recommended: (a).** It is as faithful as (b) for imported models, since the import reads both sides from the state. For hand-written models, the name is the user's statement of consent.

### Decision 6: a same-account trust is enough on its own

This changes P44 ("Both sides must agree", [Escalation](./permissions.md#escalation)) and moves P45 [D-trust](./iam-import.md#decision-d-trust-a-same-account-trust-without-an-identity-allow) into the language.

| Option | Effect | Cost |
|---|---|---|
| **(a) In the same account, `trusts` that names `s` lets `s` assume with no allow of its own** | The evaluation page: a resource policy that names the principal is enough in the same account, and a role trust policy "must explicitly allow". The import stops writing the extra `assume(T)` D-trust needed. A created role trusts its creator | A hand-written set named in `trusts` with no `assume` in `allow` now holds the target. `aws.expected.infra` loses `assume(IamRoleDeployer)` on `IamRoleWorker`, and no verdict changes |
| (b) Keep "both sides", with the import's duplicate `assume` | No language change | The language disagrees with AWS, and a created role needs the creator's `sts:AssumeRole` |

**Recommended: (a).**

### Decision 7: outside and anonymous callers

This changes P44 [Decision 5](./permissions.md#decision-5-how-results-meet-compromise) in one point, and P45's "not written in P45" join of identities with external components ([Where P45 diverges](./iam-import.md#where-p45-reuses-s3b-and-s3c-and-where-it-diverges)).

| Option | Effect | Cost |
|---|---|---|
| **(a) `anyone` sets that every attacker holds; outside identities in their own accounts; external components with `runsAs` their identity, written from one reading** | `aws-80`, `80b`, `81` and `54` read as AWS does. The network and permission checks agree by construction, and the checks test that. `resistsCompromise` still does not read permissions | Every `holds:` line of a state with a public channel lists the anonymous set. S3b and S3c outputs gain `runsAs` and `account` on their external components |
| (b) The audit's quick form: a `"*"` statement's deeds go to every same-account set | Callers outside the account and anonymous callers still reach nothing | The disagreement with S3b stays |
| (c) Anonymous as a special principal `"*"` inside `trusts` and statements, with no set | No extra set | `cannot(IdentityAnyone, …)` cannot be asked, and there is a second way to name a principal |

**Recommended: (a).**

### Decision 8: principals the attacker creates

| Option | Effect | Cost |
|---|---|---|
| **(a) One created set per account and kind (`createdBy`), trusted by its creators, bound by the account's guardrails, not by the creators' documents** | `aws-6b`, `6c`, `6e` and `6f` read as AWS does, and a guardrail still binds the created set | A field, and a set in each state where a role can be created |
| (b) The audit's quick form: `grant(<creator>)` | `aws-6f` stays a miss: the creator's deny covers `revoke`, so under Decision 1 the self-grant cannot lift it. (`aws-6e` does not separate the options: there the granted `any("*")` revokes the creator's deny) | none |
| (c) Not modeled, with a note | Known escalations (`CreateRole` with `AttachRolePolicy`) are missed | none |

**Recommended: (a).**

### Decision 9: where the `actAs` precondition lives

The pages say a GCP update of compute needs `actAs` on its runtime account. This changes the GCP half of P45 [D-pass](./iam-import.md#decision-d-pass-pass-and-takeover-preconditions). The audit's Decision 3, as the user took it, applies this per action, after each action's page has been fetched. All five are settled above, four by a page and one by inference.

| Option | Effect | Cost |
|---|---|---|
| **(a) In the import: `write(C)` only when the same member also holds `actAs` on every account `C` runs as** | Exact against the solver. Both permissions must belong to the one caller, so two held sets cannot combine them. A later grant to the caller adds `any("*")` within the project, which covers both anyway | No language change. Three verdicts of `gcp.expected` flip |
| (b) In the language: a component field `takeoverNeeds: pass`, and the solver requires `pass` on each `runsAs` along with the `write` | The same verdicts, and visible in a hand-written model | A field and a solver rule, with no answer different from (a) |
| (c) Keep today's reading | `gcp-20`, `21` and `22` stay false alarms | none |

**Recommended: (a).** It is as faithful as (b), and (b) adds a rule that changes no answer. With `actAs` the caller already holds the account by `pass`, so the write then adds only damage to `C`.

### Decision 10: `getOpenIdToken`

| Option | Effect | Cost |
|---|---|---|
| **(a) Gives nothing** | The page says ID tokens "are not directly accepted by most Google APIs". An ID token calls a Cloud Run service or function, which runs that service's own code, like `lambda:InvokeFunction` | An organization that deployed identity federation to accept ID tokens would be missed. The state does not show that federation |
| (b) Keep `assume` | `gcp-31` stays a false alarm | none |

**Recommended: (a).** It changes only `roles/iam.serviceAccountOpenIdTokenCreator`, since every other role that holds `getOpenIdToken` also holds `getAccessToken`.

Since P54d the import writes who may call a Cloud Run service. There the token counts: whoever makes ID tokens of an account gets a marked `write` on what that account may call ([callers.md](./callers.md#added-after-the-second-reading)).

### Decision 11: `iam:PassedToService`

This changes the P45 [Conditions](./iam-import.md#conditions) line "read as not limiting, with no note".

| Option | Effect | Cost |
|---|---|---|
| **(a) Read it against the services `T` trusts** | The page states what the key limits. `aws-20` reads as AWS does | Rows of the trust are matched against the condition values |
| (b) Keep it unread | `aws-20` stays a false alarm | none |

**Recommended: (a).** A gap remains: the page says "Some services do not support this condition key", and a service that ignores the key would accept the pass. The page does not list those services, so the condition is read as written, and the note names the services it excludes.

### Decision 12: where a guardrail applies

<!-- constrained-by #guardrails -->

The providers place guardrails differently. The SCP page says SCPs "don't affect users or roles from accounts outside the organization": an SCP binds callers by where the caller lives. Google's deny overview says "When a deny policy is attached to one of these resources, the principals in the policy can't use the specified permissions to access the resource, or any of the resource's descendants": a deny policy binds the callers it names by where the target lives. The same overview's examples deny `principalSet://goog/public:all`, every principal.

| Option | Effect | Cost |
|---|---|---|
| (a) `bounds` only, by the caller's account (this memo's first draft) | AWS reads right. A GCP deny policy binds only sets in the project, so `user:eve` from another domain, holding `grant(<project>)`, escapes every deny policy of that project | none |
| **(b) `bounds` selects callers, and an optional `over` limits the targets to accounts** | Both providers read as their pages say. An outside identity is bound by the deny policy of the project it acts in, and not by SCPs | One field, and in the encoding a guardrail's deny is tested per target, as a set's deny already is |
| (c) Two types, `Scp` and `DenyPolicy` | Same answers as (b) | Two types with one meaning each, where one field separates them |

**Recommended: (b).** `core.infra` pins it: `DenyPolicy` binds `Eve` for the database under `Prod` and not for the partner's bucket, and the SCP does not bind `Eve` at all. The oracle's `over-ignored` mutant changes 1 of its verdicts.

### Decision 13: the audit's reading of `aws-91`

The audit's [Decisions taken](./audit-permissions-2026-12.md#decisions-taken-2026-12-20) list `aws-91` as a false alarm. Under this memo's semantics it is a real escalation ([Adds and removes](#adds-and-removes)).

| Option | Effect | Cost |
|---|---|---|
| **(a) Two steps: the added inline policy allows `iam:DetachRolePolicy`, and the detach removes the deny** | `aws-91` stays `unmet`, as today, for the right reason. It follows from Decision 1 with no special case | The audit's row for `aws-91` is corrected when P47 lands |
| (b) The audit's reading: `met` | Needs a rule that a granted document excludes removal of other documents, which no provider page states, and which would make `aws-61` and the `p45-checks` `batch` role `met` too | A special case in the meaning of `grant` |

**Recommended: (a).** `checks.py` asserts `aws-91` as a control (`unmet`).

### Decision 14: `hold` with a pattern

This changes the meaning of `cannot(X, "hold", <pattern>)` in [permissions.md](./permissions.md). Today the sets the subject holds from the start count as held, so `cannot(X, "hold", "*")` is always `unmet`; P46 warns about it (`HeldFromStart`).

| Option | Effect | Cost |
|---|---|---|
| **(a) A pattern excludes the sets held from the start: the subject itself, the sets a subject component runs as, and the `anyone` sets. A name still counts them** | `cannot(X, "hold", "*")` asks "can X come to hold a set it does not already hold", the escalation question. `cannot(X, "hold", X)` stays `unmet` by definition | Pattern checks that relied on always being `unmet` change; the P46 warning becomes unnecessary for patterns |
| (b) Keep counting them, with P46's warning | The check stays meaningless for patterns that match the subject | none |
| (c) Reject a pattern that matches a set held from the start | The user must write an exclusion the language does not have | A new error and no way to say "any other set" |

**Recommended: (a).** The oracle computes it (the `hold-counts-start` mutant is option (b)), and `core.infra` pins it with `cannot(Remover, "hold", "*")`: `met`.

### Decision 15: one reader of members for S3c and the permission sets

| Option | Effect | Cost |
|---|---|---|
| **(a) S3c calls the permission sets' member and project reader, and builds its external senders from the sets that reader writes** | The network and permission views of a topic cannot disagree: project numbers and federation members are read in both or in neither. `gcp-24c` and `gcp-24d` read as Google documents | S3c's own member matching is replaced; its notes move with it |
| (b) Copy P46's number and federation rules into S3c | Same answers today | Two readers that drift again with the next member form |
| (c) Leave S3c as it is | `gcp-24c`'s publisher is missed by S3c, and the workload pool sends nothing | none |

**Recommended: (a).** It is [One reading of members and projects](#one-reading-of-members-and-projects-s3c).

## Fixes written against these semantics

<!-- derived-from #semantics -->

| Finding | Fix | Probes that flip | Controls that stay |
|---|---|---|---|
| O1 | `resourcemanager.projects.setIamPolicy` → `grant(<project Account>)` on the member's set, for a person as for a service account | `gcp-08` (both checks) | `gcp-07`, `gcp-09` (`unmet`) |
| O2 | `google_folder_iam_*` and `google_organization_iam_*` read. A grant on a folder or organization is a grant on that `Account`, and inheritance comes from `partOf`, which `google_project.folder_id` and `org_id` and `google_folder.parent` give. Only when the state holds no `google_project` for a project does the import read the folder or organization as above that project, with a note (since P50e without a `partOf`: [data-policies.md](./data-policies.md#implemented-p50e); and also above a project in a folder the state does not place: [After P50e](./data-policies.md#after-p50e)) | `gcp-13`, `14` (fallback), `gcp-13b`, `14b` (project under that folder or organization); since P50 also `gcp-13c` (project in a folder the state does not place) | `gcp-13d`, `14c` (project under another folder or organization: `met`) |
| O8 | [Outsiders](#outsiders-and-anonymous-callers): anonymous sets, identities in their own accounts, the join with S3b and S3c | `aws-80`, `80b`, `81`; `gcp-24b` (an `allUsers` topic written by any service account); the agreement check on `aws-80`, `81`, `gcp-24`, `24b` | `aws-82`, `gcp-24` (`unmet`); `aws-83`, `aws-81b` (our role is not the other account: `met`); the agreement check on `aws-82` |
| O10 | [Created principals](#created-principals) | `aws-6b`, `6c`, `6e`, `6f` | `aws-60` (`met`) |
| P2 | [Adds and removes](#adds-and-removes) | `aws-92`, `93`, `93c`, `93d` | `aws-61`, `91` (the audit's reading corrected), `93b`, `01`, `03`, `04` (`unmet`); `aws-90` (`met`) |
| P3 | [Scope](#scope) | `aws-5a`; `aws-p3` (admin no longer holds the partner identity) | `aws-5b` (the other account's trust names ours: `unmet`) |
| Decision 6 | [Scope](#scope): a same-account trust that names the caller is enough | `aws-54` (`Principal: "*"` in the same account) | `aws-50` (`unmet`), `aws-57` (`met`) |
| P4, Decisions 9 to 11 | [Preconditions](#preconditions-of-a-takeover-p4) | `gcp-20`, `21`, `22`, `31`; `aws-20` | `gcp-02`, `03`, `04`, `05`, `19` (`unmet`); `aws-14`, `aws-20b` (`unmet`) |
| Decision 15 | [One reading of members and projects](#one-reading-of-members-and-projects-s3c) | `gcp-24c` (publisher granted on the project's number: P46 already reads it for the sets, so the check is that S3c reads it too); the federated-sender check on `gcp-24d` | |
| Decision 14 | `hold` with a pattern | `core.infra`: `cannot(Remover, "hold", "*")` | |
| X1 | [Guardrails](#guardrails) | `core` probes (hand-written) | `core` probes without a guardrail |

The cases of P46 (`aws-27`, `40`, `70` and `94`, `gcp-23`) are not asserted here, so the checks stay valid when P46 lands.

## Pinned outputs

<!-- derived-from #fixes-written-against-these-semantics -->

The expected answers below were derived by hand from this memo. Where an oracle computes them, that is said. `load.py` was run under P47's rules and P44's over every tracked model that declares permission sets, as the models are written today (no accounts): all 19 it reads give the same `holds:` lines and verdicts under both. The rows below about `Account` declarations describe what the new import adds; those answers are not computed by the oracle, because the import does not exist yet. The checks pin the hand-derived ones (`prototype/permissions/p47/expected/`).

| Class | Files | Change |
|---|---|---|
| Hand-written `grant` | `samples/permissions/guardrails.infra` | As written, no verdict changes (the P47 oracle computes it). `grant(Batch)` gives `Batch` `any("*")`, which revokes `Batch`'s own deny, because that deny lists `grant("*")` but not `revoke("*")`. The sample's deny was written to forbid permissions management, so the implementation adds `revoke("*")` to it. Then `cannot(Ops2, "delete", DbOrders)` goes `unmet` → `met` (oracle) and the `// expect:` line changes. The language test `a_grant_helps_only_a_set_the_attacker_holds_and_lifts_its_denies` (`crates/infracle-cli/tests/permissions.rs`) is rewritten around `revoke` |
| Hand-written, no guardrail | `samples/permissions/escalation.infra`, `prototype/permissions/audit/core/c1.infra` | `escalation.infra`: no change (the P47 oracle computes it). In `c1.infra`, `Dev`'s self-grant revokes its own deny, and `Admin`'s `any("*")` does the same, so both stay `unmet`; the chain step `Admin grants Admin` becomes `Admin revokes Admin`. The audit's "real = met" for `c1` assumes an SCP. Written as a `Guardrail` ([Guardrails](#guardrails)), both become `met`. **Corrected at implementation:** `cannot(Ro, "hold", "*")` goes `unmet` → `met` and its `HeldFromStart` warning goes (Decision 14; `load.py` gives `met` under P47's rules and `unmet` under `--p44`). This row first said "no change" |
| `gcp.expected` (`p45-checks`) | three verdicts, three `holds:` lines | `cannot(ServiceAccountWorker, "hold", ServiceAccountApp)`, `cannot(ServiceAccountWorker, "delete", SqlDatabaseInstanceOrders)` and `cannot(ServiceAccountDeployer, "hold", ServiceAccountApp)` go `unmet` → `met`. `ServiceAccountApp` holds `Admin, App, Deployer`; `Deployer` holds `Admin, Deployer`; `Worker` holds `Worker`. `gcp.expected.infra` loses `write(CloudRunV2ServiceWorker)` and `write(InstanceApp)` |
| `aws.expected` (`p45-checks`) | eight `holds:` lines | Each loses `IdentityAccount444455556666`. No verdict changes. `aws.expected.infra`: `IamRoleApp`'s and `IamRoleBatch`'s denies move into `Policy` declarations (Decision 2); `IamRoleBatch` gains `revoke` of its inline `Policy`; `IamRoleWorker` loses `assume(IamRoleDeployer)` (Decision 6); every set gains `account: AwsAccount111111111111`. **Corrected at implementation:** `IamRoleAdmin` and `IamRoleInsights` (`AdministratorAccess` and an unread managed policy, read as `any("*")`) may create roles and users, so the file also gains `IamRoleCreated111111111111` and `IamUserCreated111111111111` ([Created principals](#created-principals)) with the creators' `assume`, `pass` and `grant` on them, and the `holds:` lines of every set that reaches a creator gain both. `expected/aws.p47.infra` has them by hand from this section, and `run_p45.sh --selfcheck` computed `aws.expected` from it. `gcp.p47.infra` has no creator, so no created set |
| States with IAM and a public or partner channel | `qsecure`, `qalone`, `pgq`, `palone`, `pgsecure`, `samples/terraform-queue-secure`, `samples/terraform-pubsub-secure` | Anonymous sets (`IdentityAnyone` with `write` on the open queue; `IdentityAllUsers`), `IdentityAccount<ID>` for the partner queue's account, and `runsAs` and `account` on `Account<ID>` and `Principal<Name>`. `compromise` blocks gain the anonymous set in every `holds:` line, plus the writes it permits. Where these models have `resistsCompromise`, the verdicts do not change: P44 Decision 5 still keeps permissions out of them |
| States with IAM and nothing outside | `cfsecure`, `gsecure`, `aws-serverless`, `aws-eks`, `gcp-cloudrun-sql`, `loki-aws`, `samples/terraform-cloudflare-secure`, `samples/terraform-gcp-secure`, `samples/terraform-memorystore` | `Account` declarations and `account:` on sets and components. No verdict or `holds:` change expected; any difference is reviewed. In `pgq`, the AWS sets with `any("*")` stop reaching the GCP service accounts (P3). **Corrected at implementation:** a state where a set may create a principal also gains the created sets: `aws-eks` and `loki-aws` (`AdministratorAccess`), `qsecure`, `qalone` and `pgq` (`reporter`'s `any("*")`), and `pgsecure`, `palone`, `pgq` (`ServiceAccountCreatedShopSynthetic`, from `ci`'s `roles/owner`) |
| States without IAM | every other state | Byte for byte. **Changed after P47 (2026-12-21):** a state without IAM gains the `Account` declarations and the components' `account` the state gives ([Implemented](#implemented)) |

## Checks

<!-- derived-from #fixes-written-against-these-semantics -->

Written before the implementation, in [`prototype/permissions/p47/`](../prototype/permissions/p47/README.md):

- **`oracle.py`:** an oracle forked from P44's and written from this memo alone. It generates random models in the new language (accounts with `partOf`, `Policy`, `Guardrail`, `revoke`, `grant` on accounts, `anyone` and created sets, account `trusts`) and computes every set block and verdict by an explicit fixpoint.
  - **`P47_NO_RULE=1`:** generates only P44's syntax and computes P44's rules. It must give `diffs 0` against today's binary, which checks that the fork still reads P44 as the binary does.
  - **Default:** on models in P44's syntax, the P47 rules must differ from today's binary on some models (Decision 6; Decision 1 alone changes none, see [Adds and removes](#adds-and-removes)). On models that use the new syntax, today's binary rejects every one.
  - **Mutants:** guardrail ignored; `revoke` read as `grant`; scope ignored; a created set bound by its creator's deny; `grant` lifting denies (P44 Decision 4); a lifted `Policy` keeping its allows (Decision 2 (b)); the anonymous set not held; trust needing both sides (Decision 6 (b)); a guardrail's `over` ignored (Decision 12 (a)); `hold` by pattern counting the sets held from the start (Decision 14 (b)). The `grant-lifts-deny` mutant decides few models because a grant includes revokes ([Adds and removes](#adds-and-removes)). Every mutant changes at least one verdict of `core.infra`, which pins the cases the random models rarely build.
- **`load.py`:** reads a hand-written or generated model and computes its `holds:` lines and verdicts under P47's rules, or P44's with `--p44`. The rows of [Pinned outputs](#pinned-outputs) marked "the P47 oracle computes it" come from it.
- **`checks.py`:** builds the audit probes and the new cases of [Fixes](#fixes-written-against-these-semantics) with the audit labs, imports them, appends their `cannot` lines and runs `verify`. Verdicts are matched by the check's text; a missing verdict counts as a failure.
  - **`--today`:** asserts today's verdicts, to check the script itself.
  - **Default:** asserts the P47 verdicts and lists every case that must flip and every control that must stay.
  - It also checks the S3b and S3c agreement of O8, and that a topic granted to a workload pool gets an external sender running as its set (Decision 15).
- **`expected/`:** the P47 `holds:` lines and verdicts of `p45-checks` (`aws.expected`, `gcp.expected`), and the sets the import must write (`aws.p47.infra`, `gcp.p47.infra`). `run_p45.sh` runs the P45 probes with a binary and diffs against them. `run_p45.sh --selfcheck` computes them with the oracle from `*.p47.infra`.
- **`core.infra`:** hand-written probes of X1, `revoke`, scope, outsiders and created sets, with `// expect:` verdicts. `run_core.sh` checks a binary against them, and `run_core.sh --oracle` checks the oracle.

## Left out of P47

- **The guardrail import** (SCPs, boundaries' ceilings, GCP deny policies): the shape is fixed [here](#guardrails), and the reading comes in the guardrail-import stage (done in P53, [guardrail-import.md](./guardrail-import.md)).
- **Session policies** and `aws:PrincipalArn` wildcards in resource policies.
- **GCP:** organization policy constraints and `iam.roles.update`, which belong to P48.
- **The rest of O11:** the `SourceVpc` deny, a project named by its number, and the missing `_iam_policy` types.
- **Positive requirements** (P52).
- **Reading permissions in `resistsCompromise`** (P44 Decision 5).

## Implemented

<!-- derived-from #semantics -->
<!-- derived-from #decisions -->

P47 is implemented on branch `p47-grant-scope`: the language, solver and checker (commits `6c1cbde` for the types and resolver, and `dda7af0`), the import with S3b and S3c (`b553a14`, `9521e4b`), and these docs. Each item below is a place where this memo was silent or wrong, how the implementation reads it, and why.

**Rules the oracle settles that the memo first left unstated:**

- A revoked `Policy` keeps its allow for a request it does not deny ([Adds and removes](#adds-and-removes), `revoke(P)`). `core.infra`'s `Keeper` pins it.
- `PolicyAccount` fires only when the `Policy` and its set both carry an account and the two differ. A `Policy` with no account lives in its set's account, and its patterns are scoped by that account. A `Guardrail`'s patterns are scoped by its own account; with none, it matches targets anywhere and `over` narrows them ([Scope](#scope)).

**Language and solver:**

- Decision 14: `HeldFromStart` now warns only for a `"hold"` that names a start set. A pattern leaves those sets out, so it can no longer be decided from the start.
- `S creates T` is printed right before the first step that names `T`.
- LSP completion offers the new types and fields from the type table, like every other type. No deed is completed (`grant` was not either), so `revoke` is not.

**Import, AWS:**

- **Which documents become a `Policy`.** A document becomes a `Policy` only when it keeps a `Deny` after reading: `Effect: Deny`, every condition read, and no `NotResource`. A `Deny` the import drops (with a note) leaves the document's statements in the set, as before.
- **A `Policy`'s name and `terraform`.** An inline policy with its own resource (`aws_iam_role_policy`, `aws_iam_user_policy`) takes that resource's name and address. When a role's `inline_policy` block and an `aws_iam_role_policy` of the same name both exist, the resource wins: it has the address drift follows. The copy of a managed policy attached by an attachment resource takes the attachment's address. With no resource, the `Policy` has no `terraform`, and its label is `<owner> on <holder>`, which drift rebuilds from the set. So removing an `aws_iam_role_policy` whose role still has the block renames the `Policy` and drops its address. Drift reports that as a mismatch on the set's `policies`.
- **Adding a `Deny` to a deny-free document** moves its statements into a new `Policy`. Drift then reports two findings: a mismatch on the set's `allow` and `policies`, and the document resource as unmodeled.
- **Revokes** are written only on `Policy` declarations, since the import writes no set's own deny ([Overview](#overview)). A `Delete`, `Detach` or `Put` on a set whose documents hold no deny revokes nothing. A `revoke("*")` pattern in the same statement replaces the names. Grant, revoke and pass are never written across accounts.
- **Created sets** are written for `iam:CreateRole` and `iam:CreateUser` in the creator's own accounts only. IAM acts only in the caller's own account, as [Grant on a set](#grant-on-a-set-and-on-an-account) and [Scope](#scope) say for attach and pass. The creators' `assume`, `pass` and `grant` rows whose resource meets the created ARN pattern are written by name.
- **`iam:PassedToService` limits the whole statement.** A statement with this key under any operator except the `…IfExists` ones and those qualified by `ForAllValues` gives nothing for actions other than `iam:PassRole`, and creates nothing. The IAM condition keys page says the key "applies to only the PassRole action" ([What the providers document](#what-the-providers-document)). The [Condition element page](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html), read on 2026-12-20, says "A context key that is not present in the request is considered a mismatch", and that `ForAllValues` is true when the key is missing. The memo described only a statement that names `iam:PassRole` alone.
- **Who is another account.** The account root in a trust is the `Account` in `trusts`. `"*"` is left out of `trusts` and written as `IdentityAnyone` with the `assume`. Account keys become `AwsAccount<ID>`. Providers become `Provider<Name>`, labelled with the OIDC host or the SAML name.
- **A role or user of another account in a resource policy** is written only when its own allow has a matching item: the exact target, a `"*"` pattern, or `any`. **Changed 2026-12-21 (user's decision: read the principal's own denies):** the item goes into each document of the principal whose allow matches, the set's merged deny-free documents or a `Policy`, and not always into the set's `allow`. The principal's own denies then bind it by the rule that binds its other allows ([Adds and removes](#adds-and-removes)): a `Policy` that denies the request must be revoked, and revoking it also removes the identity allow it held. The [cross-account evaluation page](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html), read 2026-12-21, says "AWS performs two evaluations" and "The request is allowed only if both evaluations return a decision of `Allow`"; in its example, "Because the request is explicitly denied within one of the accounts, the final decision is to deny the request." A `Policy` deny already bound the item before this change. What changed is removal: a role that could delete the document that both allowed and denied the send was read as still sending, through the resource policy's item left in its own `allow`. Now it is not (`a_role_of_another_account_is_bound_by_its_own_denies`). A deny in a separate document that the principal may remove still lets it send, as on AWS (`a_role_of_another_account_that_may_lift_its_deny_still_sends`).
  - **A principal some set may grant** keeps the item in its own `allow`, as before, and gets it even when no document of its allows the request yet. On AWS a grant can attach a document that allows the request without the deny, but the granted `any("*")` is scoped to the principal's own account ([Grant on a set](#grant-on-a-set-and-on-an-account)) and never reaches the channel. Placing the item only in the deny's `Policy` would then read the principal as unable to send: a false "safe" whenever its account also holds a channel of the state, since no `IdentityAccount<ID>` then stands in for the account. "May grant" is read from every set the AWS reading has made: a `grant` that names the principal, or a `grant("*")` or `any("*")` whose scope covers it, in any document, denied or not, under any condition. It errs toward reachable: the item is usable before anyone grants. GCP sets are read after AWS and are not consulted, which changes no verdict: the GCP reading writes no pattern at all (every GCP item names a declaration, or an `Account` for `grant`), and a `grant` of a GCP project, folder or organization covers only declarations within it, never a role of an AWS account. `a_role_of_another_account_that_may_be_granted_a_policy_still_sends` pins it; before this follow-up the import already answered `met` for a principal whose only path was the self-grant.
  - **What stays as it was.** A `Deny` the import does not keep, one with a condition it does not read or with `NotResource`, is dropped with its note, as for an in-account set: toward reachable. The conditions of the principal's matching allow are not compared: the item keeps the resource policy's read conditions only, so a principal allowed only from some network is read as allowed from any. That too errs toward reachable.
- **A queue anyone may send to** still writes `IdentityAccount<ID>` for another account it also names: it is a true reading of the permission. S3b writes no external component for it, because `sendersAll` already admits everyone. **Kept by the user's decision (2026-12-21)**, faithful to the policy text; `a_queue_open_to_anyone_still_writes_the_other_account_it_names` pins it for one statement and for two.
- **Accounts in a state without IAM (2026-12-21, user's decision).** Before, a state with no role, user, service account or grant wrote no `Account`, so a lone topic and the same topic in a state with IAM differed by its `account`. Now every provider of the state gets its accounts from the same attributes as with IAM, whether or not it holds a permission set: an AWS component the action table names (queue, topic, function, instance, database, cache) by the account field of its ARN; S3b's external component `Account<ID>` in `AwsAccount<ID>`, with no `runsAs`, since no set is written; on GCP, every project a resource names, with the ancestry `google_project` and `google_folder` give, and each topic, Cloud Run service, function, instance and Cloud SQL instance in its `project`. A component whose account the state does not give (no ARN, or no `project`) still has none, which leaves it in every pattern's scope, toward reachable; the import writes no note for it, as before. `a_component_has_the_same_account_with_or_without_iam` checks that each component has the same `account` with and without the IAM resources of the AWS and GCP patterns and of `qsecure`. Which components are placed was widened after this (the next item).
- **Every component whose own resource gives its account (2026-12-21, user's decision).** The account no longer depends on the action table. Every declaration of a component (`Component`, or a preset that extends it) lives where its own resource says: an AWS resource by the account field of its `arn`, or by its `owner_id` when it has no ARN (the AWS provider's attribute reference for an internet gateway: "`owner_id` - The ID of the AWS account that owns the internet gateway"; for a transit gateway: "Identifier of the AWS account that owns the EC2 Transit Gateway"; read 2026-12-21); a GCP resource by its `project`, or by the project its `self_link` names. When the two disagree, or neither is there, the component has none: the import invents no id, and none leaves it in every pattern's scope, toward reachable. A part that no resource of its own backs (the primary and the standby of `RdsMultiAz` or `CloudSqlEnterpriseHa`, the nodes of an ElastiCache group, the primary and replica of Memorystore) lives in the account of its role's resource; an Aurora instance has its own ARN. A Cloudflare resource's `account_id` names a Cloudflare account, which is neither, so a Cloudflare component has none. A database preset that is a `Role` is still placed for the scope of its name (a statement names the role, and the solver applies the deed to its parts), but writes no `account`, since a `Role` cannot carry one; its parts do. `RdsSingleAz` is a `Component` and was already placed. Tests: `every_component_whose_own_resource_names_its_account_carries_it`, `an_aws_component_with_no_arn_lives_in_its_owner_and_a_disagreement_gives_none`, `a_gcp_component_with_no_project_lives_in_the_project_of_its_self_link`, `no_account_is_declared_that_nothing_lives_in`.
  - **No `Account` is left that nothing lives in.** Before, `aws-3tier-asg`, `aws-ecs-aurora-redis`, `gcp-global-lb-2region` and `cortex-gcp` declared an `Account` that no line referenced: the database presets (roles) and the forwarding rules made it, and nothing carried it. Their parts and components now do. Re-importing every state of the repository leaves no such `Account`.
  - **Not placed: networks, subnetworks, firewalls, links and roles.** The user's decision named VPCs, subnets, security groups, target groups, GCP networks, subnetworks and firewalls too. The import declares those as `Network`, `Firewall`, `Link` and `Role`, and the language gives `account` only to `Component`, `PermissionSet`, `Policy` and `Guardrail` ([Scope](#scope): "Every set, component, `Policy` and `Guardrail` may carry an `account`"). No deed targets them, so an `account` there would decide no verdict. Writing one would need a language change; that question is left for the user (below).
- **A cross-account name needs both sides (2026-12-21, user's decision).** [Scope](#scope) says the import writes a name across accounts only where both sides allow it; before, a role of account B whose own policy allowed `sqs:SendMessage` on a queue of account A got `write` on it by name though the queue's policy named neither it nor its account. The [cross-account evaluation page](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html), read 2026-12-21: "AWS performs two evaluations"; "The request is allowed only if both evaluations return a decision of `Allow`"; "the resource-based policy in `AccountB` must allow the requester in `AccountA` to access the resource." Now the identity side of a name of a component in another account gives the deed only where the resource side allows that principal:
  - **A queue or a topic:** an `Allow` of its policy (its own `policy` and its policy resources) that names the principal's ARN, its account (`arn:aws:iam::<id>:root` or the bare id; the account's administrators then delegate to principals whose own policies allow), or anyone, under the reading `sendersAll` uses (`open_to_anyone`). The two sides are matched **action by action**, not by deed: a role allowed `sqs:SendMessage` by its own policy and admitted to `sqs:SetQueueAttributes` by the queue's gets nothing, since AWS evaluates each request (each action) on both sides. A KMS key is the exception since P50c: the solver matches the two sides by deed, through the key's `admits` ([data-policies.md](./data-policies.md#implemented-p50c)). The item carries the conditions of both sides; a named statement's read conditions apply (an unread one gets the usual note), and a statement that admits as anyone adds none, as for `IdentityAnyone`. A `Deny` of the resource policy is still not read (toward reachable). When the state does not give the policy, the role's own allow stands, with a note (`the resource policy of <channel> is not in the state; <action> from another account is read as allowed by it`): a policy resource sets the whole policy, so with one its `policy` counts, and without, the channel's own; a null there (a plan writes null for a value known only after apply) or a `policy` that is not JSON is unknown, and `""` is no policy. S3b reads the senders the same way. `a_role_of_another_account_sends_only_where_the_queue_admits_it`, `both_sides_must_allow_the_same_action`, `the_queue_s_condition_binds_the_role_of_another_account`, `a_queue_whose_policy_is_not_in_the_state_is_read_as_admitting_another_account`, `an_unread_condition_of_the_queue_s_side_gets_a_note_and_the_send_stands`.
  - **A function:** a function's resource-based policy may allow `lambda:GetFunction`, `lambda:UpdateFunctionCode` and `lambda:DeleteFunction` ([Lambda, "Supported API actions"](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html)), but the state holds no function's whole policy (`aws_lambda_function` has none, and an `aws_lambda_permission` shows only its own statement), so the import cannot tell, and reads those rows as allowed, with a note: `the resource policy of <function> is not in the state; <action> from another account is read as allowed by it`. `lambda:UpdateFunctionConfiguration` is not in the supported list, so it gives nothing across accounts.
  - **An instance, a database, a cache:** no resource-based policy can allow the rows' actions: the [IAM table of services](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_aws-services-that-work-with-iam.html) says "No" under resource-based policies for EC2, EC2 Instance Connect, RDS, RDS IAM Authentication and ElastiCache; Systems Manager's is "Partial", and its resource policies cover OpsItem groups, parameters and documents only ([`PutResourcePolicy`](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutResourcePolicy.html)), not the instance `ssm:SendCommand` targets. The deed is not written, with a note (`<action> on <component> of another account gives nothing: no resource-based policy can allow it there`). `a_service_with_no_resource_policy_gives_another_account_nothing`.
  - **Roles and users:** unchanged. A cross-account `assume` needs the target's `trusts`, which the solver checks; `grant`, `revoke` and `pass` never cross.
  - **S3b** reads the same two sides: a part whose role lives in another account is a sender only where the channel's policy also allows that role the send, and a policy that names such a role adds its parts only where the role's own policy allows a write action the statement allows. `an_instance_whose_role_lives_in_another_account_sends_only_where_the_queue_admits_it`.
  - **GCP needs no change.** Every GCP item comes from an allow policy on the resource or on a project, folder or organization above it, and a project grant reaches only that project's resources (`projects_under`). That policy is the resource side, and a GCP member has no identity-side policy, so a GCP name across projects is the resource's consent by construction.
  - No state of the repository has a principal named across accounts, so no output changes.
- **A `Deny` in a resource policy is still not read for permission sets**, with the note "a Deny of the resource policy is not read for permission sets"; it could only remove damage. P50b reads it ([data-policies.md, Decision 4](./data-policies.md#decision-4-what-a-resource-policy-gives)).
- **S3b reads `senders` and `sendersAll` through the action table's write rows**, the same rows the permission sets use, so the two readings agree by construction.

**Import, GCP:**

- **Account names.** `GcpProject<Id>` (label: the project ID), `folders/<id>` and `organizations/<id>` (labelled so), `GcpDomain<Domain>` for `user:`, `group:` and `domain:` members, and `GcpWorkloadPool…` or `GcpWorkforcePool…` for federated members, labelled with the pool's path.
- **The compute default service account** (`<number>-compute@developer.gserviceaccount.com`) has an account only when a `google_project` gives that number.
- **`roles/owner` on a folder or organization is `grant` of that `Account`** (O2), though `roles/owner` lacks `resourcemanager.folders.setIamPolicy`. It holds `projects.setIamPolicy`, which applies to every project below. `folders.setIamPolicy` granted on an organization is `grant` of each folder of the state within it.
- **The fallback of O2** (no `google_project` for the project) reads the folder or organization as above the project and writes a note naming it. Since P50 it also does so for a grant over a project in a folder whose parent the state does not give, unless the folder of the grant lies in that one. It writes direct grants on the project, not a `partOf` ([data-policies.md](./data-policies.md#implemented-p50e)).
- **`actAs` at project level** also covers the outside service accounts of that project that some component runs as: the compute default account and another account whose email names the project. Without this, a project-level `roles/iam.serviceAccountUser` would no longer let `ci` update the services that run as the compute default account in `pgsecure`.
- **Created service accounts** are written for `iam.serviceAccounts.create` in every project the member's grant reaches, another project included. Unlike AWS, a GCP grant on another project is a grant in that project.
- **S3c and the permission sets share one reading** of members and of the candidate projects (`state_projects`, `projects_named`), as Decision 15 asks.

**Drift:** drift compares a set's `account` and `policies` and a `Policy`'s `allow`, `deny` and `account`. It does not compare a component's `account`, `anyone`, or `createdBy`: the import derives them, and no edit of one resource changes them alone.

**Checks:**

- `checks.py` gains `aws-6g`: a creator with `Action: "*"` on `"*"` that is denied the delete, `iam:PassRole`, `iam:UpdateAssumeRolePolicy`, `ec2:*`, `lambda:*`, and its own policy edits. The created role escapes the deny, so the check flips `met` → `unmet`. The binary before P47 writes the denied policy edits as a denied `grant` of itself, which gives `met`, and `load.py --p44` agrees. `aws-6h` asks the same state about the created set by name (an error before P47). Without the created set, the oracle's mutant answers `met`.
- The gsecure, pgsecure and qsecure case tables in the Rust tests take their P47 lines from the binary, reviewed by kind of change; the prototypes that made them predate P47.
- `prototype/permissions/audit/t_aws2.py` now expects `aws-91` to be `unmet`, as Decision 13 (a) asks. The audit's rows carry a **P47:** line for each finding fixed here.
- The P44 oracle, `prototype/permissions/oracle.py`, is removed: its rules are `P47_NO_RULE=1` of `p47/oracle.py`, which gives `diffs 0` against the binary before P47 (seeds 4242 and 7).
- Pinned outputs: two rows were wrong and are corrected in place: the created sets, and `c1.infra`'s `cannot(Ro, "hold", "*")` (Decision 14).
- The Rust tests' "mutations" vary inputs (a state or a model edited so the rule's premise no longer holds). They are not code mutants. The oracle's mutants are code mutants.

**Questions the user decided (2026-12-21):** the three questions this section left are settled above: `IdentityAccount<ID>` beside `IdentityAnyone` is kept; accounts are written whether or not the state holds IAM; a cross-account principal's own denies bind it, unless some set may grant it a new document, and its conditions stay unread. Then the two questions that followed: every component whose own resource gives its account carries it, and a cross-account name needs both sides; both are above.

**Questions left for the user:**

- **`account` on networks, firewalls, links and roles.** The decision to place every component named VPCs, subnets, security groups, target groups, GCP networks, subnetworks and firewalls; the import declares them as `Network`, `Firewall`, `Link` (a transit gateway attachment, a VPN) and `Role` (a target group, a backend service, a database preset), which cannot carry `account`. Options: (a) leave them without, since no deed targets them and no verdict changes (today); (b) add `account` to those roots in the language, for the record only, with no meaning to the solver; (c) add it with a meaning, which needs a deed on them first (none is planned).
