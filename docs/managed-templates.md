# Generated templates: AWS managed policies, GCP predefined roles, and the O6 rows (P48)

<!-- derived-from ./audit-permissions-2026-12.md#decisions-taken-2026-12-20 -->
<!-- constrained-by ./iam-import.md#decision-d-managed-managed-policies-not-in-the-table -->
<!-- constrained-by ./iam-import.md#the-action-table -->
<!-- constrained-by ./iam-import.md#reading-a-statement -->
<!-- constrained-by ./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers -->
<!-- constrained-by ./guardrail-import.md#decision-8-the-permissions-boundary -->
<!-- constrained-by ./grant-scope.md#grant-on-a-set-and-on-an-account -->

Status: **implemented (2026-12-21); see [Implemented](#implemented)**. The user took every recommended Decision on 2026-12-21, Decisions 1 to 15, including the ones that change earlier decisions (2, 3, 7, 8, 12), and both open questions as recommended: the restore row reads as option (c), and a ceiling or `Deny` read from the table narrows, with its version and fetch date in a note (Decision 4 (b); the state's copy wins where it exists). The design below describes `07e1764` as "today"; [Implemented](#implemented) says what the crate reads now. The checks in [`prototype/permissions/templates/`](../prototype/permissions/templates/README.md) fail on the `07e1764` release binary for the reason each one states. They pass on the P47 oracle with the declarations this memo says the import must write.

## Implemented

<!-- derived-from #decisions -->

What the crate reads now:

| Table | File | Read by |
|---|---|---|
| AWS managed policies: 1,671 whole default versions, fetched 2026-12-21 | `crates/infracle-core/src/terraform/aws_managed_policies.tsv` (moved from `templates/data/`) | `iam.rs` (`managed_entry`), `iam_aws.rs` (`managed_doc`), S3b `channels.rs`, P53 boundaries |
| GCP predefined roles: the projection of the whole map on the 37 permissions the import reads (role, count, SHA-256 of the full list, the held permissions) | `crates/infracle-core/src/terraform/gcp_predefined_roles.tsv`; the whole map stays in `prototype/permissions/templates/data/gcp-predefined-roles.tsv` | `gcp_roles.rs`, `iam_gcp.rs` (`role_content`), `iam_gcp/deny.rs`, S3c `pubsub.rs` |
| The AWS service reference: the actions and resource types of the 12 services the rows use | `crates/infracle-core/src/terraform/aws_service_reference.tsv` | the Decision 10 test of `iam_actions.rs` |

The generators are `scripts/gen-aws-managed-policies.py`, `scripts/gen-gcp-predefined-roles.py --project` and `scripts/gen-aws-service-reference.py`. `tables.rs` recomputes each table's hash, and the GCP projection from the whole map (Decision 15). The generated model's first line names each table the import read, with its fetch date (`, read with the AWS managed policies fetched 2026-12-21`); a table miss (Decisions 5 and 7) counts as a read. `import --check` compares from line 2, so a regeneration that changes no reading is not stale.

Where the implementation reads this memo more narrowly than its text, or fixes it:

- **The pgsecure row of [Pinned outputs](#pinned-outputs) was wrong.** `google_project_iam_binding.ci_editor` is an authoritative `roles/editor` binding that names only `shop-ci`, so by Decision 12 the Google APIs Service Agent of `shop-synthetic` has no default role: `IdentityCloudservicesShopSynthetic` is written with `allow: []`, as in `t-o6-g5`. The row is corrected below. `palone.expected.infra` and `samples/terraform-pubsub-secure/generated.infra` change too (the same agents and the Decision 9 note).
- **S3c's service-agent reading is gone.** `pubsub.rs` read any role whose id ends in `serviceAgent` as holding publish and consume, because the pages it read left those roles out. The role data lists them, so a service agent role holds what the data says (`roles/pubsub.serviceAgent` holds neither); a name the data lacks holds everything (Decision 7). The P45 sets already read such roles from `HOLDERS`, so S3b and the sets now agree. `prototype/terraform/pg_import.py` keeps the old reading.
- **Decision 10's rule applies to the existing cluster rows.** A row whose resource types do not include the declaration's kind gives nothing on it, so an Allow of `rds:DeleteDBCluster` or `rds:ModifyDBCluster` no longer gives a deed on an `aws_db_instance` (before, only a Deny skipped them). No tracked output changes.
- **An agent's own default role gives it `assume` of itself** where the role holds `cloudbuild.builds.create` or the Deployment Manager permissions, as a service account's token role already does. The hand-written `t-o6-g3` and `t-o6-g4` declarations omit these and `read(PubsubTopicJobs)`; no verdict depends on them.
- **The agents are reached only through their Decision 12 rows** (`cloudbuild.builds.create`, `deploymentmanager.deployments.create` and `.update`), not through a project-wide `iam.serviceAccounts.actAs` or `iam.serviceAccountKeys.create`: they are Google-managed service agents, which take no user-managed keys and are not attached to resources by their users. Editor on a project gives `pass` of the accounts created there, and not of the agents. No tracked verdict depends on this (taken 2026-12-21, the coordinator).
- **The IAM database login is narrowed only for one principal.** A `group:`, `domain:` or principal-set member may hold a listed user, so it keeps `read` and `write`. A service account's database user is matched by its PostgreSQL name (the email without `.gserviceaccount.com`) or its MySQL name (the part before `@`).
- **A `google_project_iam_policy`** removes an agent's default role when one of its bindings of that role, with no condition, does not name the agent. Without the project's number, any member of the agent's domain counts as naming it.
- **Snapshot and backup templates** come from the resource types of the service reference, not one "snapshot ARN": a point-in-time restore matches the database's own ARN and its automated backups (`auto-backup`, `cluster-auto-backup`); `RestoreDBClusterFromSnapshot` also matches an instance's `snapshot`; `ec2:ModifySnapshotAttribute` matches any snapshot of the region, since the state gives no snapshot ids.
- **Tests.** `crates/infracle-cli/tests/terraform_templates.rs` holds 20 tests of these Decisions, including the paths `checks.py` does not reach: a snapshot of a known and an unknown volume, a `Deny` of some and of every copy, an Allow of a cluster row on an instance, `iam.roles.undelete`, and a `google_project_iam_policy` that removes the agent's Editor. On `07e1764` 19 fail and the control on line 1 passes. `iam_gcp.rs` checks the tag of every GCP row against the table of [GCP rows](#gcp-rows) and Decision 12. `drift` and `import -o --check` read `data "aws_iam_policy"` and `data "google_iam_role"` as `import` does: a model generated without the data source differs on the set's `allow`.
- **`o6.py`** reads the projection instead of `gcp_roles.rs`'s `HOLDERS`, and takes the tags of the new rows from Decision 11's table. On the implemented source it counts 89 rows (70 actions), no move left to make, 13 new actions and 1 known nothing, 34 GCP permissions with rows and 37 projected holder lists; problems 0.

## Overview

The audit's Decisions, as the user took them on 2026-12-20, give P48 three items:

- **Decision 2:** "The generated table pins its source and the date, and an ARN matches without its partition."
- **O6 rows:** "each row is checked against a page and tagged page or inference."
- **GCP roles outside the 26 permissions:** "generated role data, like AWS's table."

The import reads three tables today:

| Table | Today | Where |
|---|---|---|
| AWS managed policies, whole documents | 14 documents, read 2026-12-20 | `terraform/iam.rs` (`MANAGED`), `terraform/managed/` |
| GCP: which predefined roles hold each permission of the action table | 29 permissions, each with its list of roles | `terraform/gcp_roles.rs` (`HOLDERS`) |
| The action table | AWS rows tagged `Page` or `Inference`; GCP rows untagged | `terraform/iam_actions.rs`, `terraform/iam_gcp.rs` (`ROWS`) |

All three serve more than the permission sets. S3b reads the managed table for `senders` (`channels.rs`). S3c reads `gcp_roles::holders` for who may publish (`pubsub.rs`). P53 reads the managed table for boundary documents (`iam_aws.rs`, `boundary_document`). A change to any table changes all of those readers ([What changes](#what-changes-per-resource-and-role)).

**What regeneration showed:**

- **AWS.** The guide lists 1,671 managed policies. All 14 documents of today's table match the guide byte for byte, at the same versions. Four policies that tracked states attach are not in today's table: `AmazonEKSClusterPolicy`, `AmazonEKSWorkerNodePolicy`, `AmazonEKS_CNI_Policy` and `CloudWatchLambdaInsightsExecutionRolePolicy`. Each reads as `any("*")` today. With the generated table, each reads as what its document gives. In every tracked state that is no deed, or only `read` and `delete` of queues the role already had ([Pinned outputs](#pinned-outputs)).
- **GCP.** The pages list 2,444 roles and 14,496 permissions. All 29 holder lists of `gcp_roles.rs` equal the generated data exactly. So regenerating the GCP data changes no verdict for any role the pages list. What the data does change:
  - A `roles/…` name that is not on the pages reads as holding nothing today. P46's note then says that the role holds no permission of the table, which the import cannot know (an optimistic reading).
  - A custom role whose stage is `DISABLED`, or which is deleted, still reads as granting its permissions.
  - An organization custom role is not read at all.
- **O6.** Every row of the action table was checked against the Service Authorization Reference's machine-readable files and the API reference page of its action. Of the 75 AWS rows (57 actions), 24 move from inference to page and one from page to inference; every action exists with the resource type its row acts on. Thirteen AWS actions and six GCP permissions are proposed as new rows, and one action as known to give nothing. `prototype/permissions/templates/o6.py` derives these counts from the crate's sources and the memo's table ([O6](#o6-the-rows-checked-against-the-pages)).

The house rule decides every Decision. The import never claims protection the provider does not give. Where the model cannot know a document, it reads the document as giving everything. A pinned copy of a document is a dated fact, and the import says which version and which date it read.

## Sources

The pages were downloaded on 2026-12-21 (UTC) with `curl` or Python's `urllib`, as Markdown where AWS serves it (`<page>.md`, which the page links as "View a markdown version of this page") and as HTML otherwise. Every quote below was searched for in the downloaded copy, with Markdown emphasis and HTML tags removed (`prototype/permissions/templates/quotes.py`). A quote marked *excerpt* is part of a longer sentence. A reading marked *inference* is this memo's own; no page states it.

### AWS managed policies

| Rule | Source and quote |
|---|---|
| The guide is the list of AWS managed policies | "For a list of AWS managed policies for AWS services, see AWS managed policies." The link goes to the guide's `policy-list.html` ([managed and inline policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-vs-inline.html)) |
| An AWS managed policy's ARN | "For example, `arn:aws:iam::aws:policy/IAMReadOnlyAccess` is an AWS managed policy." (same page) |
| What a policy page holds | "Each policy reference page includes the following information:", followed by a list that includes "ARN – The Amazon Resource Name of the policy", "Policy version – The version of the permissions granted by the policy" and "JSON policy document – The policy JSON" ([About the reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/about-managed-policy-reference.html)) |
| A page gives the default version | "Policy version: v1 (default)" and "The policy's default version is the version that defines the permissions for the policy." ([AdministratorAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html); every page has the same two lines) |
| AWS changes managed policies | "You cannot change the permissions defined in AWS managed policies. If AWS updates the permissions defined in an AWS managed policy, the update affects all principal identities (users, groups, and roles) that the policy is attached to." ([About the reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/about-managed-policy-reference.html)) |
| A change is a new version | "when AWS makes changes to an AWS managed policy, the changed policy doesn't overwrite the existing policy. Instead, IAM creates a new version of the managed policy." (*excerpt*, [Versioning IAM policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html)) |
| Changes mostly add | "In most cases, we add permissions to a policy." "When we remove permissions from a policy, we set the policy to a deprecated state and make a new one available." ([About the reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/about-managed-policy-reference.html)) |
| Deprecated policies leave the guide but keep working | "A deprecated policy has the following characteristics:", followed by a list that includes "It is removed from this guide.", "Permissions continue to work for all currently attached identities." and "It cannot be attached to any new identities." (same page) |
| Partitions | "A partition is a group of AWS Regions. Each AWS account is scoped to one partition." The page lists `aws`, `aws-cn` and `aws-us-gov` ([ARN format](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html)). "You cannot delegate access between accounts in different partitions." ([IAM identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html)) |
| The guide does not cover China | "This documentation is not yet available in your Region. To view the Amazon managed policies available in your Region, open the IAM console at https://console.amazonaws.cn/iam/." ([China copy of the guide](https://docs.amazonaws.cn/en_us/aws-managed-policy/latest/reference/about-managed-policy-reference.html); its table of contents holds this one page) |
| GovCloud uses its own ARN prefix | "When you create policies, use the AWS GovCloud (US) resource ARN prefix." ([GovCloud IAM](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/govcloud-iam.html)). The GovCloud guide has no page on AWS managed policies |
| A state can hold a policy's document | `data "aws_iam_policy"`: "`policy` - Policy document of the policy." (`hashicorp/terraform-provider-aws`, `website/docs/d/iam_policy.html.markdown`) |

### The Service Authorization Reference

| Rule | Source and quote |
|---|---|
| The machine-readable files are official | "AWS provides service reference information in JSON format to streamline the automation of policy management workflows. With the service reference information, you can access available operations, actions, resources, and condition keys across AWS services from machine-readable files." The page names `https://servicereference.us-east-1.amazonaws.com/` as an entry point ([service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)) |
| They lag | "Changes to the service reference information may take up to 24 hours to be reflected in the list of metadata for the service." (same page) |
| They do not say what an action does | Each action has `Name`, `Resources` and `Annotations.Properties` (`IsList`, `IsPermissionManagement`, `IsTaggingOnly`, `IsWrite`). There is no description field, so a level never decides a deed (as P45's [D-table](./iam-import.md#decision-d-table-the-action-tables-scope-and-where-it-lives) says) |

### Google Cloud roles

| Rule | Source and quote |
|---|---|
| One page per service lists roles and permissions | The index links 362 service pages. Each page has a roles table (each role, then its permissions) and a permissions table (each permission, then every role that holds it, of any service) ([roles and permissions index](https://docs.cloud.google.com/iam/docs/roles-permissions)) |
| Basic roles | "The basic roles in IAM are Admin (roles/admin), Writer (roles/writer), and Reader (roles/reader). IAM also has three legacy basic roles that existed prior to the introduction of IAM: Owner (roles/owner), Editor (roles/editor), and Viewer (roles/viewer)." ([roles overview](https://docs.cloud.google.com/iam/docs/roles-overview)) |
| Legacy basic roles give more than their permissions | "When you grant a legacy basic role to a principal, the principal gets all of the permissions in the role. The principal also gets any permissions that services provide to principals with legacy basic roles—for example, permissions gained through Cloud Storage convenience values and BigQuery special group membership." (same page) |
| Custom role stages | "Most launch stages are informational, and help you keep track of whether each role is ready for widespread use. Additionally, the DISABLED launch stage lets you disable a custom role." ([custom roles](https://docs.cloud.google.com/iam/docs/creating-custom-roles)) |
| A disabled custom role grants nothing | "When a role is disabled, any role bindings related to the role are inactivated, meaning that granting the role to a user has no effect." (same page) |
| A deleted custom role grants nothing | "Deleted roles are suspended and cannot be used to create new role bindings in allow policies. Existing role bindings that include the deleted role have no effect." (same page) |
| Updating a custom role | `projects.roles.patch`: "Updates the definition of a custom Role." ([roles.patch](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.roles/patch)) |
| Custom roles in Terraform | `google_project_iam_custom_role` and `google_organization_iam_custom_role`: "`permissions` (Required) The names of the permissions this role grants when bound in an IAM policy." "`stage` - (Optional) The current launch stage of the role." "`deleted` - (Optional) The current deleted state of the role." `id` is `projects/{{project}}/roles/{{role_id}}` or `organizations/{{org_id}}/roles/{{role_id}}` (`hashicorp/terraform-provider-google`, `website/docs/r/`) |
| A state can hold any role's permissions | `data "google_iam_role"`: "`name` (Required) - The name of the Role to lookup in the form `roles/{ROLE_NAME}`, `organizations/{ORGANIZATION_ID}/roles/{ROLE_NAME}` or `projects/{PROJECT_ID}/roles/{ROLE_NAME}`" and "`included_permissions` - specifies the list of one or more permissions to include in the custom role" (`website/docs/d/iam_role.html.markdown`) |

### Pages read for the O6 rows

The quotes for each row are in [the AWS table](#aws-rows) and [the GCP table](#gcp-rows). The pages:

- AWS API references (Markdown): STS `AssumeRole`; IAM `PutRolePolicy` and the 26 other IAM actions of the table; SQS (7), SNS (5), Lambda (5), Systems Manager (5), EC2 Instance Connect (2), EC2 (8), RDS (14), ElastiCache (3), RDS Data `ExecuteStatement`. The URL pattern is `https://docs.aws.amazon.com/<guide>/latest/APIReference/API_<Action>.md`.
- AWS user guides: EC2 user data, the EC2 serial console prerequisites, the Aurora Data API, and Systems Manager Automation setup.
- The service reference JSON of `sts`, `iam`, `sqs`, `sns`, `lambda`, `ssm`, `ec2-instance-connect`, `ec2`, `rds`, `rds-db`, `rds-data` and `elasticache`.
- Google: the Cloud SQL Admin API (`users.update`, `instances.export`, `instances.import`); Compute Engine (`instances.setServiceAccount`, Linux startup scripts, adding SSH keys); Cloud SQL IAM authentication and IAM users; Cloud Build (the default service account, IAM roles); Deployment Manager (access control, `deployments.insert`); IAM (`roles.patch`, custom roles).

Requests that failed, and what was used instead:

- `roles.list` of the IAM API answered `403 PERMISSION_DENIED` without credentials. The roles and permissions reference pages were used instead ([Decision 6](#decision-6-the-source-and-storage-of-gcp-roles)).
- `elasticache:Connect` has no API page (`API_Connect` is 404). It is a permission only. Its service reference entry gives the resources `replicationgroup`, `serverlesscache` and `user`.
- The ElastiCache Service Authorization Reference page was downloaded, but its description of `Connect` was not found in the HTML.
- No page says whether an AWS managed policy has the same document in `aws-cn` or `aws-us-gov` ([Open questions](#open-questions)).

## What changes, per resource and role

<!-- constrained-by ./iam-import.md#what-is-left-as-a--note -->

| Input | Today | After P48 (recommended options) |
|---|---|---|
| An attached AWS managed policy whose ARN is in the guide, in the `aws` partition | Its document if it is one of the 14, else `any("*")` with a note | Its document from the generated table, at the version the table pins ([Decisions 1](#decision-1-the-source-of-aws-managed-policies), [2](#decision-2-the-whole-set-as-generated-data)) |
| The same in `aws-cn` or `aws-us-gov` | `any("*")` with a note (no ARN of those partitions matches) | `any("*")` with a note naming the partition, unless the state holds the document ([Decision 3](#decision-3-partitions)) |
| A managed policy whose document the state holds (`data.aws_iam_policy` with that `arn`) | The data source is dropped by the state reader | The state's document, whatever the partition, before the table ([Decision 4](#decision-4-pinned-versions-and-the-states-own-copy)) |
| A managed ARN in neither the state nor the table (deprecated, a wrong path, a later policy) | `any("*")` with a note | Unchanged ([Decision 5](#decision-5-a-policy-outside-the-table)) |
| A managed policy with a `Deny` (47 in the guide, such as `AWSDenyAll`) | `any("*")` with a note, so it allows everything | A `Policy` of its own (P47 Decision 2), its deny read under Decision 16 |
| A permissions boundary that is an AWS managed policy | A ceiling only for the 14; otherwise no ceiling, with a note (P53 Decision 8) | A ceiling for every policy the table or the state gives |
| S3b `senders` | A known policy's statements; an unknown one "allows every send" | The same rule with the larger table |
| A GCP predefined role on the pages | The roles of `gcp_roles.rs` per permission | The same lists, now generated ([Decision 6](#decision-6-the-source-and-storage-of-gcp-roles)) |
| A `roles/…` name not on the pages | Holds no permission of the table; P46's note says so | Holds every permission of the table, with a note ([Decision 7](#decision-7-a-predefined-role-outside-the-data)) |
| `google_project_iam_custom_role` | Its `permissions`, whatever its `stage` or `deleted` | Its `permissions` when it is active; nothing when `DISABLED` or deleted, and `iam.roles.update` or `undelete` on it gives `grant` of its holders ([Decision 8](#decision-8-custom-roles)) |
| `google_organization_iam_custom_role` | Not read: "the content of … is not in the state", every permission | Read like a project custom role |
| `data.google_iam_role` | Dropped | Its `included_permissions`, before the generated data ([Decision 8](#decision-8-custom-roles)) |
| The action table | AWS rows tagged; GCP rows untagged; the O6 actions missing | Every row tagged by [Decision 10](#decision-10-page-or-inference)'s rule; the rows of Decisions [11](#decision-11-new-aws-rows), [12](#decision-12-new-gcp-rows-and-googles-default-grants) and [13](#decision-13-cloudsqlinstanceslogin) |

## Decisions

Each Decision lists its options with their cost and gives a recommendation. Every recommendation is the semantically correct option, never the quick one. **A Decision that changes something the user decided earlier says so in bold at its top.** The affected Decisions:

- **Decision 3** changes the taken form of the audit's Decision 2 ("an ARN matches without its partition").
- **Decision 7** changes P45 [D-unmapped](./iam-import.md#decision-d-unmapped-unknown-actions-and-wildcards) and P46's GCP note, and S3c's reading of an unknown role.
- **Decision 12** extends P45 [D-principals](./iam-import.md#decision-d-principals-which-principals-become-sets) with two accounts Google creates.
- **Decision 8** changes how P45 reads custom roles ([What is left as a note](./iam-import.md#what-is-left-as-a--note)).
- **Decision 2** changes the outcome P45 [D-managed](./iam-import.md#decision-d-managed-managed-policies-not-in-the-table) chose for `CloudWatchLambdaInsightsExecutionRolePolicy` ("qsecure's `reporter` stays out of the table").
- **Decision 14** narrows what some denies cover under P53 [Decision 16](./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers).

### Decision 1: the source of AWS managed policies

| Option | Official | What it gives | Cost |
|---|---|---|---|
| **(a) The AWS Managed Policy Reference Guide: `toc-contents.json` and each policy's Markdown page** | yes: AWS documentation, linked from the IAM User Guide as the list | 1,671 policies, each with ARN, type, creation and edit time, default version and the document. No credentials needed | A parser for the page's shape, which fails loudly on a change |
| (b) `aws iam list-policies --scope AWS` and `get-policy-version` | yes: the IAM API | The same, every version, in the caller's partition | AWS credentials in the generator. A CI job cannot run it without an account |
| (c) Community datasets (MAMIP, `iam-dataset`) | no | The same, sometimes with history | A third party between AWS and the table |

**Recommended: (a).** It needs no credentials, and its Markdown has a stable shape. `scripts/gen-aws-managed-policies.py` reads it ([Pinned outputs](#pinned-outputs)). (b) stays possible as a cross-check by someone with an account, and is the only official source for `aws-cn` and `aws-us-gov` ([Decision 3](#decision-3-partitions)). (c) is not used.

### Decision 2: the whole set, as generated data

**This changes the outcome P45 [D-managed](./iam-import.md#decision-d-managed-managed-policies-not-in-the-table) chose: "qsecure's `reporter` stays out of the table, or its senders change too." Under this Decision its policy is in the table, so its senders change.**

| Option | Effect | Cost |
|---|---|---|
| **(a) Every policy the guide lists (1,671, 4.27 MB of minified documents)** | A managed policy reads as its document unless it is deprecated, newer than the table, or misspelled. The 47 documents with a `Deny` are read as denies | 4.3 MB in the binary as text. Parsed lazily, by ARN |
| (b) The policies that the repository's states and tests attach (18) | No change for the repository | Any other state keeps the `any("*")` false alarms the audit counted ("5 of 45 sets") |
| (c) By type: job-function and AWS managed policies only, without the 625 service-role and service-linked-role policies | 1,046 policies | The cut has no source. A service role in a state may attach a service-role policy (`AWSLambdaBasicExecutionRole` is one) |

**Recommended: (a).** The audit's P1 counted `any("*")` as the largest source of false alarms, and only the whole set removes it. The size is that of the data. Compression would add a dependency for no change in meaning, and is left to the implementation.

The 388 service-linked role policies attach only to service-linked roles. The import declares no set for `aws_iam_service_linked_role` today, so they are inert. They are kept in the table, since leaving them out is a cut without a source.

### Decision 3: partitions

**This changes the taken form of the audit's Decision 2, "an ARN matches without its partition".**

The guide gives every ARN in the `aws` partition. Its China copy says the documentation "is not yet available in your Region" and sends the reader to the console. No page says that a policy of the same name has the same document in `aws-cn` or `aws-us-gov`. Of the 1,671 documents, 980 hold a literal `arn:aws:` in a resource or a condition. Read unchanged in another partition, those statements match nothing there.

| Option | Effect | Cost |
|---|---|---|
| (a) The taken form: match without the partition, read the `aws` document unchanged | The 980 documents with a literal `arn:aws:` silently give less in `aws-cn` and `aws-us-gov`. That is optimistic | none |
| (b) Match without the partition, and rewrite `arn:aws:` to the attachment's partition in `Resource`, `NotResource` and condition values | Right if the other partition's document is the `aws` one with its prefix changed, which no page states (*inference*). A policy that lags or differs in the other partition is read wrongly, in either direction | A rewrite, and a note on each set that the content is inferred |
| **(c) Only the `aws` partition matches the generated table. In another partition, a managed ARN reads as `any("*")` with a note naming the partition, unless the state holds the document ([Decision 4](#decision-4-pinned-versions-and-the-states-own-copy))** | Never claims what the partition's document might not say. A user in China or GovCloud gets the exact reading by adding `data "aws_iam_policy"` for each managed policy | False alarms in other partitions until that data source is added |

**Recommended: (c).** It is the only option that does not assume a document no page publishes. (b) is the closest faithful form of the taken wording, if the user prefers it to (c): it keeps the partition-free match, and the note states the inference. Under (a), a GovCloud role with `AmazonS3ReadOnlyAccess` would read the same as under (b). But a policy whose resources name `arn:aws:sqs:…` would give nothing. That is a silent miss, which the house rule forbids. No tracked state is outside `aws`, so (b) and (c) differ only in the checks ([`t-mp-08`](#checks)).

The ARN must otherwise match exactly, path included. `arn:aws:iam::aws:policy/AWSLambdaBasicExecutionRole` (no `service-role/`) is not the policy `arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole`, and AWS would refuse to attach it. A match by name alone would read a document AWS never attached ([`t-mp-07`](#checks)).

### Decision 4: pinned versions and the state's own copy

A table entry is the default version on the day the generator ran. AWS changes managed policies ("In most cases, we add permissions"). A stale entry then reads fewer allows than AWS gives, which is optimistic. If AWS removed permissions, it deprecates the policy and makes a new one instead. Two uses are sensitive in the protective direction: a `Deny` that a later version drops, and a boundary ceiling that a later version widens. Both claim protection that AWS no longer gives.

| Option | Effect | Cost |
|---|---|---|
| (a) Pin and regenerate at each release; say nothing in the output | Silent staleness | none |
| **(b) Pin; the state's `data.aws_iam_policy` document (`arn`, `policy`) wins over the table; every set that reads a table document carries a note naming the version, its edit time and the table's fetch date; the generated model's header names the table's fetch date** | The exact document wherever the state holds it, in any partition. Elsewhere the reading is dated and visible | The state reader keeps one more data source. One note per document |
| (c) A table document older than N days reads as unknown (`any("*")`) | Every table document eventually becomes a false alarm | An arbitrary N |

**Recommended: (b).** A document in the state is what AWS returned at plan time, so it is the faithful source. A table document is a dated fact, and the note makes the date visible. A boundary ceiling or a `Deny` from the table is still read (P53 Decision 8 as taken), since the provider gives exactly that document at that date. [Open questions](#open-questions) asks whether table-sourced ceilings and denies should need the state's copy.

The data source carries the document, not the version. When the state's document differs from the table's, the import reads the state's and notes that the table's version is not the attached one. `drift` compares the sets, not the data source.

### Decision 5: a policy outside the table

The user took Decision 2 as "keep `any("*")` for the rare remainder". This Decision only names what the remainder is.

| Option | Effect |
|---|---|
| **(a) `any("*")` with a note, as today, for a managed ARN in neither the state nor the table: a deprecated policy (removed from the guide but still working where attached), a policy newer than the table, a wrong path, another partition (Decision 3)** | Reading unknown content as everything is the sound choice (the audit's words) |
| (b) Read as nothing, with a note | A deprecated `AdministratorAccess`-like policy looks harmless |

**Recommended: (a), unchanged.** The note says which case applies when the import can tell. A wrong path is detected when another path of the table has the same name. Another partition is detected from the ARN. Otherwise the note says the ARN is not in the table and gives the table's fetch date.

### Decision 6: the source and storage of GCP roles

| Option | Official | Cost |
|---|---|---|
| **(a) The IAM roles and permissions reference pages: the index and its 362 service pages; the role→permission map is the inverse of the permissions tables, joined with the roles tables, cross-checked both ways** | yes | 212 MB of HTML to read. A parser that fails on an unknown cell shape |
| (b) `roles.list` (`GET https://iam.googleapis.com/v1/roles?view=FULL`) | yes | Credentials: the call answered `403 PERMISSION_DENIED` without them on 2026-12-21 |
| (c) Community datasets | no | A third party |

**Recommended: (a).** It is what `gcp_roles.rs` was built from by hand, and the generated data reproduces all 29 of its lists exactly. The basic roles have no roles table of their own, so they come only from the permissions tables. That is why the inverse is the primary map.

Storage:

| Option | Effect | Cost |
|---|---|---|
| (a) The whole map in the binary (7.6 MB) | Any future row needs no regeneration | 7.6 MB, of which the import uses the permissions of the action table only |
| **(b) The whole map in the repository (`prototype/permissions/templates/data/gcp-predefined-roles.tsv`, later next to the generator). The binary gets a generated projection: each role, its permission count and the SHA-256 of its full list, and the permissions of the action table it holds. A test recomputes the projection from the whole map** | The import knows every role, so [Decision 7](#decision-7-a-predefined-role-outside-the-data) can tell "known, holds none" from "unknown". A new row regenerates the projection from the file, not from the web | Two files kept in step by a test |

**Recommended: (b).** The projection is exact for the import's purpose. The count and hash let a reviewer see which roles changed on regeneration.

### Decision 7: a predefined role outside the data

**This changes P45 [D-unmapped](./iam-import.md#decision-d-unmapped-unknown-actions-and-wildcards) ("A GCP predefined role that holds none of the table's permissions gives nothing, with no note") and P46's GCP note. It also changes S3c, which reads an unknown role as no publisher.**

Today a `roles/…` name that no list holds reads as holding nothing, and P46's note (`iam_gcp.rs`) says the role `holds no permission of the action table; read as giving nothing`. For a name the pages do not list, the import cannot know that: the role may be newer than the data, or the pages may be incomplete.

| Option | Effect |
|---|---|
| (a) As today: nothing, and a note that claims it holds nothing | Optimistic for a role newer than the data |
| **(b) A role the data lists reads as its permissions (P46's note stays for one that holds none of the table's). A `roles/…` name the data does not list reads as holding every permission of the table, with a note naming the data's fetch date. That is how an unread custom role already reads. S3c reads such a role as a publisher, with the same note** | Unknown content reads as everything, as Decision 2 does for AWS |
| (c) An unknown role reads as the union of the roles of its service prefix | A guess with no source |

**Recommended: (b).** No tracked state grants a role the data does not list. The 15 roles granted across them are all on the pages.

### Decision 8: custom roles

**This changes how P45 reads custom roles: today `google_project_iam_custom_role` is read whatever its stage, and organization custom roles not at all.**

| Option | Effect |
|---|---|
| (a) As today | A disabled or deleted role still grants (pessimistic). An organization role reads as every permission (pessimistic) |
| **(b) Read `google_project_iam_custom_role` and `google_organization_iam_custom_role` by `id`, with `permissions`, `stage` and `deleted`. An active role gives its permissions. A `DISABLED` or deleted role gives nothing to its members, and a member that holds `iam.roles.update` (or `iam.roles.undelete`, for a deleted one) on the role's project or organization gets `grant` of each member ([Decision 12](#decision-12-new-gcp-rows-and-googles-default-grants)). `data.google_iam_role`'s `included_permissions` gives the permissions of any role it names, before the generated data. A role in none of these reads as today: every permission, with a note** | Exact where the state shows the role. The pages say a disabled role's bindings "are inactivated" and a deleted role's "have no effect" |

**Recommended: (b).** Re-enabling a role is a route, so the stage alone does not protect. Holders of `iam.roles.update` keep the route ([`t-gr-05`](#checks)). A permission in a custom role that the generated data does not list is read by name like any other. A name of no row gives nothing, as today.

### Decision 9: basic roles

| Option | Effect |
|---|---|
| **(a) The six basic roles are read like any role of the data: `roles/owner` 14,320 permissions, `roles/editor` 12,625, `roles/viewer` 6,403, `roles/admin` 14,385, `roles/writer` 12,662, `roles/reader` 6,419** | Exact for the permissions the pages list. The extra access that legacy basic roles get through Cloud Storage convenience values and BigQuery special group membership is in services the import does not model (P50); a note names it on a set granted a legacy basic role |
| (b) Basic roles read as every permission | Wider than the pages, with no source |

**Recommended: (a).** `roles/admin` and `roles/writer` are already in today's lists (`roles/admin` holds `iam.serviceAccounts.actAs`, for example). P45's sources table said "The page does not say whether Editor has `actAs` or `setIamPolicy`". The data settles it: Editor holds `iam.serviceAccounts.actAs` and `iam.serviceAccountKeys.create`, and not `resourcemanager.projects.setIamPolicy`.

### Decision 10: page or inference

| Option | Rule |
|---|---|
| (a) A row is "page" when its action exists in the service reference with a matching resource type | Existence is not effect. `ec2:ModifyInstanceAttribute` exists on `instance`, yet that it takes the instance over is a reading |
| **(b) A row is "page" only when a quoted sentence of the action's API page or user guide states the effect that gives the deed. A chain of steps is "inference", with each premise quoted. Every row must also exist in the service reference (AWS) or the generated role data (GCP) with the resource type it acts on; a test checks it against the pinned JSON** | What the user took: "each row is checked against a page and tagged page or inference" |

**Recommended: (b).** The service reference is the check of existence and resource type. A row whose resource types do not include the declaration's kind gives nothing on it. That is the same rule as P53's `cluster_only` (Decision 16, "the rows are those whose action can act on X's resource type").

### Decision 11: new AWS rows

<!-- constrained-by ./audit-permissions-2026-12.md#o6-missing-rows-on-kinds-the-import-declares -->

| Action | Proposed | Tag | Why |
|---|---|---|---|
| `ssm:CreateAssociation` | `write` on instances | page | "A State Manager association defines the state that you want to maintain on your managed nodes." "If the software isn't installed, then State Manager installs it." Installing software on the node changes its code |
| `ssm:UpdateAssociation` | `write` on instances | inference | "You can update the association name and version, the document version, schedule, parameters" (*excerpt*); pointing an existing association at another document runs it on that association's targets, which may be any node |
| `ssm:StartAutomationExecution` | nothing (on the known-nothing list) | page | "If you don't specify an assume role, Automation uses the context of the user who invoked the automation." With an assume role, it is `iam:PassRole`, which already reads |
| `ec2-instance-connect:SendSerialConsoleSSHPublicKey` | `write` on instances | inference | "Pushes an SSH public key to the specified EC2 instance. The key remains for 60 seconds, which gives you 60 seconds to establish a serial console connection to the instance using SSH." The console's login needs a password-based user or GRUB set up on the instance, which the state does not show; read toward reachable |
| `rds:RestoreDBInstanceFromDBSnapshot`, `RestoreDBInstanceToPointInTime`, `RestoreDBClusterFromSnapshot`, `RestoreDBClusterToPointInTime` | `read` of the database whose snapshots or backups they name | inference | "Creates a new DB instance from a DB snapshot." The restored copy holds the data. Its master password can be handed to Secrets Manager in the same call (`ManageMasterUserPassword`: "Specifies whether to manage the master user password with AWS Secrets Manager in the restored DB instance."), and secrets are read as held (P50, X2), as for `rds-data` below. `ModifyDBInstance` on the copy is a second way ("The new password for the master user."). Changed since P50d: [data-policies.md, Decision 10](./data-policies.md#decision-10-restore-and-the-data-api) |
| `rds:ModifyDBSnapshotAttribute`, `ModifyDBClusterSnapshotAttribute`, `rds:CopyDBSnapshot` | `read` of the database | inference | "Adds an attribute and values to, or removes an attribute and values from, a manual DB snapshot." Sharing the `restore` attribute with an account the attacker holds lets that account restore it |
| `rds-data:ExecuteStatement` | `read` and `write` of an Aurora cluster (resource type `cluster` only) | page for the effect, inference for the credential | "Runs a SQL statement against a database." "Data API uses database credentials stored in AWS Secrets Manager." Secrets are not modeled (P50, X2), so the credential is read as held. Changed since P50d: [data-policies.md, Decision 10](./data-policies.md#decision-10-restore-and-the-data-api) |
| `ec2:CreateSnapshot`, `ec2:ModifySnapshotAttribute` | `read` of the instance whose volumes they name | inference | "Creates a snapshot of an EBS volume". "Adds or removes permission settings for the specified snapshot." The instance's data is on its volumes |

**The restore rows.** No restore call takes a new master password (`RestoreDBInstanceFromDBSnapshot` has no `MasterUserPassword` parameter). What the call does take is `ManageMasterUserPassword`, which hands the copy's password to Secrets Manager. So the row's whole content is how the copy's password is read.

| Option | Effect |
|---|---|
| (a) Restore gives nothing: the copy is a new database the model does not hold | Misses the documented route to the data (the audit's `aws-44`, `real = unmet`) |
| (b) Restore gives `read` only with a second row that resets the copy's password: `rds:ModifyDBInstance` on an ARN that covers some copy (`db:*`, or a pattern) | Faithful to the two calls. A secret in Secrets Manager is still not read (P50) |
| **(c) Restore gives `read` on its own: the call may set `ManageMasterUserPassword`, and a secret is read as held, as for `rds-data` below and P50's X2 reading** | Pessimistic: it never claims the copy unreadable. It may say `unmet` for a caller who cannot read the secret |

**Recommended: (c).** The model reads no secret, so it cannot know the caller lacks `secretsmanager:GetSecretValue` on the copy's secret. A reading that needs that fact would claim protection the provider does not give. `t-o6-a3` follows (c). Under (b) it would be a control that stays `met`. Once P50 models secrets, (c) narrows to (b) or to the secret's readers. **It has, since P50d (2026-12-23):** a restore creates the set of who opens the copy and gives no `read` on its own, and `rds-data:ExecuteStatement` needs a secret its caller may read ([data-policies.md, Decision 10](./data-policies.md#decision-10-restore-and-the-data-api)). `t-o6-a3` is `met` again.

A snapshot or backup row matches its `Resource` against the snapshots of the declaration, whose names the state does not give. It is read as `rds-db:connect` is (P46): an Allow covers the database when **some** snapshot ARN of it matches (`arn:<p>:rds:<region>:<account>:snapshot:*`, `cluster-snapshot:*`), and a Deny covers it only when it covers every one. The EC2 rows match the instance's volume IDs (`root_block_device`, `ebs_block_device`, `aws_volume_attachment`). An instance whose volumes the state does not give is matched as "some volume", with a note.

The deeds of a snapshot row are `read`, not `delete`. `DeleteDBInstance`'s page says "manual DB snapshots of the DB instance aren't deleted"; deleting snapshots harms no live data.

### Decision 12: new GCP rows and Google's default grants

<!-- constrained-by ./audit-permissions-2026-12.md#o6-missing-rows-on-kinds-the-import-declares -->

**Option (b) below extends P45 [D-principals](./iam-import.md#decision-d-principals-which-principals-become-sets): it writes a set for an account that no resource of the state names, the Google APIs Service Agent and the legacy Cloud Build service account, with the role Google grants it by default.**

| Permission | Proposed | Tag | Why |
|---|---|---|---|
| `iam.roles.update` | `grant` of each set a custom role of that project or organization is granted to, and `revoke`-free (a custom role holds no deny) | page | "Updates the definition of a custom Role." Adding permissions to a role adds them to every member. This is the GCP form of `iam:CreatePolicyVersion` (P45: `grant` of each holder) |
| `iam.roles.undelete` | `grant` of each member of a deleted custom role | inference | A deleted role's bindings "have no effect"; undeleting restores them |
| `cloudbuild.builds.create` | `assume` of the project's legacy Cloud Build service account (an identity) | page, with the default grant quoted | "Depending on your organization's settings, Cloud Build may use the Compute Engine default service account or the legacy Cloud Build service account to execute builds on your behalf." "Any user with the Cloud Build Editor role can update a trigger as long as the trigger is using the Cloud Build legacy service account." For the Compute Engine default or a chosen account, `actAs` is needed, which already gives `pass` |
| `deploymentmanager.deployments.create`, `.update` | `assume` of the project's Google APIs Service Agent (an identity) | page | "To create other Google Cloud resources, Deployment Manager uses the credentials of the Google APIs Service Agent to authenticate to other APIs." |
| `cloudsql.instances.login` | `read` and `write` of the instance ([Decision 13](#decision-13-cloudsqlinstanceslogin)) | page for the permission, inference for the privileges | |

**Google's default grants.** Two of these rows act as an account Google creates and grants by itself, outside any state:

- "The Google APIs Service Agent is automatically granted the Editor role at the project level". Its email is `[PROJECT_NUMBER]@cloudservices.gserviceaccount.com`. A later page gives a condition: "if your project was created before April 2026 or if you enable the Cloud Deployment Manager API". The reading stays, and since P51c its note gives the condition ([compute-roles.md, Decision 11](./compute-roles.md#decision-11-googles-default-accounts)).
- "If your project settings allow the use of the legacy Cloud Build service account, the legacy service account is granted the Cloud Build Service Account role (roles/cloudbuild.builds.builder) for the resources in the project." Its email is `PROJECT_NUMBER@cloudbuild.gserviceaccount.com`.

| Option | Effect |
|---|---|
| (a) The rows give nothing, with a note | Misses a documented escalation (a Deployment Manager editor acts as the project's Editor) |
| **(b) Each is an identity named by D-names after its project (`IdentityCloudservices<Project>`, `IdentityCloudbuild<Project>`), holding its documented default role on the project, joined with the grants the state gives it. The default role is left out when the state holds an authoritative binding of that role on the project (`google_project_iam_binding` or `google_project_iam_policy`) that does not name the account. Its email needs the project number, which comes from `google_project`; without it the identity is still written, once per project, with a note that its email is unknown** | Faithful to the pages. An authoritative binding is the only state that shows the default was removed |
| (c) Only the grants the state shows | Loses the default grant, which a state rarely holds |

**Recommended: (b).** It is the only option that reads both what the page says Google grants and what the state shows was removed ([`t-o6-g4`](#checks), [`t-o6-g5`](#checks)). It adds identities, and those are a kind P45 already has. The Deployment Manager page carries a deprecation banner. The row stays while the service accepts the call.

### Decision 13: `cloudsql.instances.login`

"With IAM database authentication, a principal requires the cloudsql.instances.login permission to log in to an instance". A new IAM database user "is granted no privileges on any databases, by default" and needs a `GRANT`, which the state does not show.

| Option | Effect |
|---|---|
| (a) Nothing: the database decides, as P45 reads `cloudsql.instances.connect` | Misses a login whose user holds privileges |
| **(b) `read` and `write`, as `rds-db:connect` (P46: "some user"). When the state lists the instance's IAM users (`google_sql_user` of type `CLOUD_IAM_USER`, `CLOUD_IAM_SERVICE_ACCOUNT` or `CLOUD_IAM_GROUP`) and none of them is the member, the row gives nothing for that member. A group user counts for any member, since membership is not in the state** | The same reading as AWS's IAM database login. Narrowed only by what the state proves |
| (c) Only for members the state lists as IAM users | A state without `google_sql_user` would never give the deed |

**Recommended: (b).** `cloudsql.instances.connect` keeps giving nothing. It opens the connection only, and the network check reads the connection (P45's row).

### Decision 14: the new rows and Decision 16

**This narrows what some denies cover, by the rule of P53 [Decision 16](./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers), which the user took for identity denies too.** A deny writes `d(X)` only when it covers every row that gives `d` on `X`'s kind. Each new row joins a (deed, kind) group, so a deny that covered the group before may not cover it after.

| Group | New rows | Effect on a deny |
|---|---|---|
| `write`, instance | `ssm:CreateAssociation`, `ssm:UpdateAssociation`, `ec2-instance-connect:SendSerialConsoleSSHPublicKey` | A deny of `ssm:*` and `ec2-instance-connect:*` still covers it. One that lists `SendCommand` and `StartSession` alone no longer does |
| `read`, database | the restore, snapshot-sharing and copy rows; `rds-data:ExecuteStatement` on clusters | A deny must cover them too. `rds:*` still does |
| `read`, instance | `ec2:CreateSnapshot`, `ec2:ModifySnapshotAttribute` (a new group: no row gave `read` on an instance) | A deny of `read` on an instance becomes possible |
| `read` and `write`, Cloud SQL | `cloudsql.instances.login` | **No GCP deny policy can cover it**: `cloudsql.googleapis.com/instances.login` is not among the permissions deny policies support (`gcp_deny_permissions.tsv`, from the deny-permissions page). After P48, a deny rule no longer denies `read` or `write` on a Cloud SQL instance. That is what Google enforces: the login stays open |
| `grant`, account | `iam.roles.update`, `iam.roles.undelete` | Both are supported in deny policies |
| `assume`, identity | `cloudbuild.builds.create` (supported), `deploymentmanager.deployments.create` and `.update` (not supported) | A deny policy cannot stop the Deployment Manager route |

| Option | Effect |
|---|---|
| **(a) Apply Decision 16 to the new rows like any row** | No deny claims a deed another action still gives |
| (b) Exempt the new rows from denies | A deny would claim protection Google and AWS do not give |

**Recommended: (a).** No tracked state, P47 check or P53 check denies a group that gains a row. The P53 deny checks deny `delete`, and no new row gives `delete`. `g-gd-07` denies `write` on Cloud SQL and is a control that stays `unmet`. So no existing verdict changes by this Decision.

### Decision 15: storage, regeneration and verification

| Option | Effect | Cost |
|---|---|---|
| **(a) Each table is a generated TSV under `crates/infracle-core/src/terraform/`, next to `gcp_deny_permissions.tsv`. Its header names the source URL, the fetch date (UTC), the counts and the SHA-256 of the data lines, and each line carries its own SHA-256. The generator re-parses a cached download (`CACHE --fetched DATE`) or fetches (`--fetch`). A unit test recomputes the header hash and the per-line hashes, and checks the GCP projection against the whole map** | Reproducible. A reviewer sees which documents and roles changed on regeneration | Two scripts and two tests |
| (b) A JSON file per policy, as `managed/` is today | 1,671 files | Diff noise, no gain |

**Recommended: (a).**

Regeneration is a reviewed change, like any pinned output. Its classes are: documents that change, policies that appear or leave (deprecated), and roles that gain or lose a permission of the table. A regeneration changes import output for states that use those policies or roles. `import --check` then reports the generated file as stale, which is correct: the table is part of what the import read. The generated model's first line names the table dates ([Decision 4](#decision-4-pinned-versions-and-the-states-own-copy)), so a stale check shows why. `drift` compares models with states and does not compare table dates.

## O6: the rows checked against the pages

Each row of `iam_actions.rs` and of `iam_gcp.rs` `ROWS`, with what the pages say. "Exists" means the action is in the service reference JSON (fetched 2026-12-21) with the resource type in brackets. GCP permissions exist when the generated role data lists them.

### AWS rows

| Rows (`iam_actions.rs`) | Exists | Quote (API page unless noted) | Tag today | Tag after |
|---|---|---|---|---|
| `sts:AssumeRole` → `assume` role | yes (`role`) | "Returns a set of temporary security credentials that you can use to access AWS resources." | page | page |
| `iam:PassRole` → `pass` role | permission only | the PassRole user-guide page (P45) | page | page |
| `iam:PutRolePolicy` → `grant` role, `revoke` inline | yes (`role`) | "Adds or updates an inline policy document that is embedded in the specified IAM role." | page | page |
| `iam:AttachRolePolicy` → `grant` role | yes | "When you attach a managed policy to a role, the managed policy becomes part of the role's permission (access) policy." | page | page |
| `iam:DeleteRolePolicy` → `revoke` inline | yes | "Deletes the specified inline policy that is embedded in the specified IAM role." | inference | **page** |
| `iam:DetachRolePolicy` → `revoke` attached | yes | "Removes the specified managed policy from the specified role." | page | page |
| `iam:PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary` → `revoke` boundary | yes | "Adds or updates the policy that is specified as the IAM role's permissions boundary." "Deletes the permissions boundary for the specified IAM role." | page | page |
| `iam:PutUserPolicy` → `grant` user | yes (`user`) | "Adds or updates an inline policy document that is embedded in the specified IAM user." | page | page |
| `iam:PutUserPolicy` → `revoke` inline | yes | the same quote: "updates" replaces the document | inference | **page** |
| `iam:AttachUserPolicy` → `grant` user | yes | "Attaches the specified managed policy to the specified user." | page | page |
| `iam:DeleteUserPolicy` → `revoke` inline | yes | "Deletes the specified inline policy that is embedded in the specified IAM user." | inference | **page** |
| `iam:DetachUserPolicy` → `revoke` attached | yes | "Removes the specified managed policy from the specified user." | inference | **page** |
| `iam:Put/DeleteUserPermissionsBoundary` → `revoke` boundary | yes | "Adds or updates the policy that is specified as the IAM user's permissions boundary." "Deletes the permissions boundary for the specified IAM user." | page | page |
| `iam:PutGroupPolicy` → `grant` members | yes (`group`) | "Adds or updates an inline policy document that is embedded in the specified IAM group." | page | page |
| `iam:PutGroupPolicy` → `revoke` inline | yes | the same quote | inference | **page** |
| `iam:AttachGroupPolicy` → `grant` members | yes | "Attaches the specified managed policy to the specified IAM group." | page | page |
| `iam:DeleteGroupPolicy` → `revoke` inline | yes | "Deletes the specified inline policy that is embedded in the specified IAM group." | inference | **page** |
| `iam:DetachGroupPolicy` → `revoke` attached | yes | "Removes the specified managed policy from the specified IAM group." | inference | **page** |
| `iam:RemoveUserFromGroup` → `revoke` the copies | yes | "Removes the specified user from the specified group." | inference | **page** |
| `iam:CreatePolicyVersion` → `grant` holders, `revoke` copies | yes (`policy`) | "Creates a new version of the specified managed policy. To update a managed policy, you create a new policy version." | page | page |
| `iam:SetDefaultPolicyVersion` → the same | yes | "Sets the specified version of the specified policy as the policy's default (operative) version." | page | page |
| `iam:UpdateAssumeRolePolicy` → `pass` role | yes | "Updates the policy that grants an IAM entity permission to assume a role." | inference (D-indirect) | inference: the deed `pass` is P45's reading of "rewrite the trust" |
| `iam:CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile` → `pass` user | yes (`user`) | "Creates a new AWS secret access key and corresponding AWS access key ID for the specified user." "Creates a password for the specified IAM user." "Changes the password or the maximum sign-in session duration for the specified IAM user." | inference | inference (D-indirect), effect now quoted |
| `iam:AddUserToGroup` → `grant` every user | yes (`group`) | "Adds the specified user to the specified group." | inference | inference (D-indirect) |
| `iam:CreateRole`, `CreateUser` → created sets | yes | "Creates a new role for your AWS account." "Creates a new IAM user for your AWS account." | page | page; "for your AWS account" also supports P53's fix (own account only) |
| `sqs:ReceiveMessage` → `read` | yes (`queue`) | "Retrieves one or more messages (up to 10), from the specified queue." | inference | **page** |
| `sqs:SendMessage` → `write` | yes | "Delivers a message to the specified queue." | inference | **page** |
| `sqs:DeleteMessage`, `PurgeQueue`, `DeleteQueue` → `delete` | yes | "Deletes the specified message from the specified queue." "Deletes available messages in a queue (including in-flight messages)" (*excerpt*). "Deletes the queue specified by the `QueueUrl`, regardless of the queue's contents." | inference | **page** |
| `sqs:SetQueueAttributes`, `AddPermission` → all three; `grant` since P50 | yes | "Sets the value of one or more queue attributes, like a policy." "Adds a permission to a queue for a specific principal. This allows sharing access to the queue." | inference | inference: the deeds follow from opening the policy to the caller |
| `sns:Subscribe` → `read` | yes (`topic`) | "Subscribes an endpoint to an Amazon SNS topic." | inference | **page** |
| `sns:Publish` → `write` | yes | "Sends a message to an Amazon SNS topic" (*excerpt*) | inference | **page** |
| `sns:DeleteTopic` → `delete` | yes | "Deletes a topic and all its subscriptions." | inference | **page** |
| `sns:SetTopicAttributes`, `AddPermission` → all three; `grant` since P50 | yes | "Allows a topic owner to set an attribute of the topic to a new value." "Adds a statement to a topic's access control policy, granting access for the specified AWS accounts to the specified actions." | inference | inference, as for SQS |
| `lambda:GetFunction` → `read` | yes (`function`) | "Returns information about a Lambda Event Function or function version, with a link to download the deployment package that's valid for 10 minutes." | page | page |
| `lambda:UpdateFunctionCode` → `write` | yes | "Updates a Lambda Event Function's code." | page | page |
| `lambda:UpdateFunctionConfiguration` → `write` | yes | "Modifies the version-specific settings of a Lambda Event Function." The settings include `Layers` and `Role` ("The Amazon Resource Name (ARN) of the function's execution role.") | page | inference: a layer adds code, a new role needs `iam:PassRole` |
| `lambda:DeleteFunction` → `delete` | yes | "Deletes a Lambda Event Function." | page | page |
| `lambda:AddPermission` → all three (added 2026-12-22); `grant` since P50 | yes (`function`) | "Grants a principal permission to use a function." "To grant permission to another account, specify the account ID as the `Principal`." | no row | inference, as for SQS: the deeds follow from the actions a function's policy may allow |
| `ssm:SendCommand` → `write` | yes (`instance`) | "Runs commands on one or more managed nodes." | page | page |
| `ssm:StartSession` → `write` | yes (`instance`) | "Initiates a connection to a target (for example, a managed node) for a Session Manager session." | page | page |
| `ec2-instance-connect:SendSSHPublicKey` → `write` | yes (`instance`) | "Pushes an SSH public key to the specified EC2 instance for use by the specified user. The key remains for 60 seconds." | inference | **page** |
| `ec2:ModifyInstanceAttribute` → `write` | yes (`instance`) | "Changes the instance's user data to the specified value." User guide: "you can update the instance user data for a stopped instance" and "By default, user data scripts and cloud-init directives run only during the boot cycle when you first launch an instance." | inference | inference: needs a stop and a start, and a boot that runs user data |
| `ec2:TerminateInstances` → `delete` | yes | "Terminates (deletes) the specified instances." | inference | **page** |
| `rds-db:connect` → `read`, `write` | permission only (`db-user`) | P46's quote; the privileges of the user are not in the state | inference | inference |
| `rds:ModifyDBInstance` → `read`, `write` | yes (`db`) | `MasterUserPassword`: "The new password for the master user." "Amazon RDS API operations never return the password, so this operation provides a way to regain access to a primary instance user if the password is lost." | inference | **page** |
| `rds:ModifyDBCluster` → `read`, `write` | yes (`cluster`) | `MasterUserPassword`: "The new password for the master database user." The page does not say the password regains access | inference | inference |
| `rds:ModifyTenantDatabase` → `read`, `write` (added 2026-12-23) | yes (`db`, `tenant-database`) | "You can change the tenant database name or the master user password. This operation is supported only for RDS for Oracle CDB instances using the multi-tenant configuration." | no row | inference: a tenant database holds data of its instance |
| `rds:CreateDBSnapshot` → `read` | yes (`db`, `snapshot`) | "Creates a snapshot of a DB instance." | inference | inference: needs a restore or a share ([Decision 11](#decision-11-new-aws-rows)) |
| `rds:StartExportTask` → `read` | yes (`snapshot`, `cluster`) | "Starts an export of DB snapshot or DB cluster data to Amazon S3." The data lands in a bucket the caller names | inference | **page** |
| `rds:DeleteDBInstance` → `delete` | yes (`db`) | "Deletes a previously provisioned DB instance." | inference | **page** |
| `rds:DeleteDBCluster` → `delete` | yes (`cluster`) | "The DeleteDBCluster action deletes a previously provisioned DB cluster." | inference | **page** |
| `rds:DeleteTenantDatabase` → `delete` (added 2026-12-23) | yes (`db`, `tenant-database`) | "Deletes a tenant database from your DB instance." "You can't delete a tenant database when it is the only tenant in the DB instance." | no row | inference: the data of one tenant is data of the instance |
| `elasticache:Connect` → `read`, `write` | yes (`replicationgroup`, `user`) | no API page | inference | inference |
| `elasticache:ModifyReplicationGroup` → `read`, `write` | yes | `AuthToken`: "Reserved parameter. The password used to access a password protected server." | inference | inference: a new AUTH token, then a connection |
| `elasticache:DeleteReplicationGroup` → `delete` | yes | "Deletes an existing replication group." | inference | **page** |
| Known nothing: `lambda:InvokeFunction` | permission (`lambda:Invoke` is the API) | "Invokes a Lambda Event Function." Running the function's own code changes nothing in it | — | inference, unchanged |

Counted by `o6.py`: of 75 rows, 24 move from inference to page (the bold ones). `lambda:UpdateFunctionConfiguration` moves from page to inference: the page states "settings", and that the settings take the function over is a reading. No other page row loses its tag. No existing deed changes. Every action exists with the resource type its row acts on.

### GCP rows

| Rows (`iam_gcp.rs`) | Quote | Tag after |
|---|---|---|
| `iam.serviceAccounts.actAs` → `pass` | P45: "lets a principal attach a service account to a resource" | page |
| `getAccessToken`, `implicitDelegation`, `signBlob`, `signJwt`, `iam.serviceAccountKeys.create` → `assume` | P45: "lets principals create short-lived credentials for a service account" | page |
| `iam.serviceAccounts.setIamPolicy` → `assume` | the caller grants itself a token role | inference (D-indirect) |
| `iam.serviceAccounts.create` → created sets (`createdBy`) | P47: Created principals | page |
| `iam.serviceAccounts.getOpenIdToken` (in `gcp_roles.rs`, no row) → nothing | P47: an OpenID token is no access token | inference, unchanged |
| `resourcemanager.{projects,folders,organizations}.setIamPolicy` → `grant` | P47's quotes | page |
| `pubsub.topics.publish`, `subscriptions.consume`, `topics.delete` | S3c's sources | page |
| `run.services.update` / `.delete` | P47: deploying needs `roles/run.developer` and `actAs` | page |
| `cloudfunctions.functions.update`, `.sourceCodeSet` / `.delete` | P47's Functions roles page | page for `update`; inference for `sourceCodeSet` (the permission's page was not found) |
| `compute.instances.setMetadata` → `write` | "VMs that don't use OS Login store SSH keys in Compute Engine project and instance metadata." "A startup script is a file that performs tasks during the startup process of a virtual machine (VM) instance." | page (SSH keys), with the OS Login premise noted |
| `compute.projects.setCommonInstanceMetadata` → `write` every instance | "You can use SSH keys stored in project metadata to access all VMs in a project." | page |
| `compute.instances.setServiceAccount` → `write` | "Sets the service account on the instance." | inference: the instance then runs as another account; needs `actAs` |
| `compute.instances.delete` → `delete` | the permission's name | inference |
| `cloudsql.instances.export` → `read` | "Exports data from a Cloud SQL instance to a Cloud Storage bucket as a SQL dump or CSV file." | page |
| `cloudsql.instances.import` → `write` | "Imports data into a Cloud SQL instance from a SQL dump or CSV file in Cloud Storage." | page |
| `cloudsql.users.create`, `.update` → `read`, `write` | "Updates an existing user in a Cloud SQL instance." | inference: a new password, then a login |
| `cloudsql.instances.delete` → `delete` | the permission's name | inference |

The GCP rows gain a tag field like the AWS rows. Their deeds do not change.

## Fixes written against these decisions

<!-- derived-from #decisions -->

The retagging needs one test change. `iam_actions.rs`'s `every_row_names_a_service_and_an_action` allows `Page` only for `sts`, `iam`, `lambda` and `ssm`. The 24 rows that move to page add `sqs`, `sns`, `ec2-instance-connect`, `ec2`, `rds` and `elasticache`. The test becomes the check of [Decision 10](#decision-10-page-or-inference): each row exists in the pinned service reference with the resource type it acts on (`o6.py` does that today).

| Part | Decisions | Probes that flip | Controls that keep their verdict |
|---|---|---|---|
| The whole AWS table | 1, 2 | `t-mp-01` (`CloudWatchLambdaInsightsExecutionRolePolicy`), `t-mp-02` (a `service-role/` path), `t-mp-03` (`AWSDenyAll` denies): `unmet` → `met` | |
| Boundaries from the table | 2, P53 Decision 8 | `t-mp-04` (`AmazonEKSWorkerNodePolicy` as a boundary gives a ceiling): `unmet` → `met` | |
| The state's copy | 4 | `t-mp-05` (`data.aws_iam_policy` holds a newer document): `met` → `unmet` | |
| The remainder | 3, 5 | | `t-mp-06` (a policy absent from the guide), `t-mp-07` (a wrong path), `t-mp-08` (`aws-cn`): `unmet` |
| Unknown GCP role | 7 | `t-gr-01`: `met` → `unmet` | |
| Custom roles | 8 | `t-gr-02` (organization role), `t-gr-03` (disabled), `t-gr-04` (deleted): `unmet` → `met` | `t-gr-05` (disabled, but atk may update roles): `unmet` |
| New AWS rows | 11 | `t-o6-a1` (`CreateAssociation`), `t-o6-a2` (serial console), `t-o6-a3` (restore): `met` → `unmet` | `t-o6-a4` (`StartAutomationExecution`), `t-o6-a5` (`rds-data` on an instance): `met` |
| New GCP rows | 12, 13 | `t-o6-g1` (login), `t-o6-g2` (`iam.roles.update`), `t-o6-g3` (Cloud Build), `t-o6-g4` (Deployment Manager): `met` → `unmet` | `t-o6-g5` (an authoritative Editor binding removed the agent): `met` |

## Pinned outputs

<!-- derived-from #fixes-written-against-these-decisions -->

Measured with `prototype/permissions/templates/measure.py` on the `07e1764` binary. The script adds each newly known managed policy to the state as an `aws_iam_policy` with that ARN and the generated document. The import reads such a policy whole with the same statement reader, so the measurement shows the deeds and the S3b senders the generated table gives. `Policy` names and note texts will differ in the implementation. The measurement is not a check, and no expected file comes from it.

| State | Today | With the generated table | Pinned files that change |
|---|---|---|---|
| `aws-iam-escalation` (the P45 fixture) | `IamRoleInsights` `any("*")`; it creates roles and users | `allow: []`; it leaves `createdBy` of the created sets. The verdict `cannot(IamRoleInsights, "hold", IamRoleAdmin) from Corp` goes from `unmet` to `met`, which is what AWS gives: the role can only write its logs | `p45-checks/aws.expected` and `aws.expected.infra` (the D-managed line and the `holds:` lines that list `IamRoleInsights`), `p47/expected/aws.expected` and `aws.p47.infra`, `terraform_iam.rs` lines 321, 489, 823–850 and 2714 |
| `aws-eks`, `loki-aws` | `IamRoleCluster` and `IamRoleNode` `any("*")` | Both `allow: []`. The cluster policy's `ec2:ModifyInstanceAttribute` reaches no instance, since neither state declares one. Since P51d it reaches the node groups, and `IamRoleCluster` has `write` and `delete` of them ([compute-roles.md](./compute-roles.md#implemented-p51d)). The created sets disappear, and the notes name `autoscaling`, `elasticloadbalancing` and `eks-auth` as services with no row | `aws-eks/generated.infra`, `loki-aws/generated.infra` (stale since P45, regenerated only with a review; the second is, with P51d) |
| `qsecure`, and `qalone`, `pgq`, `samples/terraform-queue-secure` built from it | `IamRoleReporter` `any("*")`. S3b reads `LambdaFunctionReporter` as a sender of six channels | `read` and `delete` of the six queues, from `AWSLambdaSQSQueueExecutionRole`. `LambdaFunctionReporter` leaves the senders of `orders`, `audit`, `jobs`, `orphan`, `partner_in` and `results`, and the "allowing every send" note goes | `qsecure.expected.infra`, `qalone.expected.infra`, `pgq.expected.infra`, `samples/terraform-queue-secure/generated.infra`, `terraform_qsecure.rs` (senders, and the `resistsCompromise` cut sets at lines 330–334 that hold `LambdaFunctionReporter`) |
| `aws-serverless` | its policies are among the 14 | unchanged | none |
| `pgsecure` (GCP) | `roles/editor` on `shop-ci` | Two new sets, `IdentityCloudservicesShopSynthetic` and `IdentityCloudbuildShopSynthetic` (`roles/cloudbuild.builds.builder`), each with a note that its email is unknown (the state has no `google_project`). Corrected in the implementation: the authoritative `roles/editor` binding `ci_editor` does not name the APIs agent, so it holds nothing (Decision 12, as `t-o6-g5`). `shop-ci` gains `assume` of both. `cloudsql.instances.login` gives `shop-ci` `read` and `write` of the instance, which it already has through `import` and `users.*` (Decision 13). On the state's resources, `shop-ci` reaches nothing new. The custom role `auditWriter` is active and reads as before | `pgsecure.expected.infra`, `pgq.expected.infra`, and (not foreseen here) `palone.expected.infra` and `samples/terraform-pubsub-secure/generated.infra` |
| `aws-iam-escalation` | `AdministratorAccess` reads `any("*")`; `PowerUserAccess` (`reports`) reads `read("*")`, `write("*")`, `delete("*")`, `assume("*")` | Both match every new AWS row, and both already read as patterns that cover every deed the rows give. Unchanged | none (beyond `IamRoleInsights` above) |
| `gcp-iam-escalation` | `roles/cloudsql.admin` already gives `read` and `write` | `cloudsql.instances.login` adds nothing new | none |
| Every other state | `sweep.py` finds no grant of a role that holds a new permission, and no Allow that matches a new action | unchanged | none |

`prototype/permissions/templates/sweep.py` lists every state that a new row reaches. On 2026-12-21 it found exactly the three states above.

**The check scripts.** They build their states with the audit labs. `gcplab.scene()` grants `sql-admin` `roles/owner`, which holds every new GCP permission. So every GCP case of `p47/checks.py`, `guardrails/checks.py`, `audit/t_gcp.py` and this stage's `checks.py` gains the two agent sets and `assume` of them for `ServiceAccountAdmin`. Owner already gives every deed that Editor or the builder role gives, and a set that reaches `ServiceAccountAdmin` reaches the agents only through it. So no verdict of those scripts changes by this route. Each was re-derived by hand:

- **P47 `checks.py`:** its GCP cases grant `atk` `roles/owner` on a folder or the organization, so `atk` already holds everything. No verdict changes.
- **P53 `guardrails/checks.py`:** the GCP deny cases deny `delete` of the instance, and no new row gives `delete`. The cases that deny every principal (`principalSet://goog/public:all`) bind the agents too. `g-gd-01`, `g-gd-05`, `g-gd-06` and `g-gd-07` deny `atk` alone, and `atk` (`roles/cloudsql.admin`) holds no permission that reaches an agent; its new `cloudsql.instances.login` gives `read` and `write`, which `import` and `users.*` already give, so `g-gd-07` stays `unmet`. No verdict changes.
- **`p45-checks`:** both fixtures as above. No verdict changes, beyond `IamRoleInsights`.
- **The audit probes.** These are real-world verdicts, not pinned expectations:
  - `t_aws.py` goes from 64 agreeing, 7 pessimistic, 7 optimistic to 67, 7, 4: `aws-27` (`CreateAssociation`), `aws-29` (serial console) and `aws-44` (restore only) now agree.
  - `t_gcp.py` goes from 42, 2, 6 to 45, 2, 3: `gcp-15` (Deployment Manager), `gcp-16` (`iam.roles.update`) and `gcp-27` (IAM database login) now agree.
  - `gcp-17` (Cloud Build) stays optimistic. The audit's remark in `t_gcp.py` reads the legacy account as broad by default before 2024, unverified, while the page gives it `roles/cloudbuild.builds.builder`, which holds no `cloudsql.instances.delete`. This memo follows the page.

Two changes are changes of a hand-chosen expectation:

- **The P45 fixture loses its only unknown-managed-policy case.** That case was the probe for D-managed's remainder rule. Recommended: keep the fixture, since its new verdict is the true one, and cover the remainder with `t-mp-06` and a unit test. The alternative is to point the fixture's `insights` role at a policy absent from the guide, which keeps today's `unmet`.
- **qsecure's S3b senders lose `LambdaFunctionReporter`.** P45 D-managed foresaw this ("or its senders change too"). The `resistsCompromise` verdicts that listed it are recomputed by the implementation and classified one by one.

## Checks

<!-- derived-from #fixes-written-against-these-decisions -->

Written before any implementation, in [`prototype/permissions/templates/`](../prototype/permissions/templates/README.md):

- **`checks.py`** builds each case with the audit labs (`../audit/awslab.py`, `gcplab.py`), imports it with the binary, appends the `cannot` lines and runs `verify`.
  - **Default:** asserts the verdicts after P48.
  - **`--today`:** asserts the verdicts of the `07e1764` binary, which checks the script itself. Every case imports without an error, so each flip fails for the reason it states (the table, row or role reading is missing), not because the import fails.
  - **`--selfcheck`:** lays `expected/<case>.infra` over the binary's import and computes the verdicts with `../p47/load.py`, the P47 oracle's loader. Each `expected/<case>.wrong.infra` encodes a rejected option and must change the check it names. That gives the controls their teeth, since today's binary passes most of them by not reading the new data at all.
- **`quotes.py`** searches every quote of this memo in the downloaded pages (not tracked; their directories are its arguments) and in `docs/`, and lists any that is not verbatim. On 2026-12-21 it found all 141.
- **`o6.py`** (since the implementation it reads the role projection instead of `gcp_roles.rs`; see [Implemented](#implemented)) reads every row of `iam_actions.rs`, `iam_gcp.rs` and `gcp_roles.rs`, joins it with the AWS rows table above, and checks that every action exists in the service reference JSON with the resource types it lists, and every GCP permission in the generated data with the same holders as `gcp_roles.rs`. It gives the counts of the Overview: 75 AWS rows, 24 up and 1 down; 13 new AWS actions and 1 known to give nothing; 28 GCP permissions with rows and 29 holder lists, all equal; problems 0.
- **`sweep.py`** lists the states that a new row reaches ([Pinned outputs](#pinned-outputs)).
- **`measure.py`** measures the pinned outputs above. It is not a check.

Results on the `07e1764` release binary (2026-12-21), detailed in the [README](../prototype/permissions/templates/README.md#results):

| Mode | Result |
|---|---|
| `--today` | 23 of 23 pass: the script reproduces today's verdicts |
| default | the 16 flips fail, each for its stated reason (the import's own note names it: an unknown managed policy read as `any("*")`, a boundary with no ceiling, the `data` source dropped, a role that "holds no permission of the action table", a custom role read whatever its stage, an action that maps "to no deed"); the 7 controls pass |
| `--selfcheck` | 23 of 23 pass on the P47 oracle, and each of the 7 wrong files changes the check it names |

## Left out

- **Credentials in another partition.** Decision 3's (c) leaves `aws-cn` and `aws-us-gov` to the state's `data.aws_iam_policy`. A generator that reads `get-account-authorization-details` from an account of that partition is possible (Decision 1 (b)) and is left to a user who has one.
- **Session policies, and policies that a service-linked role's service uses on its own behalf** (`aws_iam_service_linked_role` declares no set).
- **GCP service agents in general.** Only the two accounts that a new row acts as are modeled (Decision 12). Other agents hold their service agent roles, which the pages warn against granting to anyone else. No state grants one to a principal today.
- **Cloud Storage convenience values and BigQuery special groups** (Decision 9): a note until P50 models the stores. P50 reads the convenience values ([data-policies.md, Decision 11](./data-policies.md#decision-11-cloud-storage)), so the note is now about BigQuery alone.
- **ElastiCache snapshots** (`elasticache:CreateSnapshot`, `CopySnapshot`): the same shape as the RDS rows, left for the caches' stage, since the audit's O6 did not list them.
- **History of versions.** The guide gives only the default version. A state never says which version applied on a past date.

## Open questions

- **Partitions (Decision 3).** No page says whether an AWS managed policy of one name has the same document in `aws-cn` or `aws-us-gov`. If AWS documents that, option (b) becomes a page reading.
- **Decided (the user, 2026-12-21): table-sourced ceilings and denies narrow, with a note.** Was: **Table-sourced ceilings and denies (Decision 4).** A boundary or `Deny` read from the table is a dated fact. Should it need the state's copy before it narrows anything? Answering yes would make `t-mp-03` and `t-mp-04` controls that stay `unmet`.
- **`elasticache:Connect`.** It has no API page, and its Service Authorization Reference description was not found in the downloaded HTML. It stays an inference.
- **Which Cloud Build account a project uses.** That depends on organization settings the state rarely shows. Decision 12 reads the legacy account, the case that needs no `actAs`. A state that shows the organization policy could narrow it.
- **The GCP data's size on regeneration.** 212 MB of HTML. A CI job that regenerates weekly should cache by `ETag`.
- **Pages read through a summary:** none. Every page was downloaded and searched directly. No site refused a fetch. The two failed requests (`roles.list` 403, `API_Connect` 404) are under [Sources](#pages-read-for-the-o6-rows).
- **What `quotes.py` proves.** It finds each quote of 25 characters or more somewhere in the downloaded pages and `docs/`, not on the page the row cites. Shorter fragments ("have no effect", "are inactivated") are inside longer quotes it does find.
