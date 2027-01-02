# Data stores, keys and resource policies (P50)

<!-- derived-from ./audit-permissions-2026-12.md#decisions-taken-2026-12-20 -->
<!-- constrained-by ./iam-import.md#the-action-table -->
<!-- constrained-by ./iam-import.md#decision-d-targets-arns-that-name-no-modeled-component -->
<!-- constrained-by ./grant-scope.md#outsiders-and-anonymous-callers -->
<!-- constrained-by ./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers -->
<!-- constrained-by ./managed-templates.md#decision-11-new-aws-rows -->
<!-- constrained-by ./sat-performance.md#targets -->

Status: **the user took every recommended Decision (2026-12-22); P50a and P50b are implemented and reach main together (Decision 15); P50c, P50d and P50e are implemented.** Each Decision below records the option taken; [Implemented (P50a and P50b)](#implemented-p50a-and-p50b), [Implemented (P50c)](#implemented-p50c), [Implemented (P50d)](#implemented-p50d) and [Implemented (P50e)](#implemented-p50e) say where the implementation had to choose. "Today" is the release binary of `1901b67`.

The permission model knows databases, queues, topics, functions and machines. It does not know where most data lies. A role with `s3:*`, `dynamodb:*`, `kms:*` and `secretsmanager:*` reaches nothing (the audit's `aws-94`), a bucket policy that admits everyone is not read (O8), and a set that reads the secret of a database is not said to read the database (X2). This memo decides what these resources are in the model, what each action on them gives, how their own policies join with identity policies, and what a secret or a key unlocks.

## Overview

| # | Question | Recommended | Changes an earlier Decision |
|---|---|---|---|
| 1 | What a store is | A plain `Component`; an intent that declares it by hand moves to `override const` | T5's "a store is a role" does not apply; P45 D-targets |
| 2 | How fine | The whole bucket, table, secret or key; Allow on some part, Deny only on every part | no |
| 3 | The AWS rows | 52 rows, 34 with a page and 18 inferences | adds rows to P45 |
| 4 | Resource policies | Read with their Denies, public access block and access control lists; unknown is reachable | **P45 and P47: a resource policy's `Deny` was a note** |
| 5 | Rewriting a resource policy | `grant` on a component | **P45's three deeds for the queue and topic rows** |
| 6 | KMS key policies | `admits` on a component | no |
| 7 | Data under a key | `encryptedWith: [K]` and `[caller(K)]` | no |
| 8 | Lambda function policies | `aws_lambda_permission` is read; `lambda:AddPermission` is `grant` | **P47: "not modeled"** |
| 9 | What a secret unlocks | `unlocks: [Login]` | no |
| 10 | Restore, Data API | A restored copy is a created set; the Data API needs a secret that may hold a login | **P48 Decision 11 (c), as it announced** |
| 11 | Cloud Storage | Bucket grants, convenience values, prevention, lists, signing keys | **P48 Decision 9's note, for storage** |
| 12 | Other stores | Google Secret Manager and Cloud KMS in this stage, the rest a note | no |
| 13 | Guardrails, accounts, notes | A store without an account stays without one | P53 guardrails start to bind |
| 14 | Cost | The P49 budgets hold for models without stores; new rows for models with them | no |
| 15 | Order | Five sub-stages | the audit's single P50 |

The language gains five things on a component: `grant` as a deed, and the fields `shareable`, `admits`, `encryptedWith` and `unlocks`. Each is monotone: a larger attacker never reaches less, so P49's fixpoint method applies unchanged.

## What the providers document

Pages read on 2026-12-22. Every quote is verbatim, and `sources.py` searches for each one ([Checks](#checks)).

| Subject | Statement | Page |
|---|---|---|
| S3, one account | "If the parent AWS account owns the resource (bucket or object), it can grant resource permissions to its IAM principal by using either the user policy or the resource policy." | [Object operations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-auth-workflow-object-operation.html) |
| S3, two accounts | "an IAM principal needs permission from both the parent AWS account to which it belongs and the AWS account that owns the resource" | [How S3 evaluates](https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-s3-evaluates-access-control.html) |
| S3, public access | "By default, new buckets, access points, and objects don't allow public access." | [Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) |
| | "Amazon S3 applies the most restrictive combination of the access point, bucket, and account settings" | same |
| | "blocks public and cross-account access derived from any public access point or bucket policy, including non-public delegation to specific accounts" | same |
| S3, lists | "By default, Object Ownership is set to the Bucket owner enforced setting and all ACLs are disabled." | [Object Ownership](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html) |
| S3, access points | "Permissions granted in an access point policy are effective only if the underlying bucket also allows the same access." | [Access point policies](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-policies.html) |
| S3, keys | "To download an object encrypted with an AWS KMS key, you need `kms:Decrypt` permissions for the key." | [SSE-KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html) |
| | "There is no change to the encryption of the objects that existed in the bucket before default encryption was enabled." | [Default encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html) |
| DynamoDB, public policies | "DynamoDB will block you from creating or modifying the policy until" it is not public | [Block public access](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-bpa-rbp.html) |
| Secrets, two accounts | "there must be an `allow` in both the resource policy for the secret and the policy attached to the identity" | [Who has access](https://docs.aws.amazon.com/secretsmanager/latest/userguide/determine-acccess_examine-iam-policies.html) |
| Secrets, keys | "If the secret is encrypted using a customer-managed key instead of the AWS managed key `aws/secretsmanager`, then you also need `kms:Decrypt` permissions for that key." | [GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html) |
| | "you can decrypt `AWSCURRENT`, `AWSPENDING`, and `AWSPREVIOUS` versions with the previous key or the new key" | [Encryption](https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html) |
| RDS-managed secrets | "After RDS is managing the database credentials for a DB instance, you can't change the KMS key that is used to encrypt the secret." | [RDS and Secrets Manager](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html) |
| KMS, key policy first | "Unless the key policy explicitly allows it, you cannot use IAM policies to *allow* access to a KMS key. Without permission from the key policy, IAM policies that allow permissions have no effect." | [Key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html) |
| KMS, two accounts | "Neither the key policy nor the IAM policy alone is sufficient" | [Other accounts](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html) |
| KMS, grants | "Permission to create grants has security implications, much like allowing the `kms:PutKeyPolicy` permission to set policies." | [Grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html) |
| RDS, encryption | "Revoking the calling principal's access to the KMS key does not affect a running database" | [Encryption keys](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.Keys.html) |
| Data API | "Data API transparently calls Secrets Manager, which allows (or denies) the user's request for the secret." | [Data API access](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.access.html) |
| Cloud Storage, basic roles | "Principals granted roles/viewer gain the roles/storage.legacyBucketReader and roles/storage.legacyObjectReader roles for the bucket." | [IAM roles](https://docs.cloud.google.com/storage/docs/access-control/iam-roles) |
| Cloud Storage, prevention | "Requests to buckets and objects authorized using allUsers and allAuthenticatedUsers fail with an HTTP 401 or 403 status code." | [Public access prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention) |
| Cloud Storage, lists | "ACLs) are disabled, and only bucket-level Identity and Access Management (IAM) permissions grant access to that bucket and the objects it contains" | [Uniform access](https://docs.cloud.google.com/storage/docs/uniform-bucket-level-access) |
| Cloud Storage, keys | "If you destroy a key that encrypts existing objects, you will be unable to recover that data" | [Customer-managed keys](https://docs.cloud.google.com/storage/docs/encryption/customer-managed-keys) |

**Terraform attributes** come from the provider's source and documentation on `main` (`internal/service/{s3/bucket,kms/key,secretsmanager/secret,secretsmanager/secret_version,rds/instance}.go`). `aws_s3_bucket.policy`, `aws_kms_key.policy` and `aws_secretsmanager_secret.policy` are optional and computed. The bucket's read function asks S3 for the policy even when another resource wrote it, and stores nothing when there is none. `secret_string_wo` and `password_wo` are write-only, so no state holds them. `aws_db_instance.master_user_secret` is computed and holds `secret_arn` and `kms_key_id`. The states in this repository are mock-generated and leave the computed attributes null, so they prove none of this.

## Decisions

### Decision 1: what a store is in the model

| Option | Effect | Cost |
|---|---|---|
| **(a) A plain `Component`, as a queue is: `type` `s3`, `dynamodb`, `secret`, `key` or `gcs`, `in` its region, `account` and `terraform` where known, no figures** | `cannot(X, "read", S3BucketData)` works. No availability figure changes, because nothing requires it | The four effects below |
| (b) A component with a preset (`S3Standard`, `DynamoDb`) | Availability would be claimed | The storage class of the objects and the replicas are not in the bucket's resource. A guessed figure |
| (c) A new kind of declaration that only permissions see | No other command changes | A second word for a thing that intents already declare as a component. Two declarations of one bucket, and no link between them |

**Recommended and taken (2026-12-22): (a).** `availability.py` added a bucket and a key that nothing requires to 613 tracked models and compared nine commands. No availability figure and no verdict changed. These things did, and each needs a rule:

1. **An intent that declares the store by hand clashes.** The unchanged `aws-static-site` intent fails with ``error[InvalidClause]: `aws_s3_bucket.site` is already the `terraform` address of `S3BucketSite` ``. That is loud, which is right. Writing `override const S3BucketSite: S3Standard = ...` gives today's `verify` output line for line. `aws-static-site` and `cortex-gcp` must move this way. `loki-aws` and `aws-serverless` declare their store with no address, so they would hold it twice, silently. The import cannot see the intent; the release note and the procedure in terraform-flow.md must say it, and the implementation moves these four.
2. **A decided cost becomes `not decided`.** This happens in all 31 models of the corpus whose parts are all priced, with a changed exit code. It names the store without a price. **Keep it:** a total that leaves out a bucket was never the whole cost, and `override S3BucketData { monthlyCost: 0 }` says so on purpose. Leaving stores out quietly would be the convenience.
3. **`OrphanComponent` warns for each store.** A component that a permission statement, `unlocks`, `encryptedWith` or an `account` connects to the permission model is not an orphan. Exempt the stores the import writes.
4. **`property` explores more states** (21 become 24 in the skill's starter model). The verdicts are equal, but a large model may hit its bound. A component that nothing requires and no property names must be left out of the temporal system. `availability.py --after` asserts that the state counts stay equal and that the warning above is gone.

The diagram gains a node per store. The placement and network views leave out a store that nothing requires; the architecture view shows it.

**Changes earlier Decisions.** P45's D-targets left stores undeclared and called declaring them "the real fix". T5 makes a managed database a role with parts. A bucket has no parts in the state, so it is one component.

### Decision 2: objects, prefixes, indexes, streams, versions

| Option | Effect | Cost |
|---|---|---|
| **(a) One component per bucket, table, secret and key. An Allow counts when it covers some part, a Deny only when it covers every part** | The reading P46 gave database users and P48 gave snapshots. `d-s3-02`: an Allow of `data/*` with a Deny of `data/private/*` reads the bucket | The import's matching only |
| (b) A component per prefix a policy names | Prefixes overlap, and a policy change would rename components | More goals per set, unstable names in intents |

**Recommended and taken (2026-12-22): (a).** An index and a stream fold into their table, and versions, backups and exports into their store. What it cannot say is `cannot(X, "read", "data/private/")`. A user who needs that splits the bucket. The note `aws_iam_role.x: s3:GetObject on data/public/* is read as the bucket` prints once per set and store.

### Decision 3: the AWS rows

<!-- constrained-by ./managed-templates.md#decision-10-page-or-inference -->

P48's Decision 10 applies: a row is "page" only when a quoted sentence states the effect, and the action must exist in the service reference with the resource type. The quote and the page of every row are in [`data/rows.tsv`](../prototype/permissions/datastores/data/rows.tsv), and `sources.py` checks both. *Italic* marks an inference.

| Store | `read` | `write` | `delete` | `grant` | `revoke` |
|---|---|---|---|---|---|
| Bucket | `GetObject`, *`GetObjectVersion`*, *`GetDataAccess`* | `PutObject`, *`GetDataAccess`* | `DeleteObject`, *`DeleteObjectVersion`*, *`GetDataAccess`*, *`PutLifecycleConfiguration`*, *`UpdateObjectEncryption`* | `PutBucketPolicy`, *`PutBucketAcl`*, *`PutObjectAcl`*, *`PutObjectVersionAcl`*, *`GetDataAccess`* | `DeleteBucketPolicy`, `PutBucketPublicAccessBlock` |
| Table | `GetItem`, `BatchGetItem`, `Query`, `Scan`, `PartiQLSelect`, `GetRecords`, *`ExportTableToPointInTime`*, *`EnableKinesisStreamingDestination`*, *`RestoreTableFromBackup`*, *`RestoreTableToPointInTime`* | `PutItem`, `UpdateItem`, `BatchWriteItem`, `PartiQLInsert`, `PartiQLUpdate` | `DeleteItem`, `BatchWriteItem`, *`PartiQLDelete`*, `DeleteTable`, *`UpdateTimeToLive`* | `PutResourcePolicy` | `DeleteResourcePolicy` |
| Secret | `GetSecretValue` | `PutSecretValue`, `UpdateSecret`, *`UpdateSecretVersionStage`*, *`RotateSecret`* | `DeleteSecret` | `PutResourcePolicy` | `DeleteResourcePolicy` |
| Key | `Decrypt`, *`ReEncryptFrom`*, `CreateGrant` through a grantee | none | `ScheduleKeyDeletion`, *`DeleteImportedKeyMaterial`* | `PutKeyPolicy` | none |
| Function | | | | `AddPermission` | |

Known to give nothing, from their pages: `s3:DeleteBucket` ("must be deleted before the bucket itself can be deleted"; corrected on 2026-12-26: of a bucket that holds code it is a `write`, with what empties the bucket, since anyone may take the name ([P51h](./compute-roles.md#a-bucket-whose-name-somebody-takes))) and `kms:DisableKey` ("This change temporarily prevents use of the KMS key"). No action gives `write` on a key, so `cannot(X, "write", Key)` is met whatever the state holds; the import says so in a note.

Readings that need a word:

- **`read` of a key means using it to decrypt.** The key's material never leaves KMS.
- **`CreateGrant` is not `grant`.** The page lists the operations a grant may allow: cryptographic use, and creating and retiring grants. Deleting the key and changing its policy are not among them. The import writes a set `KmsKeyKGrantee` with `read(K)` that the caller assumes and the key admits. The caller's own `Deny` does not bind it, and it cannot delete the key (`d-kms-03`).
- **`GetDataAccess`** returns credentials of the role of an S3 Access Grants location. Its resource is the grants instance, not a bucket, so by P48's Decision 10 it gives nothing on a bucket directly. The import writes that role's reach as a set of its own that the caller assumes; a bucket `Deny` on the caller does not bind it. With no `aws_s3control_access_grant` in the state, every bucket of the account is read as granted, with a note. What a grant gives follows its permission: `READ` is `read`; `WRITE` is `write`, `delete` and, where lists may be on, `grant`; `READWRITE`, and no grant in the state, are all of them. AWS's table lists `s3:PutObject`, `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:PutObjectAcl` and `s3:PutObjectVersionAcl` under `WRITE` ([Supported S3 actions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-grants-get-data.html#access-grants-s3-actions)). This Decision first had `read` and `write` only; the user took the correction on 2026-12-22, since a `cannot(…, "delete", …)` would have been `met` wrongly.
- **`PutBucketAcl` and the object lists** give nothing while the state proves that lists are off and no set may call `s3:PutBucketOwnershipControls`.
- **Access points** give nothing alone, by the quote above. Where the bucket's policy delegates to its access points, `s3:PutAccessPointPolicy` and `s3:CreateAccessPoint` give `grant`.
- **`CreateJob` and `PutReplicationConfiguration`** act as a role that the caller passes. `pass` reads them.
- **Every other data action** keeps the note of P46 with its name. A new store kind is taken off the note's service list only for the actions that have a row or are known to give nothing.

| Option | Effect | Cost |
|---|---|---|
| **(a) The table above, inferences included and tagged** | Errs toward reachable, as P45 and P48 do | 52 rows, and four more services in the pinned service reference |
| (b) Only the page rows | A user with `PutLifecycleConfiguration` could expire a bucket, and the model would say `met` | 18 rows fewer |

**Recommended and taken (2026-12-22): (a).**

### Decision 4: what a resource policy gives

<!-- constrained-by ./grant-scope.md#outsiders-and-anonymous-callers -->

P47's rules for queues carry over: in one account the resource policy is enough on its own, and between two accounts both sides must allow. New are the parts below.

**(4a) `Deny` statements. This changes P45 and P47, which left them as a note.**

| Option | Effect | Cost |
|---|---|---|
| (i) A note, as for queues today | Reachable is claimed where AWS denies (`d-s3-09`) | none |
| **(ii) A `Guardrail` on that store, bounding the principals named, with Decision 16's cover rule; `revoke` for whoever may delete or replace the policy** | Right on both sides: `d-s3-09` met, and `d-s3-10` unmet because the caller may delete the policy | One guardrail per policy and group of principals. No tracked state has such a `Deny` |

**Recommended and taken (2026-12-22): (ii)**, for queues, topics and functions as well. A `Deny` with a condition or `NotPrincipal` the import cannot read stays a note, which errs toward reachable. A `Deny` of `s3:GetObject` alone does not deny `read`, since `GetObjectVersion` still reads. That is Decision 16 at work, and the note must name the action that is left.

**(4b) `"*"` and the public access block.** A `"*"` Allow gives its deeds to `IdentityAnyone`. An `aws_s3_bucket_public_access_block` or `aws_s3_account_public_access_block` with `restrict_public_buckets` becomes a `Guardrail` on `IdentityAnyone` and the outside identities, revoked by who may change the block (`d-s3-06`). Sets of the bucket's own account keep the deeds: the page leaves "authorized users within the bucket owner's account" and does not say whether the public statement itself authorizes them, so they are read as reached. Without such a resource in the state the block is unknown and read as off, with a note. The console default is on, but the state does not say it. DynamoDB refuses public policies itself, so there `"*"` cannot occur.

**(4c) Access control lists.**

| Option | Effect | Cost |
|---|---|---|
| (i) Read `acl` and `grant` of the bucket, and note that object lists are not in the state | An object made public by its own list is missed, with a note | none |
| **(ii) As (i), and when the state does not prove lists off (`BucketOwnerEnforced`) or public ones ignored (`ignore_public_acls`), the objects are read as public** | `d-s3-11`. Pessimistic, with a note that names the resource that settles it | `loki-aws` has no ownership resource, so its bucket reads as public |

**Recommended and taken (2026-12-22): (ii)**, by the rule that an unknown is reachable. **It has a price:** a bucket with no `aws_s3_bucket_ownership_controls` is public in the model, though AWS creates new buckets with lists disabled. The remedy is one resource, or `override`. If the user finds this too loud, (i) is the convenience.

**(4d) A policy the state does not hold.** An empty string is "no policy" (the provider's read found none). A null is unknown: P47's rule stands, and a principal of another account whose own policy names the store is admitted, with a note. The dedicated policy resource wins over the attribute, which may be from before the policy was attached.

**(4e) Conditions** are read as in P45: an Allow with an unread condition holds, a Deny with one does not.

### Decision 5: rewriting the policy is `grant` on the component

**This changes P45's `sqs:SetQueueAttributes`, `sqs:AddPermission` and their SNS twins, which give the three deeds directly.**

| Option | Effect | Cost |
|---|---|---|
| (a) The three deeds, as for queues | A set denied `s3:GetObject` that may call `PutBucketPolicy` is read as unable to read (`d-s3-04`). Wrong: it names a second principal | none |
| **(b) `grant(C)`: from then on the attacker does any deed on `C` through each set it holds in `C`'s account, and through a principal of its own outside.** Guardrails on every principal still bind that outsider | An evaluator rule; `shareable: true` in the generated files of three state directories |

**Recommended and taken (2026-12-22): (b).** `shareable` marks a component with a resource policy. Without it, `any("*")` would open databases to outsiders, and a database has no such policy. The import writes it on stores, queues, topics and functions. The only tracked state whose policies name such an action is `qsecure`, in the default topic policy. For queues and topics a `Deny` on the caller stops hiding the route.

The outsider errs toward reachable where a service refuses it: an AWS managed key keeps other accounts out of a secret or a table. The sets of the same account have the route anyway.

### Decision 6: a KMS key's own policy

KMS differs from every other service here: without the key policy, an identity policy gives nothing.

| Option | Effect | Cost |
|---|---|---|
| (a) As a bucket: identity policy or key policy | A role with `kms:*` reads a key whose policy admits one administrator (`d-kms-01`) | none |
| (b) The import drops the identity's Allow when the key policy does not delegate | Right for named statements. A pattern stays: `any("*")` of an administrator, or a `grant`, would still reach the key | Import only |
| **(c) `admits: [read(S), any(A)]` on a component, as `trusts` on a set. An entry that names a set is enough in one account. An entry that names an account needs the set's own Allow as well. Across accounts both are needed** | The three sentences of the page, and patterns obey it | An evaluator rule and a field |

**Recommended and taken (2026-12-22): (c).** `aws_kms_grant` adds named entries. A `"*"` principal is, in the page's words, "every identity in every AWS account": the import names every set of the key's account and `IdentityAnyone` (`d-kms-07`). A key policy that the state does not hold is read as `admits` left out. KMS's own default admits the account, and leaving the field out is one step wider. Grants that AWS services create, and keys shared by AWS RAM, are not in a state; one note per key says so.

In `d-kms-01` the administrator still reaches the key: it can take over the role that the key policy names. That is true in AWS too.

### Decision 7: data under a key

`encryptedWith: [K]` says that the data is lost with the key: `delete(K)` gives `delete` of the store. `encryptedWith: [caller(K)]` says in addition that the reader itself needs `read(K)`, in one request, with one identity.

| Store | Who uses the key | The import writes |
|---|---|---|
| Secret that RDS manages, with a customer key | The caller, and the key cannot change | `[caller(K)]` |
| Other secret with `kms_key_id` | The caller, but an older key may still open it, and the state does not show one | `[K]` and a note |
| Bucket with a default key | The caller, object by object. Objects from before the setting, or with another key named at upload, do not follow it | `[K]` and a note |
| Table, database | The service. RDS says so. The DynamoDB pages leave open whether the reader needs the key | `[K]`; for tables with a note |
| Cloud Storage bucket | The project's service agent | `[K]` |

| Option | Effect | Cost |
|---|---|---|
| **(a) `caller(K)` only where the state proves it, as in the table** | A user who knows better writes `override SecretsmanagerSecretDb { encryptedWith: [caller(KmsKeyK)] }`, which is then the user's claim | An evaluator rule and a field; a note per store |
| (b) `caller(K)` wherever a customer key is configured | More `met`, and wrong for the objects and versions above (`d-kms-05`) | The same, without the notes |
| (c) No link between key and data | Whoever deletes the key deletes nothing (`d-kms-04`) | none |

**Recommended and taken (2026-12-22): (a).** (b) is what most readers expect, so the notes must say why the key is not counted. Deletion is read at its end, although KMS waits 7 to 30 days first. The model has no time in permissions. A key that the state names but does not hold, as in `aws-multiregion-dr`, gets a note and no component.

### Decision 8: a function's resource policy

**Finding: on `1901b67` `lambda:AddPermission` gives nothing.** (Fixed ahead of P50 on 2026-12-22 with three rows, `read`, `write` and `delete` on the function, as queues have; Decision 5 turns them into `grant`.) `lambda:PutResourcePolicy` alone gives nothing, rightly: on a function it is "additionally requiring lambda:AddPermission and lambda:RemovePermission" ([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html)). The import prints `map to no deed of the action table`. Lambda's guide lists [`UpdateFunctionCode`](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html) among the actions that a function's policy may allow. So a caller who may only add a permission can let its own account replace the code, and then holds the function's role. `d-lam-01` is `met` today.

| Option | Effect | Cost |
|---|---|---|
| (a) As today: `aws_lambda_permission` is not modeled | Two routes missed | none |
| **(b) Read its `Allow`s by the action table (`GetFunction`, `DeleteFunction`, `UpdateFunctionCode`); `InvokeFunction` gives nothing, as in P45; `AddPermission` is `grant`** | `d-lam-01`, `d-lam-02` | Both tracked permissions allow only `InvokeFunction` to a service, so no verdict changes there |

**Recommended and taken (2026-12-22): (b). It changes P47**, which kept the resource unmodeled. A permission resource shows only its own statement, so the note that the rest of the policy is unknown stays, and so does P47's reading of a named principal of another account.

**Added on 2026-12-28: `aws_lambda_resource_policy` and `aws_codebuild_resource_policy`.** Each holds the whole policy of a function or a project. The import did not read them, so a role that only such a policy lets at a function was `met` in `cannot`. Now:

- **Their `Allow`s are read** by the action table, like those of `aws_lambda_permission`. The state may hold a permission beside the policy, and then both count.
- **A policy of a version or an alias, and a statement on one, is read as of the function**, toward reachable, and marked: "Resource-based policies apply to a single Lambda resource" ([PutResourcePolicy](https://docs.aws.amazon.com/lambda/latest/api/API_PutResourcePolicy.html)).
- **To call the function is a right on its channel** since P54b, and `lambda:InvokeFunction` in such a policy says who calls ([callers.md](./callers.md#who-the-senders-are)).
- **So is an `aws_lambda_permission` with a `qualifier`**, or with one in its `function_name`. It proved the right on the function itself before, a false `met` of `can`.
- **An action that no page says such a policy may allow proves nothing for `can`.** Lambda [lists the actions](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html), without `UpdateFunctionConfiguration` and `AddPermission`. Of a project AWS says "[a consumer cannot edit or run a project](https://docs.aws.amazon.com/codebuild/latest/userguide/project-sharing.html)". `cannot` reads what the policy says.
- **Whoever may write a project's policy reads the project** (`codebuild:PutResourcePolicy`, decided 2026-12-28). It is a row for `read` and no `grant`, which would give `write` and `delete` as well.
- **What it gives `"*"` proves nothing either.** No page says that these services answer a request without a signature.
- **A `Deny` is not read**, with a note, and stays a doubt for `can`. As a guardrail it would need the row that lifts it (`lambda:RemovePermission`), and it could protect `delete` alone: `write` and `read` have a row each that the policy does not reach.
- **Another account of the state** that may call a function by its own policy is still read as let in, as before: the policy of an alias may lie in another state.

### Decision 9: what a secret unlocks

| Option | Effect | Cost |
|---|---|---|
| (a) The import adds `read(Db)` to every set that reads the secret | It misses a set that reaches the secret in two steps or by a pattern | Import only |
| **(b) `unlocks: [Login]` on a component: who reads it holds the sets, as who writes a function holds its `runsAs`** | The user can also write it by hand | A field, and an edge of a kind the evaluator has already |
| (c) `read(Secret)` as a condition on `read(Db)` | A login is held for good; a condition is checked per request | A new kind of condition |

**Recommended and taken (2026-12-22): (b).** The import writes a set `DbInstanceOrdersLogin` that reads and writes the database, only for a database that some secret unlocks. It lies in an account of its own (`Derived`), so that no pattern of an administrator matches it.

**How the import knows.** Never from a name. Values are compared inside the import and never printed, nor is a hash of them.

| Evidence in the state | Reading |
|---|---|
| `master_user_secret.secret_arn` of the database | Holds the login. A secret that is not in the state otherwise becomes `DbInstanceOrdersMasterSecret` |
| `secret_string`, or its `password`, equals the database's `password` | Holds it |
| The documented JSON has `host` equal to the database's address or endpoint | Holds it, also when the password differs: another user of that database |
| `aws_db_proxy.auth.secret_arn` | Holds a login of the proxy's targets |
| The value equals `aws_iam_access_key.secret` | Holds that `IamUser...` |
| The value is known, matches none of these, and has no `password` key | Holds none |
| Unknown: no version, `secret_string_wo`, binary, or a `password` that matches nothing | **Holds every login whose own place is not proven**, with a note. `override X { unlocks: [] }` is the way out |

**What it cannot know.** A database user made with SQL is in no state, so its password may lie in a secret that is read as holding none. One note per database says so. Credentials for systems outside the state unlock nothing.

A reader of the login is said to reach the database whether or not the network lets it. P44 reads `rds-db:connect` the same way.

### Decision 10: restore and the Data API

**Both change P48's Decision 11, which said that (c) narrows once secrets are modeled.**

**Restore.** A restored instance is a new database that keeps the old logins. Its data is read by a login, by resetting its password, or through the secret RDS makes when the call asks for it.

| Option | Effect | Cost |
|---|---|---|
| (a) Keep P48's (c): restore gives `read` | `d-res-01` stays `unmet` for a caller who can only restore | none |
| (b) Restore gives `read` when the same set may also reset the copy's password | Misses the attacker who restores with one role and resets with another (`d-res-03`) | Import only |
| **(c) A created set for the copy, as P47 has for roles: `DbInstanceOrdersCopy` with `allow: [read(DbInstanceOrders)]`, `createdBy` the sets that may restore. Who may call `rds:ModifyDBInstance` on some copy's name, or restores and holds `secretsmanager:CreateSecret` with `GetSecretValue`, assumes it** | All three cases right | Import only. Today's binary gives the three verdicts on the expected files |
| (d) A component for the copy, with `createdBy` on components | Also right for a set that may modify copies and never restore | A new field, and a component that has no price and adds states to `property` (Decision 1) |

**Recommended and taken (2026-12-22): (c).** The way by a secret was narrowed to Oracle on 2026-12-23 ([Implemented (P50d)](#implemented-p50d)). Under it a set that may only modify copies reads the database once some other set may restore: the copy may be there, made by that other set, and no state would show it. The import writes the created set only for a database that some set may restore. The snapshot-sharing rows and `CopyDBSnapshot` stay as they are. The key of an encrypted snapshot is not required; which identity needs it on restore was not verified.

**`rds-data:ExecuteStatement`** gives its deeds only when the same policies allow `GetSecretValue` on some secret that may hold a login of the cluster. The pages say that Secrets Manager answers the caller's own request. A name that matches no secret of the state may be such a secret, so `Resource: "*"` keeps today's reading (`d-data-02`), and no `GetSecretValue` at all gives nothing (`d-data-01`). A caller who learned the password another way holds the login already.

**`rds-db:connect`** needs no secret and does not change.

### Decision 11: Cloud Storage

| Permission | Deed | Tag |
|---|---|---|
| `storage.objects.get` | `read` | page: "Read object data and metadata, excluding ACLs." |
| `storage.objects.create` | `write` | page: "Add new objects to a bucket." |
| `storage.objects.delete` | `delete` | page |
| `storage.buckets.update` | `delete` | inference: the lifecycle rules are bucket metadata |
| `storage.buckets.setIamPolicy`, `storage.managedFolders.setIamPolicy` | `grant` | page: "Update bucket IAM policies." |
| `storage.objects.setIamPolicy` | `grant`, unless uniform access is on | page: "Update object ACLs." |
| `storage.hmacKeys.create` | `assume` of a set that holds only the account's storage deeds | inference: "Create new HMAC keys for service accounts in a project." |

`storage.buckets.delete` gives nothing on objects, but it is a `write` of a bucket that holds code ([P51h](./compute-roles.md#a-bucket-whose-name-somebody-takes)). All of these permissions are in P53's deny-policy list, and `sources.py` checks each against P48's role data.

- **Grants** on the project, folder and organization inherit; `google_storage_bucket_iam_{member,binding,policy}` and the managed-folder types add theirs.
- **Convenience values. This narrows P48's Decision 9 note to BigQuery.** `roles/viewer`, `editor` and `owner` get the legacy roles that the page names, by the bucket's uniform-access setting. Without uniform access, viewers get the bucket role only, but the default object list "often grants additional access to convenience values", so they are read as reading. An authoritative policy or binding in the state that leaves the values out removes them (`g-gcs-03`).
- **Public access.** `allUsers` and `allAuthenticatedUsers` are `IdentityAnyone`. `public_access_prevention: "enforced"` is a `Guardrail` that `storage.buckets.update` revokes. `inherited` depends on the organization's policy and is read as off, with a note.
- **Lists.** As Decision 4c: with `uniform_bucket_level_access` false, objects are read as public unless prevention is enforced.

| Option | Effect | Cost |
|---|---|---|
| **(a) As above** | Matches what the pages say a new bucket grants | A set per service account whose signing keys someone may create |
| (b) Grants alone, with the note P48 prints today | `roles/viewer` reads no bucket in the model, though the page grants it new buckets (`g-gcs-02`) | none |

**Recommended and taken (2026-12-22): (a).**

### Decision 12: which other stores

| Option | Effect | Cost |
|---|---|---|
| (a) AWS and Cloud Storage only | On Google Cloud, X2 stays open | none |
| **(b) Also Google Secret Manager and Cloud KMS, by the rows below** | `g-sm-01`, `g-kms-01`, `g-kms-02` | 9 permissions, their resource types and IAM resources |
| (c) Also SSM parameters, ElastiCache users, EFS, ECR, BigQuery, Firestore, Spanner | Each needs its own pages | A stage of its own |

| Permission | Deed | Tag and page |
|---|---|---|
| `secretmanager.versions.access` | `read` | page: "Allows accessing the payload of secrets." ([roles](https://docs.cloud.google.com/secret-manager/docs/access-control)) |
| `secretmanager.versions.add` | `write` | page: "Allows adding versions to existing secrets." |
| `secretmanager.secrets.delete` | `delete` | page: "Deleting a secret is an irreversible operation." ([delete](https://docs.cloud.google.com/secret-manager/docs/delete-secrets)) |
| `secretmanager.versions.destroy` | `delete` | inference |
| `secretmanager.secrets.setIamPolicy` | `grant` | inference, from the name |
| `cloudkms.cryptoKeyVersions.useToDecrypt` | `read` | page: "Provides ability to use Cloud KMS resources for decrypt operations only." ([roles](https://docs.cloud.google.com/kms/docs/reference/permissions-and-roles)) |
| `cloudkms.cryptoKeyVersions.destroy` | `delete` | page: "Destroying a key version means that the key material is permanently deleted." ([destroy](https://docs.cloud.google.com/kms/docs/destroy-restore)) |
| `cloudkms.cryptoKeys.setIamPolicy`, `cloudkms.keyRings.setIamPolicy` | `grant` | inference, from the names |

**Recommended and taken (2026-12-22): (b).** Logins come from `google_sql_user.password` compared with `secret_data`. A Google key needs no `admits`: its IAM policy adds to the project's, as for any resource. The services in (c) keep the note that names them. SSM `SecureString` parameters are the largest gap left, since they often hold passwords.

### Decision 13: accounts, guardrails, compromise and notes

- **A bucket's ARN names no account.** (a) Leave `account` out, with a note. (b) Take the state's only account. **Recommended and taken (2026-12-22): (a).** A provider alias may own the bucket, and nothing in the state says so. A component with no account counts as being in everyone's account, which errs toward reachable. It also escapes a guardrail's `over`, so an RCP perimeter does not protect a bucket in the model until the user writes `override S3BucketData { account: ... }` (`d-gr-02`). The note names that remedy. A key, a table and a secret have their account in the ARN, and the same perimeter binds them (`d-gr-01`). An SCP bounds the callers, so it needs no account of the bucket (`d-gr-04`).
- **Existing guardrails begin to bind.** SCPs and RCPs on S3, DynamoDB, KMS and Secrets Manager name deeds that had no target. An SCP that denies `s3:GetObject` alone denies nothing, since `GetObjectVersion` is left (`d-gr-03`). Every new row also counts for Decision 16, so a guardrail that denies `lambda:*` minus `AddPermission` no longer covers `grant`.
- **Created principals** need no new rule. They reach stores by the rights they are given.
- **`resistsCompromise` does not change** (P44, Decision 5). It follows the network, not permissions. The set blocks of `compromise` name the stores and logins.
- **Notes.** The four services leave the "no row" note except for actions without a row. A `terraform` address of a policy, block or ownership resource is folded into its store, not listed as `not modeled`.
- **Drift.** `account`, `admits`, `encryptedWith`, `unlocks` and the policy guardrails join the fields `drift` compares. `drift` names a changed secret by its address only.

### Decision 14: cost

<!-- constrained-by ./sat-performance.md#targets -->

`perf.py` grows the models of P49's targets and times today's binary, alone on the machine, median of three runs, in seconds:

| Model, sets, command | P49 budget | Today | With stores | With stores and secrets |
|---|---|---|---|---|
| `audit-chain` 100 `compromise` | 2.0 | 0.94 | 1.08 | 1.36 |
| `audit-chain` 200 `compromise` | 20.0 | 9.85 | 11.39 | 14.44 |
| `audit-chain` 400 `verify` | 2.0 | 0.59 | 0.59 | 0.77 |
| `chain` 400 `verify` | 6.0 | 2.30 | 2.31 | 2.94 |
| `audit-sparse` 100 `compromise` | 3.0 | 1.36 | 1.41 | 1.84 |
| `audit-sparse` 200 `compromise` | 35.0 | 17.48 | 17.67 | 24.70 |
| `sparse` 400 `compromise` | 4.0 | 1.95 | 2.31 | 3.27 |
| `dense` 100 `compromise` | 4.0 | 1.63 | 1.92 | 2.51 |
| `dense` 200 `compromise` | 50.0 | 16.00 | 18.90 | 24.10 |
| `guarded` 400 `compromise` | 8.0 | 3.83 | 4.66 | 5.10 |
| `guarded` 400 `verify` | 0.1 | 0.02 | 0.02 | 0.03 |

- **Measured: stores.** One store per two sets, read by three sets each. A store is a component whatever its type, so this is its real cost.
- **A stand-in at design time: secrets** (measured with the real field since P50d, [README](../prototype/permissions/datastores/README.md#results-on-p50d-2026-12-23)). One secret per eight sets. Each is written as a function that runs as the login, which is the same edge in today's syntax, and each adds a login set.
- **Not measured at design time: `grant` on a component with its outsider, `admits` and `encryptedWith`.** Today's binary has no equivalent. `grant` is measured since P50b and the other two since P50c, all within every budget ([README](../prototype/permissions/datastores/README.md#results-on-p50c-2026-12-22)). By P49's count a set block asks `n + 3|C|` goals, for `n` sets and `|C|` components. `grant` adds one deed per shareable component to the rounds, and at most `|C|` formulas; `admits` and `caller(K)` add conditions to formulas that exist. An extrapolation, no more.

| Option | Effect | Cost |
|---|---|---|
| **(a) The P49 budgets hold unchanged for models with no store. The grown models get the same budgets as rows of their own, checked at the end of each sub-stage** | Every grown model is under its budget today, by the table | Eleven more rows in `targets.py` |
| (b) Raise the budgets for the growth | Room that nothing measured asks for | none |

**Recommended and taken (2026-12-22): (a).** If a new rule breaks a budget, the user decides then, with the measurement.

### Decision 15: one stage or several

| Sub-stage | Content | Decisions | Needs |
|---|---|---|---|
| P50a | Stores as components, the rows for `read`, `write` and `delete`, the migration of the intents, Cloud Storage grants | 1, 2, 3, 13, part of 11 | |
| P50b | `grant` and `shareable`, resource policies with their Denies, the public access block, lists, `aws_lambda_permission`, convenience values | 4, 5, 8, rest of 11 | P50a |
| P50c | Keys: `admits`, `encryptedWith` | 6, 7 | P50b |
| P50d | Secrets: `unlocks`, restore, the Data API | 9, 10 | P50c for `caller(K)` |
| P50e | Google Secret Manager and Cloud KMS | 12 | P50d |

**Recommended and taken (2026-12-22): split.** Each part ends with its own checks. Between P50a and P50b the model would say `met` where a bucket policy admits a caller, so P50a must keep a note on every store: `the resource policy of X is not read yet`. If that window is not acceptable, P50a and P50b go out together. `lambda:AddPermission` did not depend on stores and went first (2026-12-22). **Taken with it: P50a and P50b go out together**, so that `main` never says `met` where a bucket policy admits a caller.

## Pinned outputs

`sweep.py` read the 30 tracked states; nine hold something this stage changes. These change when the Decisions are taken as recommended:

- **Stores appear** in the generated files of `aws-static-site`, `aws-serverless`, `loki-aws` and `cortex-gcp`, and their intents move (Decision 1).
- **`shareable: true` appears** on the queues, topics and functions of `aws-iam-escalation`, `aws-serverless` and `qsecure`.
- **A note** for the unheld key of `aws-multiregion-dr`.
- **No tracked state** holds a restore or Data API action, a resource-policy `Deny`, a secret or a key, so no login, copy or key link appears in one.
- `t-o6-a3` of `prototype/permissions/templates/checks.py`: `RestoreDBInstanceFromDBSnapshot` alone goes from `unmet` to `met` (Decision 10). The audit's cases 43 and 44, which also reset the copy's password, stay `unmet`.
- `aws-94` of the audit has no store in its state, so it stays `met`.

## Checks

In [`prototype/permissions/datastores/`](../prototype/permissions/datastores/README.md), written before any implementation. The README has the results.

- **`checks.py`**: 47 states. `--today` proves the premises on today's binary; the default mode is for the implementation; `--selfcheck` derives the verdicts from the expected declarations and shows that 32 rejected readings are caught.
- **`oracle.py`**: the P47 oracle with the new rules, 11 mutants, random models. **`core.infra`**: 22 hand-derived verdicts that between them catch every mutant.
- **`availability.py`**, **`perf.py`**, **`sources.py`** and **`sweep.py`**: Decision 1, Decision 14, the rows and quotes, and the pinned outputs.

## Implemented (P50a and P50b)

<!-- derived-from #decision-3-the-aws-rows -->
<!-- derived-from #decision-4-what-a-resource-policy-gives -->
<!-- derived-from #decision-5-rewriting-the-policy-is-grant-on-the-component -->
<!-- derived-from #decision-11-cloud-storage -->
<!-- derived-from #decision-14-cost -->

Decisions 1 to 5, 8, 11 and 13 are implemented. The evaluator is `crates/infracle-core/src/permissions/`. The import is `stores.rs` (the components), `iam_actions.rs` (the rows), `iam_aws/resource.rs` (policies, blocks, lists, grants) and `iam_gcp/storage.rs` (Cloud Storage), under `crates/infracle-core/src/terraform/`. Each item below is a place where the memo was silent, and how the implementation reads it.

**What stays unread, and says so.** Until the later stages land, the import prints a note for each of these:

- **Secrets (Decision 9).** Read since [P50d](#implemented-p50d).
- **Google Secret Manager and Cloud KMS (Decision 12, P50e)** stay `// not modeled:`.

**The language**

- **`grant` on a component without `shareable` is a warning** (`NotShareable`), not an error. A role or a pattern may name both kinds, and the statement gives nothing on the others.
- **`any` covers `grant` only on a component with `shareable`**, so `any("*")` opens no database to outsiders.
- **A chain names the outsider** `a principal outside`. A held `anyone` set is named first when it does the same.

**Resource policies on AWS**

- **They are read without IAM in the state too**, for queues, topics and functions as for stores. A queue that admits another account or anyone now gives that identity its set in a state with no role.
- **`sqs:RemovePermission` and `sns:RemovePermission` revoke** the guardrails of the policy, like `SetQueueAttributes`. Decision 3 lists no row for them. This is an inference toward reachable: a `Deny` added with a label can be removed with it.
- **`s3:PutAccountPublicAccessBlock` revokes** the block of the account, as `s3:PutBucketPublicAccessBlock` revokes that of a bucket. Decision 3 lists no row for it.
- **Whoever may rewrite a bucket's policy also lifts its public access block.** A policy that names one outside account is not public, so the block does not stop it.
- **A guardrail of a bucket whose account is unknown** has `managedFrom` with every account of the state. A bucket's ARN names no account, so without this no pattern would reach the guardrail.
- **A public access block closes a policy only when some `Allow` for anyone has no condition.** When each has one, whether AWS calls the policy public is not read, and the block is read as leaving it open, with a note.
- **A list that names an account by its canonical id** is not read, with a note.
- **An `aws_lambda_permission` or a policy whose component is not in the state** is `// not modeled:`.
- **A `Deny` of `sqs:SendMessage` alone denies `write` again.** Since P53 it did not, because `SetQueueAttributes` and `AddPermission` gave `write` too. Now those are `grant`.

**Cloud Storage**

- **A bucket's own list is read as grants of the legacy bucket roles**, by the page's table of equivalents ("Legacy Bucket IAM roles work in tandem with bucket ACLs", [IAM and Cloud Storage](https://docs.cloud.google.com/storage/docs/access-control/iam)). An entity that names a person, a group, a domain, a service account or a project team gets its deeds.
- **The object roles of the convenience values hold on a bucket without uniform access** even where an authoritative policy of the state leaves them out, since the default object list gives them beside IAM.
- **A public grant on a bucket goes to `IdentityAnyone`.** On Pub/Sub, `allUsers` keeps its name `IdentityAllUsers`.
- **A signing key's set is `<ServiceAccount>Hmac`.** It is written only when the account does something to a bucket and someone may create a key. A service account that has no resource in the state gets none.

**Cost (Decision 14)**

- **A set block leaves out what a set does through a policy it opened when the principal outside does it too.** The block prints answers only, and that term is implied by the outsider's own, unless a guardrail binds the outsider and not the set. The answers are the same; the text of `--smt2` for the block is shorter. A `cannot` keeps its formula, because its chain names the set. Measured with `perf.py --only policies`: [results](../prototype/permissions/datastores/README.md#results-on-p50a-and-p50b-2026-12-22).

**Neighbours of the change**

- **An `OrphanComponent` warning is dropped only for a store with no figure.** One with an `sla` or an `mtbf` is meant for an availability check, so an orphan there is still a mistake.
- **`property` leaves out a store that nothing requires**, so it explores no more states than before. In seven tracked models that already held such a component, only the count in `[N states]` fell.
- **An intent that keeps its hand-written store** writes `override const` with `account`, `terraform` and `shareable: true`. `drift` reports the ones it leaves out ([terraform-flow.md](./terraform-flow.md)).

## Implemented (P50c)

<!-- derived-from #decision-6-a-kms-keys-own-policy -->
<!-- derived-from #decision-7-data-under-a-key -->
<!-- derived-from #decision-14-cost -->
<!-- constrained-by ./grant-scope.md#grant-on-a-set-and-on-an-account -->

Decisions 6 and 7 are implemented. `admits` and `encryptedWith` are fields of a component ([language-reference.md](./language-reference.md#permission-sets)). The evaluator is `crates/infracle-core/src/permissions/mod.rs`; the import is `iam_aws/keys.rs` (key policies and grants) and `stores.rs` (the key of each store) under `crates/infracle-core/src/terraform/`.

`admits` is the first rule here that takes reach away, so an error in it makes a check `met` wrongly. **Whenever the state does not prove that a key policy leaves someone out, the import reads it as letting them in.**

**When a key gets no `admits`**, every set whose own policies allow the key reaches it, with a note:

- The state holds no key policy, an empty one, or one with no statement.
- The policy is not JSON, or some part of it has a form the import does not know. This includes `NotPrincipal`.
- The key is a multi-Region key. "A replica key is a fully functional KMS key with it own key policy, grants, alias, tags, and other properties" ([multi-Region keys](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html)), and a replica may exist outside the state. For the same reason `kms:ReplicateKey` is `grant` on such a key, and on no other. Decision 3 has no such row.

**When an entry is read wider than it is written**

- **A condition the import does not read** is left out of an `Allow`, with a note. So is every constraint of a grant on the encryption context.
- **A principal that is not in the state** (a deleted role, a unique id, a `Federated` principal, a session of an unknown role) is read as its account, with a note. The sets of that account then reach the key by their own policies.
- **A set with no account** is named where the policy names an account, with a note.
- **`"*"`** names every set of the key's account and the anonymous caller, as Decision 6 says, and also the other accounts, whose sets need their own policies as well.
- **A grant whose operations or grantee the state does not give** is read as any.
- **A `Deny` of the key policy** is lifted by whoever's own policies allow `kms:PutKeyPolicy`, even when the key policy does not let them use it.
- **A `Deny` with no `Action` or no `Resource`** denies nothing: such a statement "has no effect" ([key policy overview](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html)). P50b read it as a deny.
- **Actions are matched by deed, not by name.** A role allowed `Decrypt` under a key policy that delegates only `ReEncryptFrom` is read as reading the key.
- **What KMS allows to no other account** (`PutKeyPolicy`, `ScheduleKeyDeletion`, `ReplicateKey`: "Cross-account use: No" in the [permissions reference](https://docs.aws.amazon.com/kms/latest/developerguide/kms-api-permissions-reference.html)) is read as allowed when both sides allow it.

**Grants**

- **`aws_kms_grant` is an entry that names its grantee**, in any account and with no policy of its own: the grantee uses the key "just as they would if the permissions came from a key policy or IAM policy" ([grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)).
- **Whoever may create a grant** reaches `<Key>Grantee`, as since P48, but only when the key policy lets it. The grantee is a principal the caller chooses, so it can hold the data as well as the key. The import therefore gives `<Key>Grantee` `read` of every store under `caller(K)`, with a note on the key. Without this the check would be `met` wrongly.
- **Whoever may write the key policy may then create a grant.** Beside a store under `caller(K)` this gets a set of its own, `<Key>NewGrantee`.
- **A set that another set may be granted** (one whose policies someone may write, or any set of an account where someone may) is trusted by the grantee where the grantee reaches more than the set does.
- **Grants that AWS services create, and AWS RAM shares**, are not in a state. The note of P50b stays. Someone who reaches a key only through one of them is not read, so **a `cannot` on a key can still be `met` wrongly for that reason**.

**Sets that are granted rights, across accounts**

What a set is granted stays in its account ([grant-scope.md](./grant-scope.md#grant-on-a-set-and-on-an-account)). AWS asks for a policy of the caller's own as well, but a role whose policies someone may write can be given one. The import therefore treats every set of an account in which some role may be granted rights as having such a policy:

- **On a key, and on a store under `caller(K)`, of another account** it gets `read`. The key's `admits` still decides whether it uses the key.
- **On any other component of another account** it gets what the component's policy gives the set by name, or its account. This fixes a wrong `met` of P47 and P50b, where only a role that someone may grant directly and that the policy names got it.

A note names each such set. The cost: a set that only another role can grant is itself read as holding that right. A function whose permissions the state does not hold gives such a set nothing, so a `cannot` on it can still be `met` wrongly.

**Data under a key**

- **The table of Decision 7 is followed.** `caller(K)` is written for the secret that RDS manages, and only when the secret and the database name the same key. Where one of them names a key that the state lacks, `[K]` is written, with a note.
- **Also `[K]`**: a queue, the volumes of an instance, a Redis group, an `aws_s3_object` with a key of its own, and the older inline block of a bucket. Decision 7 is silent on them. Leaving them out would have read deletion of the key as harmless.
- **A key AWS manages** (`alias/aws/…`) is no customer key and is left out.
- **A key that the state does not hold** gives a note and no component.
- **`d-kms-06` was answered in P50d**, since it asks about the login a secret holds. Decision 7 alone does not answer it.

**The language, where the Decisions were silent**

- **`admits: []` lets nobody in.** Leaving the field out asks nothing.
- **An entry for an account does not let in a set that has no `account`**, and a warning says so (`AdmitsNoAccount`). The import never writes such a model.
- **On a `shareable` component, whoever holds `grant` rewrites the policy**, and then `admits` stops nobody.
- **`caller(K)` beside a key without `caller` asks for nothing** (`KeyNotRequired`).

**Wrong `met` of P47 and P50b, found here and fixed**, beside the one above

- A principal that a resource policy itself lets rewrite that policy did not lift the policy's own `Deny`s. This held for buckets and the other stores too.
- `aws:SourceArn` or `aws:SourceAccount` under a `Null` operator was read as "for a service only", though it lets everyone in.
- A role of another account of the state with `Action: *` got the pattern `any("*")` and no name. A pattern stops at its account, so what a component of the first account lets that role do was lost.
- A `Deny` in a key policy with no `Action` or no `Resource` was read as a deny, though AWS gives it no effect.
- A policy that names a session of a role (`arn:aws:sts::…:assumed-role/…`) was read as stopped by the role's permissions boundary, and one of a queue or a topic, or a trust policy, was not read at all. "Permissions granted directly to a session are not limited by an implicit deny in an identity-based policy, a permissions boundary, or session policy" ([evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)). A role named by its ARN is still stopped.

**A grant and a permissions boundary.** The KMS pages do not say how they meet. A grantee uses the key "just as they would if the permissions came from a key policy", so a grant to a user's ARN or to a session passes the boundary, and one to a role's ARN does not.

**Checks.** `keys.py` writes random key policies, grants and secrets, evaluates AWS's rules for them independently of the binary, and compares. A check that the rules reach and the binary calls `met` fails it. The figures are in the [README](../prototype/permissions/datastores/README.md#results-on-p50c-2026-12-22).

## Implemented (P50d)

<!-- derived-from #decision-9-what-a-secret-unlocks -->
<!-- derived-from #decision-10-restore-and-the-data-api -->
<!-- derived-from #decision-14-cost -->
<!-- constrained-by ./grant-scope.md#grant-on-a-set-and-on-an-account -->
<!-- constrained-by ./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers -->

Decisions 9 and 10 are implemented. `unlocks` is a field of a component ([language-reference.md](./language-reference.md#permission-sets)). The evaluator is `crates/infracle-core/src/permissions/mod.rs`. The import is `secrets.rs` (what a value holds) and `iam_aws/databases.rs` (copies, the Data API; since P50e the logins are in `logins.rs`) under `crates/infracle-core/src/terraform/`.

**The secret of a restored copy is a way in for Oracle only (the user's decision, 2026-12-23).** Decision 10 (c) let RDS keep the password of a restored copy in a new secret for every engine. The pages allow that at restore for RDS for Oracle only: `ManageMasterUserPassword` of [`RestoreDBInstanceFromDBSnapshot`](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBInstanceFromDBSnapshot.html) and of [`RestoreDBInstanceToPointInTime`](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBInstanceToPointInTime.html) "Applies to RDS for Oracle only", and restoring a cluster from a snapshot has no such option. The import follows the pages: the secret counts for an engine that starts with `oracle`, or one the state does not give. [RDS Custom](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html) (`custom-oracle-ee`) has no managed password. For any other engine, who opens a copy must reset its password or connect to it, and a deny of those two closes the copy.

**Tenant databases (2026-12-23).** An RDS for Oracle CDB in the multi-tenant configuration holds its data in tenant databases, each with a master user of its own. [`ModifyTenantDatabase`](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyTenantDatabase.html) sets that user's password, so it reads and writes the instance, and opens a restored copy as `ModifyDBInstance` does. The import had no row for it and read `met`.

- The row acts on an `aws_db_instance` whose engine starts with `oracle` and ends with `-cdb`, unless the state says `multi_tenant = false`. An engine the state does not give counts too. A deny on any other instance need not cover the action.
- [`DeleteTenantDatabase`](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteTenantDatabase.html) is `delete` of the same instances. RDS keeps the last tenant, so an instance with one tenant is read wider than AWS.
- The conversion of a single-tenant instance takes `rds:ModifyDBInstance`, which gives the database on its own.
- The action needs the instance and the tenant database as resources. The import asks for the instance alone, since it does not read tenant databases from the state. Who may name only the instance is thus read as reaching it, which is wider than AWS.

**What no output holds: a value.** Values are compared in memory. No note, name, error or drift message holds a value, a part of one, its length or a hash. Two errors of the state reader printed the resource they could not read, with its values. They now name its address, type and name only.

**What a secret holds**

- **A text of the value is each string of its JSON**, also in JSON inside a string, in Base64 or percent-encoded, and each value of a file of `KEY=value` lines. A password counts when a text is equal to it, or holds it and it has eight characters or more, the shortest RDS accepts.
- **An address is one of the database, of a cluster's instance or endpoint, of a proxy that leads to it, or of a Route 53 record that points at one of these.** Where the state gives no address, the identifier followed by an RDS host name counts.
- **An address explains one password beside it, and the id of an access key one secret beside it.** A value may hold the settings of a whole application. Any further credential in the same object is read as one the state does not explain, so the secret is unknown.
- **An access key counts by its id or its secret, and a console password by its text.**
- **An identifier and a secret's name count in one Region of one account.** A reference by ARN names one resource. One by a name that several resources have, and none in its own Region, may mean each, and proves nothing of any.
- **A replica has the logins of its source. A database restored from another may still have them**, so it is held as not proven.
- **The place of a login is proven by the master password only**: by the secret RDS manages, or by a value that holds the password. A secret that names the host with another user's password proves no place.
- **A secret holds what all its versions hold together.** One version that is not known makes the secret unknown. So does rotation.

**Read wider than the state proves, each with a note**

- **A value with a text of eight characters or more, under any key, may be the password of a database whose password the state does not give.** Decision 9's table reads a value without a `password` key as holding none. Under a key such as `token` that may be wrong when nothing can be compared.
- **A secret whose ARN is not known yet** is matched against every ARN its name allows, `rds!` for one RDS manages. An `Allow` covers it when it covers one of them, and a `Deny` only when it covers all.
- **A version that names no secret** may be of each secret of the state, and leaves each as unknown as it was.
- **A proxy whose targets the state does not show** makes its secret hold every login.
- **An access key id that is of no key of the state** makes its secret hold every IAM user.
- **A secret with a replica in another Region** is read through each of their ARNs, and its reader is asked for no key.
- **Who opens a copy** is asked for one way only: `rds:ModifyDBInstance` or `ModifyDBCluster` on some name, `rds-db:connect` on a resource id with a wildcard, or, for Oracle, the secret RDS makes. Who may write the policy of that secret counts as its reader. Any set of the account may have restored it. A boundary that leaves one way open leaves them all open.
- **A `Deny` closes a copy only when it covers every way**, on every name.
- **The Data API** asks for one `Allow` of `GetSecretValue` that may name a secret with a login of the cluster. A secret that is not in the state may be one. A `Deny`, a condition or a boundary on that action does not take the Data API away. For Oracle, a ceiling that leaves the secret open leaves the copy open, whoever makes the secret.

**Left out where it adds nothing.** A set that already logs in to the database, by everything on everything or by `rds-db:connect` without a condition, gains nothing from its secret or its copy. When no other set reaches a secret whose ARN is unknown, or a copy, and the state has one account, no boundary, no organization and no `Deny` of a way into a database, neither is written. This keeps the pinned output of `aws-iam-escalation`, whose managed secret has no ARN.

**A wrong `met` that Decision 9 itself leaves.** An unknown secret is read as holding every login whose own place is not proven. A second copy of a proven login, in a secret whose value the state does not show, is therefore not seen. `logins.py` counts these apart. Reading an unknown secret as holding every login would close it, and every state with one unknown secret would then reach every database.

**Not read, so a `cannot` on the database can be `met` wrongly**

- A password in an SSM parameter. Since P51e one that a component is given is read, and so are environment variables and user data ([compute-roles.md](./compute-roles.md#implemented-p51e)).
- `rds-db:connect` on a proxy (`dbuser:prx-…`), and `rds-data:BatchExecuteStatement`, which has no row (a note names it).
- `rds:CreateDBInstanceReadReplica` and `rds:CreateBlueGreenDeployment`, which also make a second database with the data.
- The auth token of an ElastiCache group in a secret.
- An access key made outside Terraform, in a secret whose value the state does not show. An unknown secret is read as holding the access keys of the state only. A note on the secret says so.

**Drift.** `unlocks` is compared for a model with a `cannot`. A login the state proves and the model leaves out is a difference, and so is one of a database or a user of the state that the model adds. A login that is only assumed may be left out: that is the claim its note asks for. A secret that the state only names is compared by its label, and is reported when no declaration has it.

**Cost (Decision 14).** A set block and a `cannot` ask, per round, who reads each component with `unlocks`. A model without the field gives the same output and formula as before, and takes 1 to 2% longer. With one secret per eight sets every row stays within its budget. A login that writes a component which itself runs as a set does not: that is a new escalation, and costs about as much as the same edge by `runsAs` ([README](../prototype/permissions/datastores/README.md#results-on-p50d-2026-12-23)).

**Checks.** `logins.py` draws random secrets, databases, boundaries and policies, evaluates AWS's rules independently of the binary, and compares. It found one wrong `met` while the import was written: a version that names no secret made another secret look whole. Tests written by hand found four more, each fixed: a boundary that leaves a copy's secret open, a database identifier or a secret name that two Regions share, and a value with several credentials, of which an address explained all. `logins.py` draws such values since. The figures are in the [README](../prototype/permissions/datastores/README.md#results-on-p50d-2026-12-23).

## Implemented (P50e)

<!-- derived-from #decision-9-what-a-secret-unlocks -->
<!-- derived-from #decision-12-which-other-stores -->
<!-- derived-from #decision-7-data-under-a-key -->
<!-- constrained-by ./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers -->
<!-- constrained-by ./guardrail-import.md#decision-11-gcp-deny-rules-principals-exceptions-and-conditions -->
<!-- constrained-by ./grant-scope.md#grant-on-a-set-and-on-an-account -->

Decision 12 is implemented. The language and the evaluator did not change. The import is in `crates/infracle-core/src/terraform/`: `gcp_names.rs` (which secret, key or ring a name means), `iam_gcp.rs` (rows and grants), `stores.rs` (components and keys), `secrets/google.rs` (what a secret holds) and `logins.rs` (the sets, for both clouds).

**Components.** `google_secret_manager_secret` and its regional form have the type `secret`, and `google_kms_crypto_key` has the type `key`. Each has an `account` and `shareable: true`. A Google key has no `admits`: its policy adds to that of the project.

**Rows added to those of Decision 12.** Each is an inference from the page named in [`gcp-rows.tsv`](../prototype/permissions/datastores/data/gcp-rows.tsv). Without it a `cannot` would be `met` wrongly.

| Permission | Deed | Why |
|---|---|---|
| `secretmanager.secrets.update` | `delete`, `write` | It sets an expiry, after which Google deletes the secret. It also moves an alias to another version |
| `secretmanager.secrets.rotate`, `secretmanager.secrets.enableManagedRotation` | `write` | A managed rotation adds a version |
| `secretmanager.secrets.backup`, `secretmanager.backups.restore` | `read` | A backup holds every version, and a restore makes a new secret of it. Each is read as enough on its own |
| `cloudkms.cryptoKeyVersions.useToDecryptViaDelegation` | `read` | It decrypts through another Google service |
| `cloudkms.cryptoKeyVersions.useToDecapsulate` | `read` | Only of a key whose purpose is `KEY_ENCAPSULATION`, or not in the state |
| `cloudkms.singleTenantHsmInstanceProposals.execute` | `delete` | Only of a key in a single-tenant HSM, or whose protection level is not in the state. It is a permission on the project, so a grant on a key ring does not give it. The quorum of approvals is not read |

By [Decision 16](./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers) a deny closes a deed only when it covers every row of it. So a deny of `versions.access` alone leaves `read` open, because of the backups, and a note names what is left. No deny closes `read` of a key: `useToDecryptViaDelegation` is not in Google's list of [permissions a deny policy supports](https://docs.cloud.google.com/iam/docs/deny-permissions-support).

**Where a grant attaches.** The `_iam_member`, `_iam_binding` and `_iam_policy` of a secret, a regional secret, a key and a key ring are read, with those of the project, the folder and the organization. A grant on a ring reaches every key of it, and a grant on a key does not reach the ring. A name may hold the project's ID or its number.

**Data under a key.** `encryptedWith` holds the customer key of a bucket and its objects, a Cloud SQL instance, a topic, a secret, a Memorystore instance, an AlloyDB instance (the key of its cluster), a machine and its disks, a Cloud Run service and a function. It is always `[K]`, never `[caller(K)]`: a service agent uses the key. Who deletes the key deletes the data. A key that is no resource of the state leaves a note.

**What a secret holds.** The [rules of P50d](#implemented-p50d) hold, with these differences.

- **A password may have any length.** Cloud SQL asks for none unless the instance has a password policy. A password that is a text of the value, or a whole word in it, is proven. One that is a part of a longer word is read as held, with a note.
- **The passwords of an instance are those of its `google_sql_user`s and its `root_password`.** Its place is proven only when each of them is. A user of a `CLOUD_IAM_` or `ENTRAID_` type has none.
- **An address** is an IP address, the connection name, a DNS name, an endpoint of Private Service Connect, or a Cloud DNS record that leads to one of these.
- **A replica has the logins of its source.** A clone, and an instance restored from a backup, may have them. A restore that names no source may have those of every instance.
- **A service account key unlocks the account**, by its file, the file in Base64, or its private key with any line breaks. A key file of an account with no such `google_service_account_key` unlocks the account its `client_email` names.
- **An HMAC key unlocks `ServiceAccount<Name>Hmac`**, which acts on buckets only (Decision 11).
- **A regional secret that Google rotates holds a login of the instance its rotation names.** With `secret_type` alone, it holds one of every instance.
- **A secret of one cloud may hold a login of the other.** Whether a login's place is proven counts for each cloud on its own.

**Read wider than the state proves, each with a note**

- A version that the state gives no value of, whose value is binary or cut JSON, or that is rotated: the secret holds every login and key whose place is not proven.
- A password or key that the state does not give (write-only, dual password, no user, SQL Server without a root password): any text may be it.
- A user, key, version or grant that does not name its instance, account, secret or key: it is of each one it may be. A project number that no `google_project` gives may be of each project without a number.
- A disabled version, which can be enabled again. A destroyed one is not read.
- An id of a signing key (`GOOG…`) of no `google_storage_hmac_key`: it is of each service account.
- A secret that only a version, a grant or a data source names is a component of its own, with what the state shows of it.
- A condition on a grant is read as holding, and a rule with a denial condition is not read.
- The basic roles reach secrets and keys, also by the members `projectOwner:`, `projectEditor:` and `projectViewer:`.

**Not read, so a `cannot` can be `met` wrongly**

- **A version added outside Terraform beside one that the state has.** The secret is read as holding what the state's versions hold. A note on the secret says so. AWS has the same limit.
- A Cloud SQL user made outside Terraform. One note for each instance says so.
- A second copy of a proven login in a secret of unknown value ([P50d](#implemented-p50d)). `gcp.py` counts these apart.
- A credentials file of the type `authorized_user`, and a private key that belongs to no key of the state and has no file around it.
- A service account key made outside Terraform, in a secret whose value the state does not show. An unknown secret is read as holding the keys of the state only. A note on the secret says so. AWS has the same limit.
- Who may sign or make a MAC with a key, and `cloudkms.cryptoKeyVersions.trustedImportExport`, which Google does not document. Notes name both.

**Named as `not modeled`:** Parameter Manager, `google_kms_secret_ciphertext`, import jobs, Autokey, key handles, EKM connections, `google_kms_crypto_key_version`, `google_sql_ssl_cert`, API keys, and the data sources `google_kms_secret`, `google_kms_secret_asymmetric` and those that list secrets.

**Four wrong `met` that were older.** `gcp.py` found them, and they concerned every kind of Google resource. Each has a test in `crates/infracle-cli/tests/terraform_gcp_secrets.rs`.

- A grant on an organization did not reach a project in a folder whose parent the state does not give. Of a folder grant and an organization grant over a project without a `google_project`, only the first was read.
- The parent that the fallback of O2 assumes was written as `partOf`, so a deny policy of that folder closed the project. `partOf` now says only what the state proves. The assumed place gives direct grants, and a note says where a deny is not read.
- A rule that denies everybody but X also stopped X from opening a policy to itself, when the state had an `allUsers` grant. Such a rule now leaves `allUsers` unbound where somebody may set the policy.
- A rule that names X did not see that X, who may set the policy of the project, can open it to somebody else. A set `Opened<Account>` stands for that principal, unless a rule also denies X the setting.

**Checks.** `gcp.py` draws random projects, grants, deny policies, custom roles, keys and secrets, evaluates Google's rules independently of the binary, and compares. The figures are in the [README](../prototype/permissions/datastores/README.md#results-on-p50e-2026-12-23).

## After P50e

<!-- derived-from #implemented-p50e -->
<!-- constrained-by ./grant-scope.md#semantics -->

The user took these on 2026-12-23. The language and the evaluator did not change.

- **A folder grant reaches a project in a folder that the state does not place** (`gcp-13c`), as an organization grant does since P50e. A note names the folder. It does not where the state places that folder elsewhere (`gcp-13d`), or places the folder of the grant in it.
- **Every imported secret that may hold more than its output says has a note.** A secret of known value: a version added outside Terraform is not read. One of unknown value: a key made outside Terraform is not read. There is none where nothing more could be unlocked, or where RDS or Google's managed rotation writes the secret.
- **The note on an AWS key** no longer says that a `cannot` on `write` is always `met`. Who may change the key policy is read as writing the key.
- **A deny of `versions.access` alone still leaves `read` open**, because of the backups.

**Two more wrong `met` that were older**, both on whom a deny rule excepts. A set of the service accounts of a folder or an organization held those of an unplaced project only when some grant named the same folder. A set named by a project number that the state does not give held nobody. Both are now read as holding whom they may, with a note.

## Left out

- Object-level questions, S3 Object Lock and versioning as protection against `delete`, and the waiting periods for keys and secrets: a `delete` is read as final.
- Multi-Region access points, Object Lambda and S3 Tables. DynamoDB replication between accounts.
- Services that read a store on their own behalf (CloudFront reading a bucket by its service principal).
- The policies of repositories of images: since P51g they are read as those of buckets are ([compute-roles.md](./compute-roles.md#which-component-a-source-is)).
- Secrets passed to a function or machine as environment variables: P51e has them ([compute-roles.md](./compute-roles.md#implemented-p51e)). On Google Cloud, the services of option (c) of [Decision 12](#decision-12-which-other-stores).

## Open questions

- **Does a DynamoDB reader need the customer key?** The page speaks of the service acting for the principal, and of principals who "have permission". Read as not needed.
- **Which identity needs the key when an encrypted snapshot is restored?** Not verified. Read as not needed.
- **What `aws_s3_bucket.policy` holds in a real state with no policy** (empty string or null) was read from the provider's source, not from a real state. The two readings differ in Decision 4d.
- **Whether a public statement alone authorizes a user of the same account under `RestrictPublicBuckets`.** Read as reachable.
- **The access point page's old address** (`access-points-delegating-control`), `auth-and-access_determine-acccess_examples` and KMS's `aws-managed-policies` returned 404. Nothing here relies on them.
