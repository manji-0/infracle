# Audit of permission sets and the IAM import (December 2026)

<!-- derived-from ./permissions.md -->
<!-- derived-from ./iam-import.md -->

On 2026-12-20 a fable agent audited the P44 permission sets ([permissions.md](./permissions.md)) and the P45 IAM import ([iam-import.md](./iam-import.md)) at commit `737e179`. It checked four things: the worldview, the mapping to AWS and GCP, the templates, and which practical questions can be decided. The probes are in [prototype/permissions/audit/](../prototype/permissions/audit/). The main session reran the top findings; see [Coordinator re-check](#coordinator-re-check-2026-12-20). The "real" verdict of each probe is the agent's reading of the provider's rules. A stage that relies on one starts by confirming it against the provider's page.


## Top findings

- **The solver matches the language.** The oracle gives `diffs 0` on 600 fresh models (seed 4242). Hand probes of deny, grant, cycles and positions behave as `docs/permissions.md` says.
- **Every optimistic error is in the import, and several are silent.** When the import cannot place a permission, it drops it, sometimes with no note. The set then reads `allow: []` and every `cannot` on it is `met`.
- **False alarms have three sources:**
  - the `any("*")` fallback for unknown managed policies;
  - `grant`, which means "everything, with the denies lifted";
  - patterns that also match other accounts and clouds.
- **`compromise` does not scale.** `verify` stays fast.
- **The language cannot express** these:
  - an organization guardrail (SCP);
  - a credential reached by reading a secret;
  - a positive requirement;
  - a question over all sets.

## Probe tables

| Cloud | Checks | Agree | Optimistic | Pessimistic |
|---|---|---|---|---|
| AWS | 76 | 53 | 13 | 10 |
| GCP | 47 | 28 | 13 | 6 |

"Optimistic" means the tool says `met`, but the provider would allow the damage.

### How to reproduce

Run from `prototype/permissions/audit/`. `INFRACLE` overrides the binary, `target/release/infracle` by default. Outputs go to `out/`, which git ignores.

| What | Command | Output |
|---|---|---|
| AWS techniques | `python3 t_aws.py` | `out/aws-table.txt`, `out/aws-<case>.*` |
| AWS extra probes | `python3 t_aws2.py` | stdout |
| GCP techniques | `python3 t_gcp.py` | `out/gcp-table.txt`, `out/gcp-<case>.*` |
| Core semantics | `infracle verify core/c1.infra` | stdout |
| Oracle | `python3 prototype/permissions/oracle.py target/release/infracle 600 4242` (since P47: `P47_NO_RULE=1 python3 prototype/permissions/p47/oracle.py` against a binary before P47, and the same without `P47_NO_RULE` against one after it) | `diffs 0` |
| Fallback survey | `python3 survey.py` | stdout, `repo-states/` |
| Timing | `python3 perf/gen.py N SHAPE`, then `perf/timeit.py` | stdout |

## Optimistic findings (says safe when it is not)

### O1. An outside identity with project `setIamPolicy` reaches nothing (GCP)

- **Cause:** `setIamPolicy` on a project is read as `grant` on the project's service accounts (`iam_gcp.rs:85-89`, `:383-393`). A person holds none of those sets, so the grant gives them nothing. In GCP, the caller can grant any role to themselves.
- **Repro:** case `gcp-08`. Both `cannot` checks for `user:eve` are `met`. The same grant to a service account of the project (case `07`) is `unmet`.
- **Fix:** also write `grant(<own set>)`. Size S.
- **P47:** fixed. `setIamPolicy` on a project is `grant` of that project's `Account`, which gives the caller `any("*")` within it ([grant-scope.md](./grant-scope.md)). `gcp-08`'s four checks are `unmet`, as the real verdict.

### O2. Folder and organization IAM is not read (GCP)

- **Cause:** `GRANTS` has no `google_folder_iam_*` or `google_organization_iam_*` (`iam_gcp.rs:159-178`).
- **Repro:** cases `gcp-13` and `gcp-14` (`roles/owner` on the folder or organization). The set is `allow: []`, and the checks are `met`.
- **Fix:** read both as grants on every project in the state. Size S–M.
- **P47:** fixed. `google_folder_iam_*` and `google_organization_iam_*` are read, a folder or organization is an `Account` with `partOf`, and a grant there reaches the projects below. `gcp-13` and `gcp-14` are `unmet`.

### O3. Actions of a service with no row vanish without a note (AWS)

- **Cause:** `gather_notes` (`iam_aws.rs:681-721`) writes no note for the actions of a service that has no row in the action table. These include `s3:*`, `dynamodb:*`, `secretsmanager:*`, `kms:*`, `ecs:*`, `rds-data:*`, `eks:*`, `codebuild:*`, `cloudformation:*` and `glue:*`.
- **Repro:** case `aws-94`. The set is `allow: []` with no note, and `cannot(IamRoleAtk, "any", "*")` is `met`. `AmazonS3FullAccess` also reads as `allow: []`.
- **Fix:**
  - (a) one note per set, listing the services that have no row. Size S.
  - (b) declare the data stores as components and give them rows. Size L.
- **P46:** (a) done, and its GCP twin (a role that holds no permission of the table). `aws-94` and `aws-47` keep the verdict `met`, since S3 and the other stores are still not modeled (P50); the set now carries the note `the actions of cloudformation, codebuild, dynamodb, ecs, eks, glue, kms, rds-data, s3, secretsmanager, states have no row in the action table; read as giving nothing`. `AmazonS3FullAccess` says it gives no deed ([P46](./iam-import.md#implemented-in-p46)).

### O4. Compute that runs as a role but is not a component

- **Cause:** these have no `runsAs`: ECS, EKS nodes and pods, Auto Scaling groups and launch templates, CodeBuild, Glue, CloudFormation stacks, managed instance groups and GKE.
- **Effect:** actions such as `ecs:ExecuteCommand`, `codebuild:StartBuild` and `cloudformation:UpdateStack` create no takeover edge.
- **Repro:** `out/aws-aurora.infra`.
- **Fix:** model these kinds of compute. Size L.

### O5. `rds-db:connect` on its documented ARN gives nothing

- **Cause:** the import matches the ARN of the declaration, not the documented `dbuser:DbiResourceId/user` form.
- **Repro:** case `aws-40` is `met`. Case `aws-41`, with `Resource: "*"`, is `unmet`.
- **Fix:** build the ARN from `resource_id`. Size S.
- **P46:** fixed. `aws-40` is `unmet`, `aws-41` stays `unmet`. The fixture's `resource_id` is null, so the id is read as unknown, with a note.

### O6. Missing rows on kinds the import declares

- **AWS:**
  - `ssm:CreateAssociation`, `UpdateAssociation` and `StartAutomationExecution` (case `27`)
  - the serial console key action
  - RDS restore and snapshot sharing
  - `rds-data:ExecuteStatement`
  - EC2 snapshot actions
- **GCP:**
  - `cloudsql.instances.login`
  - `iam.roles.update`
  - `deploymentmanager.deployments.create`
  - `cloudbuild.builds.create`
- **Fix:** add the rows. Size M.

### O7. `aws_iam_policy_attachment` is not read

- **Repro:** case `aws-70`. An `AdministratorAccess` attachment written this way leaves `allow: []`.
- **Fix:** read it in `policies()`. Size S.
- **P46:** fixed, for roles, users and groups, and in S3b's reading of senders too. `aws-70` is `unmet`.

### O8. Resource policies give nothing to outsiders or to `"*"`

- **Cause:** only the principals that are roles or users in the state are read (`iam_aws.rs:783-786`).
- **Repro:** case `aws-80`. With `Principal: "*"` and `sqs:*`, `cannot(Atk, "write", Queue)` is `met`.
- **Mismatch:** S3b reads the same policy as open, so the network check and the permission check disagree.
- **Fix:** give the statement's actions to those identities and to every set in the account. Size S.
- **P47:** fixed. `"*"` gives the `anyone` set `IdentityAnyone`, which every attacker holds, and another account its `IdentityAccount<ID>`; S3b and the permission sets read the policy through the same rows. `aws-80` is `unmet`.

### O9. Workload identity federation principals are dropped (GCP)

- **Affected:** `principal://` and `principalSet://` members, which write no identity.
- **Fix:** one identity per pool. Size S.
- **P46:** fixed, one identity per member as written (a subject, or a set of subjects of a pool), not one per pool. `gcp-23` names the identity `IdentityWorkloadGithubRepositoryAcmeApp` and is `unmet`; the case as first written had a pattern as the subject, which the language does not take.

### O10. Principals that an attacker can create

- **Effect:** `iam:CreateRole` combined with an attach action gives nothing. `permissions.md:254` documents this as left out.
- **Fix:** write a grant to the creator itself, with a note. Size S.
- **P47:** fixed differently: `iam:CreateRole`, `CreateUser` and GCP's `iam.serviceAccounts.create` write a created set per account (`createdBy`), which no pattern reaches and no deny of the creator binds. `aws-6b` and `aws-6c` are `unmet`.

### O11. Smaller optimistic readings

- A trust with `"AWS": "*"` still needs the caller's own `sts:AssumeRole`. AWS's evaluation logic says that, within the same account, a resource policy alone is enough.
- A Deny with `StringEquals aws:SourceVpc` is read as `.from(Vpc)`.
- `cannot` on a component with no `runsAs` is vacuously `met`, with no warning.
- A project named by its number matches nothing.
- The `_iam_policy` types of Cloud Run v2, Cloud Functions 2nd gen and instances are missing.

**P47:** a same-account trust that names the caller, the account root, or `"*"` is enough on its own (`aws-54` `unmet`). `cannot(Ro, "hold", "*")` in `core/c1.infra` is `met`: a pattern leaves out the sets held from the start. The `Deny` with `aws:SourceVpc` (`aws-6a`) is unchanged.

**P46:** the vacuous `cannot` gives `VacuousSubject`, and `cannot(X, "hold", "*")` gives `HeldFromStart`; neither verdict changes. A project named by its number is read through `google_project` (`gcp-34`, `34b` `unmet`; `34c` `met`). The three `_iam_policy` types are read. The first two bullets stay open (P47).

## Pessimistic findings (false alarms)

### P1. `any("*")` for an unknown managed policy

- **Coverage:** the table has 14 documents.
- **Survey:** across the repo's states, the unknown policies are `AmazonEKSClusterPolicy`, `AmazonEKSWorkerNodePolicy`, `AmazonEKS_CNI_Policy` and `CloudWatchLambdaInsightsExecutionRolePolicy`. None of them is admin-like.
- **Examples:**
  - In `aws-eks`, both roles hold each other and can delete everything.
  - In `qsecure`, a role with only logging permissions "deletes" another party's machines.
- **Fix:** generate the table from AWS's reference, and match the ARN without its partition. Size M.

### P2. `grant` means "everything, with no denies"

- **Effect:** these actions on a role's own policies read as `unmet`:
  - `iam:PutRolePermissionsBoundary` (case `92`); a boundary gives no permissions of its own.
  - `iam:DeleteRolePolicy` (case `93`)
  - `iam:PutRolePolicy` when a deny sits in an attached policy (case `91`). **Corrected by P47 (Decision 13):** a real escalation, since the added policy may allow the detach; `t_aws2.py` now expects `unmet`
- **Fix:** remove the two boundary rows (S), and split "adds permissions" from "removes permissions" (M).
- **P47:** fixed. A grant adds and lifts nothing; `revoke` lifts one `Policy` or a set's own deny ([grant-scope.md](./grant-scope.md)). `aws-92` and `aws-93` are `met`; `aws-91` stays `unmet`.

### P3. Patterns reach other accounts, other clouds and non-principals

- **Example:** in `p45-checks/aws.expected`, eight roles hold the partner account's identity.
- **Fix:** no pattern or grant reaches an `Identity…` set or an external component (S). Add account and project scope to set targets (M).
- **P47:** fixed with scope (M): a set carries `account`, a pattern stays within it, and outsiders live in their own accounts. `aws.expected`'s `holds:` lines lose the partner identity; In `aws-5a`, `sts:AssumeRole` on `"*"` no longer reaches a role of another account that trusts only its own account: `met`, as the real verdict.

### P4. Preconditions that the import does not require

- **GCP:** `run.services.update` and `compute.instances.setMetadata` count as takeovers without `actAs`. The Cloud Run page states that `actAs` is required, which refutes the D-pass inference.
- **AWS:** `iam:PassedToService` is ignored.
- **By design:** MFA, tag, boundary and `NotResource` denies are dropped.
- **P47:** fixed. A Cloud Run update, a function update or `setMetadata` takes compute over only with `actAs` on the accounts it runs as (`gcp-20`, `21`, `22` agree); `getOpenIdToken` gives nothing (`gcp-31`); `iam:PassedToService` limits `pass` to roles that trust the service, and the statement to `iam:PassRole` (`aws-20`).

## Cannot be expressed

- **X1. An organization guardrail.** A deny that a grant cannot lift is not expressible. A set with `any("*")` and `deny: [delete(Db)]` is `unmet`, because the set grants itself and the grant lifts the deny (`core/c1.infra`).
  **P47:** expressible as a `Guardrail` (`deny`, `bounds`, `over`), which a grant does not lift; only `revoke` of the guardrail does. Its import (SCPs, boundaries, GCP deny policies) is a later stage.
- **X2. Reading a secret to hold a credential.** No deed links reading a secret to holding the credential in it.
- **X3. Questions with no form:**
  - a subject pattern;
  - who can reach X;
  - a positive `can`, which break-glass needs;
  - separation of duties;
  - a credential combined with a network position.

  `cannot(X, "hold", "*")` is always `unmet`, because the subject matches its own pattern.
  **P47:** fixed. A pattern leaves out the sets held from the start. The other questions have a design in [permission-questions.md](./permission-questions.md) (P52).

## Quality

- **Doc drift:**
  - `permissions.md:165` still gives the formula that keeps denies.
  - `permissions.md:9` and `iam-import.md:10` still say the Decisions are open.
  - `iam-import.md:170` promises the note that O3 shows is missing.
- **Noisy notes:** a project `roles/owner` writes one note per service account.
- **Not checked:**
  - `--smt2` against z3, which is not installed;
  - the 14 managed-policy documents against AWS's pages;
  - most of the "inference" rows.

## Escalation techniques

| Technique | Found |
|---|---|
| AWS IAM-only techniques: policy versions, attach/put, group membership, assume-role policy, access keys, login profiles | yes |
| `PassRole` with Lambda, EC2, Glue or CloudFormation; `lambda:UpdateFunctionCode` | yes |
| `ssm:SendCommand`, `StartSession`, EC2 Instance Connect, user data | yes |
| `ssm:CreateAssociation`, the serial console, created principals, ECS, CodeBuild, `UpdateStack` | **no** |
| GCP key creation, token creator, `actAs` with Compute Engine, Cloud Functions or Cloud Run, `setIamPolicy` on a service account | yes |
| GCP `setIamPolicy` on the project | only by a service account of that project |
| GCP folder or organization grants, `deploymentmanager`, `iam.roles.update`, `cloudbuild` | **no** |

## Templates

- **AWS:** 14 of more than 1,000 managed policies. In the repo's states, 5 of 45 sets fall back to `any("*")`.
- **GCP:** 26 permissions, each with its complete list of roles. The lists are accurate, but a role outside every row gives nothing, with no note. An organization custom role that is not in the state reads as every permission.

## Practical questions

| Question | Today |
|---|---|
| Blast radius of a stolen credential over the modeled kinds | yes; pessimistic where P1–P4 apply |
| The same over S3, DynamoDB, secrets, KMS and GCS | no, and silently (O3) |
| Can X reach the production DB | control plane: yes; IAM database authentication: only with `*` (O5); by password: no |
| Escalation to admin | IAM techniques and EC2, Lambda, Compute Engine and Cloud Run: yes; containers, CI, stacks, created principals: no |
| Least-privilege review | only by reading the set blocks; noisy |
| Separation of duties, break-glass | no |
| Cross-account trust | trust policies: yes, but `ExternalId` and OIDC `sub` are ignored; resource policies and GCP federation: no |
| Public exposure | queues and topics: network check only; buckets, keys, functions: no |

## Performance

Synthetic models, release build, 60-second cap:

| Shape | Sets | `verify` | `compromise` |
|---|---|---|---|
| chain | 50 | 0.07 s | 1.54 s |
| chain | 100 | 0.61 s | 27.1 s |
| chain | 200 | 7.90 s | over 60 s |
| sparse | 50 | 0.01 s | 6.61 s |
| sparse | 100 | 0.04 s | over 60 s |

- **Cause:** `compromise` builds one formula per set and asks n + 3|C| queries of it (`mod.rs:67-104`).
- **Why a solver is not needed:** each request chooses its own position, so this fragment is a plain fixpoint.
- **Fix:** compute the blocks by an explicit fixpoint (M). A first step is one formula per model, with assumptions (S).

## Proposed stages

1. **P46: stop the silent optimism.** O1, O2, O5, O7, O9, the O3 note, O11, the vacuous-subject warning, removal of the two boundary rows, and the doc drift.
2. **P47: managed policies as generated data.** P1, the partition, and the O6 rows.
3. **P48: scope of patterns and of `grant`.** P3, P2 and P4.
4. **P49: a fixpoint engine** for performance.
5. **P50: data stores and resource policies.** S3, DynamoDB, secrets, KMS and GCS; O8; X2.
6. **P51: compute that runs as a role** (O4).
7. **P52: language.** X1, X3 and O10, then credentials combined with `resistsCompromise`.

## Decisions for the user

1. **What `grant` gives:**
   - (a) keep it, and add a guardrail that a grant cannot lift;
   - (b) split "adds permissions" from "removes permissions" in the import;
   - (c) both. Recommended.
2. **The fallback for unknown managed policies.** Generate the table first, then keep `any("*")` for the rare remainder.
3. **GCP takeovers require `actAs`.** Recommended. This changes 3 verdicts in `gcp.expected`.
4. **Data stores before P50.** A note only, for now.
5. **Identities as targets.** No pattern or grant reaches them; a statement that names one stays.
6. **Order.** Move P49 earlier if states with more than about 50 sets are expected soon.

## Coordinator re-check (2026-12-20)

I re-ran these myself with the `737e179` release binary:

- **Checks still `met`:** O1 (`gcp-08`), O2 (`gcp-13`, `gcp-14`), O3 (`aws-94`), O5 (`aws-40`), O6 (`aws-27`), O7 (`aws-70`), O8 (`aws-80`).
- **Controls still `unmet`:** `gcp-07` and `aws-41`.
- **Inputs:** each probe's state holds the IAM that the case claims. In `aws-94`, no note mentions `IamRoleAtk`.
- **X1 and the vacuous subject:** `core/c1.infra` gives `cannot(Admin, "delete", Db): unmet`, `cannot(Ro, "hold", "*"): unmet` and `cannot(Ecs, "delete", Db): met`.
- **Timing:** the sparse model has the same shape but was generated afresh, so it is not the same model. `compromise` took 2.3 s at 25 sets and 36 s at 50; `verify` took 0.1 s and 0.05 s.

## Decisions taken (2026-12-20)

<!-- constrained-by #decisions-for-the-user -->

The user took the recommendations, with one rule: a recommendation made because it is quick gives way to the slower option that is semantically right. The table applies that rule to every recommendation, the per-finding fixes and the stage order included.

| Item | The audit's pick | Quick? | Taken |
|---|---|---|---|
| Decision 1, `grant` | (c) a guardrail that no grant lifts, and "adds" split from "removes" | no | (c) |
| Decision 2, unknown managed policies | generate the table, keep `any("*")` for the rest | no; reading unknown content as anything is the sound choice | as recommended. The generated table pins its source and the date, and an ARN matches without its partition |
| Decision 3, GCP takeovers need `actAs` | take it | partly: only Cloud Run is stated on a page | take it per action, after each action's page is fetched. `setMetadata` and `getOpenIdToken` change only if a page supports the change |
| Decision 4, data stores before P50 | a note only | yes | the note stays for every service that has no row, but it does not replace modeling the stores. Data stores move ahead of compute |
| Decision 5, identities as targets | no pattern or grant reaches an `Identity…` set (size S) | yes | sets carry their account or project. A pattern or grant crosses that boundary only where the other side's trust allows it |
| Decision 6, order | P46 first, because its fixes are small | yes | the meaning of `grant`, the guardrail and the scope are designed before any import fix that writes a `grant` |
| O1 | write `grant(<own set>)` | depends on today's `grant` | written against the new meaning of `grant` and scope |
| O2 | grants on every project of the state | yes | follow the folder and organization of each `google_project`. Fall back to every project, with a note, only where the state lacks them |
| O8 | the statement's deeds to every same-account set | yes | the outside and anonymous callers become identities that are joined with the external components of S3b and S3c, so the network and permission checks agree |
| O10 | `grant(<itself>)` with a note | yes | a set for "a principal the attacker creates". The creator's denies do not bind it; the guardrails do |
| O6 rows | add the rows | partly: most were not checked against a page | each row is checked against a page and tagged page or inference, like `iam_actions.rs` |
| GCP roles outside the 26 permissions | not covered by the stages | yes: they give nothing, with no note | generated role data, like AWS's table |
| P49 performance | replace the solver path with a fixpoint | changes the user's request for an SMT-based check | the user's choice (2026-12-20): IAM needs no more than SAT, so the checks stay on a SAT solver (batsat today). The speed-up keeps the solver, for example with one formula per model and assumptions, and does not replace it with a fixpoint |

### Stages

1. **P46:** the import fixes that do not depend on `grant`. These are O5, O7, O9, the O3 note and its GCP twin, and the warning for a vacuous subject. Each case must flip, and the controls `gcp-07` and `aws-41` must not.
2. **P47:** the meaning of `grant`: "adds" and "removes" split, a guardrail that no grant lifts, account and project scope, and the joined identities. Then O1, O2, O8, O10, P2, P3, P4 and Decision 3 against it. The doc drift is fixed here too, because this stage rewrites those sections of `permissions.md`. The memo and its checks come before the implementation.
3. **P48:** generated templates: AWS managed policies, and GCP predefined roles with their permissions. The O6 rows are checked against pages.
4. **P49:** performance on a SAT solver.
5. **P50:** data stores and resource policies: S3, DynamoDB, secrets, KMS and GCS, and X2.
6. **P51:** compute that runs as a role (O4).
7. **P52:** language: positive requirements, subject patterns, separation of duties, and credentials joined with network positions.
