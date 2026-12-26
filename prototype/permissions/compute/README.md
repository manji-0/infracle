# Compute checks: what runs as a role besides instances and functions (P51)

<!-- derived-from ../../../docs/compute-roles.md#checks -->

These checks were written before any implementation, from [compute-roles.md](../../../docs/compute-roles.md) alone. The user took every recommended option on 2026-12-24, and the expected verdicts are those of the recommended options. P51a to P51g are implemented, which is all of P51. Run every command from the repository root. `B` is the binary under test (default `target/release/infracle`).

| File | What it checks | Run |
|---|---|---|
| `checks.py` | 65 Terraform states built with the audit labs (`../audit/awslab.py`, `gcplab.py`) and the organization of `../guardrails/checks.py`: 57 flips and 28 controls | `python3 prototype/permissions/compute/checks.py [--today \| --selfcheck] [B]` |
| `expected/<case>.infra` | The declarations that decide the checks of the case, derived by hand. It leaves out others the import would write. `c-eks-01` and `c-eks-06` have the node group in their wrong readings, because it alone would reach the role | used by `--selfcheck` |
| `expected/<case>.wrong.infra` | A rejected reading; its first line names the check it must change | used by `--selfcheck` |
| `oracle.py`, `load.py`, `core.infra` | The P50 oracle and loader with `codeFrom`, 6 hand-derived verdicts and 2 mutants | `python3 prototype/permissions/compute/load.py --core` |
| `availability.py` | The options of Decision 1 on `aws-ecs-aurora-redis`, a service exposed to the Internet, by hand and as a state that the import reads (P51f), and what a service and a stack change in nine commands on every tracked model | `python3 prototype/permissions/compute/availability.py B` |
| `perf.py` | The P49 models with compute added | `python3 prototype/permissions/compute/perf.py B [--sizes \| --budget [--all] [--only COLUMNS]]` |
| `sources.py`, `data/` | `--table` writes the table that the import's notes come from (`crates/infracle-core/src/terraform/compute_actions.tsv`), and every run fails when it is not what the data gives; `data/gaps.tsv` says what each gap lets a caller do. The 91 AWS rows (68 of the memo's Decision 4, and 23 of P51e) against the service reference and the 124 Google rows (83 of the memo's Decision 4, 6 of P51c and 35 of P51e) against P48's role data and the deny-policy list. The 32 rows of P51g on repositories of images are in `data/image-rows.tsv`. Every writing action of these services and kinds has a row or one reason in `data/no-row.tsv`; `--gaps` lists those that reach compute and are not read. With the downloaded pages, every quote | `python3 -I prototype/permissions/compute/sources.py [--gaps] [--pages DIR]` |
| `names.py` | One name of IAM in two or three accounts ([Names and accounts](../../../docs/iam-import.md#names-and-accounts)): random states with roles, users, groups, instance profiles, instances, functions, policies, boundaries and access keys, some without their ARN or left out, against AWS's rules written out a second time. It fails on a wrong `met`, on an `unmet` that no other world of the same state explains and the rule does not give, on an import that `verify` refuses, and on a `drift` against its own import | `python3 prototype/permissions/compute/names.py B [COUNT [SEED]]` |
| `hosts.py` | P51b: random states of two accounts and two Regions with one set of names in each: ECS services on Fargate and on hosts, Auto Scaling groups with their launch templates, the build and job kinds, one caller with allows and denies. The rules of Decisions 3, 4 and 8 are written out a second time. It fails on a wrong `met`, and in a state that says all, on any verdict that the rules do not give | `python3 prototype/permissions/compute/hosts.py B [COUNT [SEED]]` |
| `groups.py` | P51c: random states of two projects, named by id, by number or not at all, with managed instance groups and their templates, Cloud Run jobs and services, Composer environments and instances of one set of names; custom and predefined roles on projects, a folder, jobs and accounts; authoritative bindings of Editor; deny policies. The rules of Decisions 3, 4, 8, 11 and 12 are written out a second time. It fails as `hosts.py` does, and when a kind of state that it is about never came up. Its first lines say what it does not build | `python3 prototype/permissions/compute/groups.py B [COUNT [SEED]]` |
| `eks.py` | P51d: random states of two accounts and two Regions with clusters of one set of names in each: node groups, Fargate profiles, Auto Mode, self-managed nodes, Pod Identity, add-ons, capabilities, access entries of each type, access policies, `aws-auth`, issuers that are given, missing or of no cluster; one caller with allows, denies and a boundary. The rules of Decisions 3, 4, 5, 8 and 13 are written out a second time. It fails as `hosts.py` does, and when a kind of state that it is about never came up. Its first lines say what it does not build | `python3 prototype/permissions/compute/eks.py B [COUNT [SEED]]` |
| `gke.py` | P51d: the same for GKE, with two projects, two locations, node pools inline and of their own, Autopilot, auto-provisioning, workload pools of the own or another project, the forms of a workload identity, custom roles whose second permission is there or not, conditions and deny policies | `python3 prototype/permissions/compute/gke.py B [COUNT [SEED]]` |
| `given.py` | P51e: random states of two accounts or projects with two databases, a key, secrets and parameters, and one component with one to three things planted in 83 places. Each place comes up in every form in which a state may show it: there, null, absent, empty, withheld, masked, null inside, in Base64, in lines of Base64 in a script, compressed, unparseable, a hash, another version, or without the block above it. What a caller gets follows from what was planted, not from the state. It fails on a `met` that is wrong, but for the readings of `BUCKETS`, which need their note and are counted; on any difference in a state that shows everything; and when a form of a place never came up | `python3 prototype/permissions/compute/given.py B [COUNT [SEED]]` |
| `canary.py` | P51e: a value of its own in each form of each place, and in the databases, keys, secrets and parameters. One more state for each place has what makes the import say more: an address without its password, a login in a URL, a secret outside the state. The output of 20 commands and views, of the language server, of the files of `--smt2` and of 8 broken states is searched for it, its Base64 and its hashes. The same state with values of another length has to give the same model | `python3 prototype/permissions/compute/canary.py B [SEED]` |
| `net.py` | P51f: random states of two accounts or two projects with networks, subnets public or not, groups or firewall rules, hosts, a load balancer, one to three components of every kind that has a network, roles, accounts and keys that may send, and queues or topics. The state then shows each attribute of a network in every form: there, null, absent, empty, or naming what it does not hold. Footholds, reachability and senders follow from what was planted, by a search of its own. It fails on a wrong `met` that is no named exception with its note, on any difference in a state that shows everything, and when a kind, a form or an exception never came up. Its first lines say what it does not build | `python3 prototype/permissions/compute/net.py B [COUNT [SEED]]` |
| `code_from.py` | P51g: random states of two accounts, two Regions and two projects with buckets, repositories of images with mutable and immutable tags, replication, tasks of DataSync and jobs of Storage Transfer Service, versions and lifecycle rules of buckets (P51h), caches, virtual and remote repositories; compute that names an object or an image in 71 places; and an attacker who may do some of what writes. Who gets into what is a search over what was planted. The state then shows each attribute in every form: there, null, absent, empty, masked, withheld, cut, or filled in by a run. It fails on a `met` that is wrong, but for `MISSES`, which need their note and are counted; on a wider answer in a state that shows everything, but for those of `WIDER`; and when a place or a form never came up. Its first lines say what it does not build | `python3 prototype/permissions/compute/code_from.py B [COUNT [SEED]]` |
| `mutants.py` | P51b to P51h: each row on this compute taken out and each condition broken, one at a time. It fails when no check sees the mistake, and when the code it breaks is not there exactly once | `python3 prototype/permissions/compute/mutants.py [--jobs N] [--aws] [--eks] [--google] [--gke] [--given] [--canary] [--net] [--field] [--code] [NAME...]` |
| `sweep.py` | Which tracked states hold such compute | `python3 prototype/permissions/compute/sweep.py` |

`STAGES` in `checks.py` gives each family of cases the sub-stage of Decision 10 that answers it. A flip or a note of a later stage is listed and does not fail. One that passes already fails the run, so a stage has to remove its line, as P51b did for `ecs`, `asg`, `cb`, `cf`, `glue`, `batch`, `sfn` and `gr` (but `c-gr-05`), P51c for `mig`, `job` and `dag`, P51d for `eks` and `gke`, and P51e for `env` and `c-gr-05`. P51f has no case here: `net.py` checks it, and the exposed service of `availability.py` shows its effect. P51g did it for `pull`, and no stage is left.

The compute has no declaration on the binary of `6bd8de1`, which `--today` is for, so a check on it has no verdict there (`none`). `--today` also asserts the lines of the import that state the premise: the resource is `not modeled`, the action has no row, or, for managed instance groups, no line names the resource.

Where an expected file uses no `codeFrom`, `--selfcheck` evaluates it with `load.py` and with the binary, and the two must agree. So today's evaluator already gives every verdict of P51 but those of Decision 7, once the import writes the declarations.

The states are written by hand, after the shapes of the tracked states. They show what the import must do with an attribute, and they do not prove what a provider writes there. Nothing was tested against a cloud account.

## Results on the binary of `6bd8de1` (2026-12-23)

| Command | Result |
|---|---|
| `checks.py --today` | 57 flips, 28 controls, 96 lines of the import; failures 0 |
| `checks.py --selfcheck` | the same checks and 62 wrong imports; failures 0 |
| `checks.py` | 28 controls pass, and since P51a two flips (`c-vm-01`) and one note (`c-note-01`); 55 flips and 4 notes are listed for a later stage; failures 0 |
| `load.py --core` | 6 checks, 2 mutants, failures 0 |
| `availability.py` | ok: 614 models, no exit code differs but for a cost, no line of an unknown kind; 30 decided costs become `not decided` |
| `perf.py` | the small sizes; no verdict of its own |
| `perf.py --budget` | three `deploy` rows, four `written` or `shared` rows over the budget ([Decision 9](../../../docs/compute-roles.md#decision-9-cost)) |
| `sources.py --pages` | 68 AWS rows, 83 Google rows, 29 quotes of the memo, problems 0; 1145 writing actions: 153 with a row, 94 gaps, 898 with another reason |
| `sweep.py` | 11 tracked states |

`perf.py --budget` was run in parts, with `--only`, and not once as a whole. The columns `written` and `shared` ran while the machine had other load.

The pages are not tracked. To check the quotes again, download each page of `data/` and of the memo's table into one directory, under its URL without the scheme and with `/` as `_`.

## What today's binary gets wrong

All of it but `c-vm-01` is the audit's O4, or follows from it. What the audit did not say is how silent some of it is: no line of the import ties the role to an Auto Scaling group, and no line names a managed instance group at all.

Each line is a flip of `checks.py` on `cannot(..., "hold", ...)` or `"read"` with the verdict `met` today.

| Case | The caller holds | The way |
|---|---|---|
| `c-asg-01` | `ssm:SendCommand` | the instances of a group run as an administrator; no note names the role and the group together |
| `c-asg-02`, `c-asg-05` | `ec2:CreateLaunchTemplateVersion`, and `ec2:ModifyLaunchTemplate` | a new version of the template carries another profile |
| `c-ecs-01`, `03`, `08`, `09`, `11`, `14` | `ecs:ExecuteCommand`, `ssm:StartSession`, `ecs:RunTask` | the task role, or the host's role |
| `c-gr-01` | both ways into a task | an SCP closes one of them |
| `c-cb-01`, `c-cf-01`, `c-cf-03`, `c-glue-01`, `c-batch-01`, `c-sfn-01` | one action of the service | the service role |
| `c-vm-01` | `ec2:CreateReplaceRootVolumeTask` | an instance, which the import has today, gets a root volume from an image of the caller's. The import notes that the action maps to no deed |
| `c-glue-02` | `glue:UpdateTrigger` | a trigger starts the job with arguments of its own |
| `c-eks-01`, `03`, `05`, `06`, `08` | `eks:*`, an access entry, or `eks:AssociateIdentityProviderConfig` | the nodes, IRSA and Pod Identity |
| `c-gke-01`, `02`, `07` | `roles/container.developer`, `roles/container.admin`, `roles/container.clusterAdmin` | the nodes and the workload pool |
| `c-gke-04`, `c-gke-05` | a custom role with `container.daemonSets.update` alone, or with a binding and `bind` | the nodes |
| `c-job-01`, `c-dag-01` | an override of a job, an Airflow command | the account of the job or environment |
| `c-env-01`, `c-env-02` | `ecs:ExecuteCommand`, `ecs:DescribeTaskDefinition` | an injected secret, a key in plain text |
| `c-pull-01`, `c-pull-03` | a write of a bucket | the bucket holds the code |
| `c-gr-03` | `iam:PassRole` and `ec2:CreateLaunchTemplateVersion`, under an SCP that denies `pass` | the SCP does not cover the template |
| `c-gr-05` | `lambda:GetFunctionConfiguration`, with a Deny of `lambda:GetFunction` | the settings hold the environment. It is wrong only if Decision 6 counts them as `read` |
| `c-mig-01` | `roles/compute.instanceAdmin.v1` | **not proven**: it depends on whether Google checks `actAs` (Decision 12). The import reads it as `unmet`, with a note |

How well each is supported: for `c-asg-02`, `c-asg-05`, `c-gr-03`, `c-cf-01` and `c-cf-03` a page says that the caller needs no right to pass the role. For the others a page states what the call does, and no page states a check of the right to pass; the service reference lists none for `ExecuteCommand`, `StartJobRun` and `SubmitJob`, and lists one for `StartBuild`, `RunTask` and `UpdateStateMachine` without saying when. `c-ecs-08` and `c-sfn-01` are inferences.
