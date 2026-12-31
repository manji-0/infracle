# Compute that runs as a role (P51)

<!-- derived-from ./audit-permissions-2026-12.md#o4-compute-that-runs-as-a-role-but-is-not-a-component -->
<!-- constrained-by ./permissions.md#escalation -->
<!-- constrained-by ./iam-import.md#the-action-table -->
<!-- constrained-by ./iam-import.md#decision-d-pass-pass-and-takeover-preconditions -->
<!-- constrained-by ./grant-scope.md#preconditions-of-a-takeover-p4 -->
<!-- constrained-by ./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers -->
<!-- constrained-by ./managed-templates.md#decision-10-page-or-inference -->
<!-- constrained-by ./data-policies.md#decision-1-what-a-store-is-in-the-model -->
<!-- constrained-by ./sat-performance.md#targets -->

Status: **the user took every recommended Decision (2026-12-24). P51a is implemented ([below](#implemented-p51a)): the rows of [Decision 4](#decision-4-the-rows) on EC2 instances, and notes. So are P51b ([below](#implemented-p51b)), the AWS kinds but EKS, P51c ([below](#implemented-p51c)): managed instance groups, Cloud Run jobs, Composer and Google's default accounts, P51d ([below](#implemented-p51d)): EKS and GKE, P51e ([below](#implemented-p51e)): what the compute is given, P51f ([below](#implemented-p51f)): its networks, its messages, and `drift`, and P51g ([below](#implemented-p51g)): the code and the images that it runs. P51 is complete.** P51h ([below](#implemented-p51h)) closes two false `met`s that it left: a bucket of code whose name somebody takes, and what DataSync and Storage Transfer Service copy. "Today" is the release binary of `6bd8de1`.

The permission import knows three kinds of compute: instances, functions, and Cloud Run services. Everything else that runs as a role is missing. A role that may only call `ssm:SendCommand` takes over an Auto Scaling group whose instances are administrators, and today's answer to `cannot(IamRoleAtk, "hold", IamRoleAdmin)` is `met`. The two lines that say why are `not modeled:` lines that do not name the role. For a managed instance group the import prints no line at all. This memo decides what such compute is in the model, what it runs as, who can put code into it, and what remains a note.

## Overview

| # | Question | Recommended | Changes an earlier Decision |
|---|---|---|---|
| 1 | What it is in the model | A plain `Component` with `runsAs`, attached to its network, never a member of a target group | **the `ignored` rows of T1 and T3; the `runsAs` table of P45** |
| 2 | Which kinds | 15 resource kinds as components; every other resource that names a role gets a note | **P45: a service with no row is a note about the service** |
| 3 | What each one runs as | The task role, plus the host's role where there is a host; an execution role only through what it injects | no |
| 4 | The rows | 68 AWS rows and 83 Google rows, 57 with a page and 94 inferences; every other writing action has a stated reason. [P51c](#the-rows-and-their-second-conditions) adds 6 Google rows | adds rows to P45; **widens Decision 16's groups** |
| 5 | Kubernetes | One component per cluster, which runs as its nodes and its workload identities; `write` is its administration | **P45: a `sub` condition is a note** |
| 6 | What compute is given | Injected secrets and login values are read, in a sub-stage of their own | **P50: environment secrets were left out** |
| 7 | Code that is pulled | A new field `codeFrom` | no |
| 8 | Guardrails, accounts, messages, networks | The existing rules, applied to the new components | S3b and S3c gain senders |
| 9 | Cost | The P49 budgets, also for models with a deployer; three rows fail today and are fixed before P51b | no |
| 10 | Order | A first stage of notes, then six stages | the audit's single P51 |
| 11 | Google's default accounts | The conditional Editor role of the two default accounts is read as granted, with a note | **P48 Decision 12: its quoted sentence is no longer the whole of the documentation** |
| 12 | Managed instance groups without `actAs` | Read as a takeover, with a note. The user skipped the live test (2026-12-25) | **P47 Decision 9, for this one route** |
| 13 | A cluster's administrators whom the state cannot show | A note, and not reachable. **This asks the user to waive the house rule that the unknown is reachable** | no |

The language gains one field, `codeFrom` (Decision 7). It is monotone: a larger attacker never reaches less. Everything else is the syntax of today.

## What the providers document

Pages read on 2026-12-23. Every quote is verbatim, and `sources.py` searches for each one ([Checks](#checks)).

| Subject | Statement | Page |
|---|---|---|
| ECS, hosts | "containers can potentially access credentials for other tasks on the same container instance. They can also access permissions assigned to the ECS container instance role" | [Task IAM role](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html) |
| ECS, Fargate | "Each task running on Fargate has its own isolation boundary" | [Security](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security-tasks-containers.html) |
| ECS, execution role | its credentials "aren't directly accessible by the containers in the task" | [Execution role](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html) |
| ECS, injected values | "container logs and debugging tools have access to the environment variables" | [Secrets](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html) |
| ECS, running a task | "you must add iam:PassRole permissions for each task execution role, task role, or task role override" | [EventBridge role](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/CWE_IAM_role.html) |
| Auto Scaling | "whenever instances launch, Amazon EC2 Auto Scaling launches them with the latest or default version, even if it has changed" | [Launch template permissions](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html) |
| | "a user who is using the launch template could potentially update it to pass an IAM role to an instance even if they don't have the iam:PassRole permission" | same |
| CloudFormation | "Provided that users have permission to operate on the stack, CloudFormation uses this role even if the users don't have permission to pass it." | [UpdateStack](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_UpdateStack.html) |
| | "If no role is available, CloudFormation uses a temporary session that is generated from your user credentials." | same |
| CodeBuild | "A buildspec file declaration that overrides the latest one defined in the build project, for this build only." | [StartBuild](https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html) |
| Glue | "This parameter overrides a script location set in the JobCommand object." | [Job parameters](https://docs.aws.amazon.com/glue/latest/dg/aws-glue-programming-etl-glue-arguments.html) |
| Batch | "The command to send to the container that overrides the default command from the Docker image or the job definition." | [ContainerOverrides](https://docs.aws.amazon.com/batch/latest/APIReference/API_ContainerOverrides.html) |
| EKS, nodes | "If IMDS is not restricted, the Pod's containers also have access to the Amazon EKS node IAM role" | [IRSA](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html) |
| | "Pods configured with hostNetwork: true will always have IMDS access" | same |
| EKS, creator | "This principal doesn't appear in any visible configuration, so make sure to keep track of which principal originally created the cluster." | [aws-auth](https://docs.aws.amazon.com/eks/latest/userguide/auth-configmap.html) |
| EKS, Pod Identity | "The IAM principal that is creating the association must have iam:PassRole" | [Association](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-association.html) |
| Kubernetes | "granting permission to create workloads also implicitly grants the API access levels of any service account" | [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) |
| GKE, authorization | "IAM and Kubernetes RBAC are integrated to authorize users to perform actions if they have sufficient permissions according to either tool" | [GKE RBAC](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/role-based-access-control) |
| GKE, nodes | "Each node's service account credentials continue to be exposed to workloads." | [Cluster metadata](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/protecting-cluster-metadata) |
| GKE, workload identity | "IAM identifies those workloads as the same" for clusters of one project | [Workload identity](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity) |
| Managed instance groups | "All of the operations performed by Compute Engine as part of the MIG are performed by the Google APIs Service Agent for your project" | [Compute Engine IAM](https://docs.cloud.google.com/compute/docs/access/iam) |
| Cloud Run jobs | "Override job configuration for a job execution." | [Permissions](https://docs.cloud.google.com/run/docs/reference/iam/permissions) |
| Composer | "users who can add and modify DAGs and other files in your environment's bucket can run their code on behalf of the environment's service account" | [Access control](https://docs.cloud.google.com/composer/docs/composer-3/access-control) |
| Cloud Build | "with write access to the repository associated with build triggers in the project will have permissions to change the code being built" | [Service accounts](https://docs.cloud.google.com/build/docs/cloud-build-service-account) |

**The machine-readable reference.** AWS now lists, for each API operation, the IAM actions it may check. `data/service-reference.tsv` records it. It is the best evidence on whether a call needs `iam:PassRole`, and it has a limit: it says what some use of the call checks, and not when. `UpdateStack` lists `iam:PassRole`, and the page says the stack's own role needs none. So a listed `iam:PassRole` does not prove a precondition, and a missing one is good evidence that there is none (`StartJobRun`, `SubmitJob`, `ExecuteCommand`, `StartSandbox`, `UpdateNodegroupVersion`).

## Decisions

### Decision 1: what such compute is in the model

<!-- constrained-by ./terraform.md -->

**This changes the import table: `google_compute_instance_group_manager`, its regional form and both templates are `ignored` today, with no line.**

| Option | Effect | Cost |
|---|---|---|
| **(a) A plain `Component`: `type` `vm`, `container`, `kubernetes`, `job`, `workflow` or `stack`, `in` its region, `runsAs`, `account`, `terraform`, and `attaches` and `guardedBy` where the state gives subnets and security groups. No figures. Where the type is not compute for the evaluator, `compromisable: true`. It never `fulfils` a role** | `write(C)` holds what it runs as, by today's rule. No availability figure changes | The effects below |
| (b) The same, and a member of the target group it serves | The generated file checks without hand-written members | A false `met`, measured below |
| (c) One member per zone, from `desired_count` and the subnets | Closest to the machines | The state does not say where tasks run. It guesses a number and a place, and doubles what an intent already declares |
| (d) No component: `pass(Role)` on whoever may take the compute over | No new declaration | `cannot(X, "write", EcsServiceApp)` has no subject. A Deny on the action and a Deny on `iam:PassRole` become one. Nothing for `resistsCompromise` |

**Measured** (`availability.py`, on 614 tracked models and on the state of `aws-ecs-aurora-redis`):

| What | (a) | (b) |
|---|---|---|
| Generated file alone, whose target group has no member | the error `RoleUnderfilled`, as today | **`survives` a zone loss: `met`. Nothing in the state shows it** |
| One task by hand in the lost zone | `unmet`, as today | **`met`** |
| Two tasks by hand | `met`, as today | `met`, with one member too many in every cut |
| Exit codes on the 614 models, cost aside | 0 differ | not run |
| Lines that differ | each names the compute, or is the cost | not run |

What (a) does to the rest:

- **Cost:** a component with no price makes the total `not decided`. That happened to 30 of the 614 models, each with a decided total before. It is loud, and right: the state shows compute that the model has no price for.
- **Diagrams:** one box per compute in its region.
- **`drift`:** it compares what it compares today. It does not compare `runsAs`, so a changed task role is not reported. The implementation has to add that, or say so in the `bounds:` line.
- **Hand-written stand-ins:** no tracked model outside this directory gives one of these addresses, so none collides. An intent that does write `terraform: "aws_ecs_service.app"` gets the error `InvalidClause`, which is loud. A stand-in with no address stays beside the generated component, and it has no `runsAs`. A note names the target group and asks for `runsAs` on the members.
- **No role in the state:** the component is written all the same, without `runsAs`. Its name then exists for `cannot`, and its network position counts.

**With or without the network.** A service in public subnets behind a firewall that admits every address is a foothold. Without `attaches`, `resistsCompromise` answers `met`. With it, `unmet` (`availability.py`, the exposed service). So `attaches` belongs to the design. It can turn a `met` of an existing intent into `unmet`, and it therefore lands in a stage of its own, with every tracked model compared.

**Recommended and taken (2026-12-24): (a), attached.** **Strongest argument against:** the model then holds the same service twice, once by hand for availability and once generated for permissions, and nothing but a note ties them.

### Decision 2: which kinds are in scope

How likely each kind is, is my judgment. It is not measured: 11 tracked states hold any of them, all synthetic (`sweep.py`).

| Kind | Terraform | In P51 |
|---|---|---|
| ECS service | `aws_ecs_service` with its `aws_ecs_task_definition` | component |
| ECS task definition that no service names | `aws_ecs_task_definition` | component: a schedule, a pipeline or a person runs it |
| Auto Scaling group | `aws_autoscaling_group` with its launch template or configuration | component |
| EKS cluster and node group | `aws_eks_cluster`, `aws_eks_node_group`, access entries, Pod Identity associations | components ([Decision 5](#decision-5-kubernetes)) |
| CodeBuild project | `aws_codebuild_project` | component |
| CloudFormation stack | `aws_cloudformation_stack` | component |
| Glue job | `aws_glue_job` | component |
| Batch job definition | `aws_batch_job_definition` | component |
| Step Functions | `aws_sfn_state_machine` | component |
| Managed instance group | both managers with both templates | component |
| GKE cluster and node pool | `google_container_cluster`, `google_container_node_pool` | components |
| Cloud Run job | `google_cloud_run_v2_job`, `google_cloud_run_job` | component |
| Composer | `google_composer_environment` | component |

**Not in P51, each with a note:** CodePipeline, App Runner (closed to new customers, by its documentation), SageMaker, EMR, MWAA, SSM Automation, EventBridge Scheduler and rules, StackSets, Elastic Beanstalk, Dataproc, Dataflow, Workflows, Cloud Scheduler, Cloud Tasks, Cloud Build triggers. Several of them have a documented way in without `iam:PassRole` (`sagemaker:CreatePresignedNotebookInstanceUrl`, `elasticmapreduce:AddJobFlowSteps`). Those are false `met`s that remain, and the note has to say so. For the Google ones the documentation asks for `actAs` to create or update, which is `pass` today.

| Option for the rest | Effect | Cost |
|---|---|---|
| **(a) A note on every resource the import does not model whose values name a role, an instance profile or a service account of the state: which resource, which role, and that whoever changes the resource may act as the role** | Closes the silence for kinds nobody listed | One more pass over the values, and more notes. It matches ARNs and emails exactly, never names |
| (b) A list of known types | Fewer notes | A new type is silent again |
| (c) As today, a note about the trusted service | none | It appears on the role, and not at all for `ec2.amazonaws.com`, the Auto Scaling case |

**Recommended and taken (2026-12-24): the table, and (a).** **Strongest argument against:** 15 kinds are much code for kinds that few states hold, and a reader could take the longer list for a complete one.

### Decision 3: what each one runs as

| Compute | `runsAs` | Not in `runsAs` |
|---|---|---|
| ECS on Fargate | the task role | the execution role |
| ECS on EC2, on managed instances or on external hosts | the task role, the role of the hosts, and the task roles of the other services of that cluster | the execution role |
| Auto Scaling group | the role of the instance profile in the version the group uses; with ECS tasks on it, also their task roles | |
| CodeBuild, Glue, Step Functions, CloudFormation | the service role | a stack without a role runs as nobody: it uses the caller's session |
| Batch | the job role; on EC2 also the instance role | the execution role |
| EKS and GKE | [Decision 5](#decision-5-kubernetes) | the cluster role |
| Managed instance group | the account of the template | the Google APIs Service Agent |
| Cloud Run job, Composer | their account | |

- **Hosts.** The hosts of a service are those of its capacity provider. When the state does not tie the cluster to hosts, every role of an instance profile in the same account is taken, with a note and the `override` that narrows it.
- **Metadata restrictions are not read.** AWS documents ways to close the metadata service to containers. The setting is in user data, in a launch template or in an agent configuration, and it changes per network mode. A note says it is not read.
- **Several revisions.** A service names one revision. An older one can hold another role, and using it needs `iam:PassRole`, which gives `pass` already.
- **A role that is not in the state.** `runsAs` stays without it, and a note gives the ARN. This is what an instance does today. Taking every role instead would make each such service an administrator (`c-ecs-12`).
- **No account named.** A template or a node pool that names no account uses the default account of the project ([Decision 11](#decision-11-googles-default-accounts)).

| Option for the execution role | Effect |
|---|---|
| **(a) Not in `runsAs`; what it injects is given by [Decision 6](#decision-6-what-the-compute-is-given)** | Follows the page |
| (b) In `runsAs` | A shared execution role that reads every secret would make each task a reader of all of them. False `unmet` (`c-ecs-02`) |

**Recommended and taken (2026-12-24): the table, and (a).** **Strongest argument against:** on EC2 the neighbours' roles join only by a sentence with "potentially" in it. A user who has closed the metadata service gets an `unmet` that only an `override` removes.

### Decision 4: the rows

One question decides each row: does the call check the right to pass the role? If it does, the caller holds the role by `pass` already and no row is needed for the takeover. If it does not, the row is `write` on the compute. The tag follows P48 Decision 10. Where a row needs a second action, both must be allowed.

| Action | Deed on | Tag | Condition of the row |
|---|---|---|---|
| `ecs:ExecuteCommand` | `write` service | page | `enable_execute_command` is true or unknown; when it is false, with `ecs:UpdateService` |
| `ssm:StartSession` | `write` service | page | on an ECS task ARN; the same condition |
| `ecs:RunTask`, `ecs:StartTask` | `write` of the hosts | inference | EC2 capacity. A task definition without a role passes none |
| `ecs:UpdateService`, `ecs:CreateService`, `ecs:CreateTaskSet` | `write` of the hosts | inference | with `ecs:RegisterTaskDefinition`, on EC2 capacity |
| `ecs:CreateDaemon`, `ecs:UpdateDaemon` | `write` of the hosts | inference | with `ecs:RegisterDaemonTaskDefinition` |
| `ecs:UpdateExpressGatewayService` | `write` service | inference | the reference lists `iam:PassRole` |
| `ecs:RegisterContainerInstance` | `write` service | inference | EC2 or external capacity: a host of the caller receives tasks with their credentials |
| `ecs:UpdateService` | `delete` service | inference | it can set the count to zero |
| `ecs:DeleteService`, `ecs:DeleteTaskSet` | `delete` service | page | |
| `ecs:UpdateTaskSet` | `delete` service | inference | it can set the scale to zero |
| `ssm:SendCommand`, `ssm:StartSession`, and P45's other rows on an instance | `write` group | page | on some instance ARN |
| `ec2:CreateLaunchTemplateVersion` | `write` group, and `pass` of each EC2 role with an instance profile | page | the group uses `$Latest` |
| `ec2:ModifyLaunchTemplate` | the same | page | with `CreateLaunchTemplateVersion`, the group uses `$Default` |
| `autoscaling:UpdateAutoScalingGroup`, `autoscaling:DeleteAutoScalingGroup` | `delete` group | page | |
| `autoscaling:SetDesiredCapacity`, `autoscaling:PutScheduledUpdateGroupAction`, `autoscaling:BatchPutScheduledUpdateGroupAction` | `delete` group | inference | the first when the group's minimum is zero |
| `ec2:CreateReplaceRootVolumeTask` | `write` instance and group | page | |
| `ssm:CreateAssociationBatch` | `write` instance and group | page | |
| `ssm:RegisterTaskWithMaintenanceWindow`, `ssm:UpdateMaintenanceWindowTask`, `ssm:ResumeSession` | `write` instance and group | inference | |
| `codebuild:StartBuild`, `codebuild:StartBuildBatch` | `write` project | page | |
| `codebuild:StartCommandExecution` | `write` project | page | |
| `codebuild:StartSandbox`, `codebuild:StartSandboxConnection` | `write` project | inference | |
| `codebuild:UpdateProject` | `write` project | inference | the role is an optional field; the reference lists `iam:PassRole` |
| `codebuild:DeleteProject` | `delete` project | page | |
| `cloudformation:UpdateStack` | `write` stack | page | |
| `cloudformation:ExecuteChangeSet` | `write` stack | page | with `cloudformation:CreateChangeSet` |
| `cloudformation:DeleteStack` | `delete` stack | page | |
| `glue:StartJobRun`, `glue:UpdateJobFromSourceControl` | `write` job | page | |
| `glue:CreateTrigger`, `glue:UpdateTrigger` | `write` job | page | a trigger starts the job with arguments of its own |
| `glue:UpdateJob` | `write` job | inference | the role is a required field, so it may check `iam:PassRole` |
| `glue:DeleteJob` | `delete` job | page | |
| `batch:SubmitJob` | `write` definition | page | |
| `batch:DeregisterJobDefinition` | `delete` definition | page | |
| `states:UpdateStateMachine` | `write` machine | inference | the role is an optional field; the reference lists `iam:PassRole` |
| `states:DeleteStateMachine` | `delete` machine | page | |
| `eks:AssociateAccessPolicy` | `write` cluster | page | |
| `eks:CreateAccessEntry`, `eks:UpdateAccessEntry` | `write` cluster | inference | a group of the entry may be bound to anything. Where the state says the mode is `CONFIG_MAP`, with `eks:UpdateClusterConfig` |
| `eks:AssociateIdentityProviderConfig` | `write` cluster | inference | the caller's provider chooses the groups in its tokens |
| `eks:UpdateCapability` | `write` cluster | inference | it maps users to the roles of Argo CD |
| `eks:CreateAddon`, `eks:UpdateAddon` | `write` cluster | inference | the settings of an add-on's pods |
| `eks:UpdateNodegroupVersion` | `write` cluster | inference | with `ec2:CreateLaunchTemplateVersion` |
| `eks:DeleteCluster`, `eks:DeleteFargateProfile`, `eks:DeleteNodegroup` | `delete` cluster, node group | page | |
| `eks:UpdateNodegroupConfig` | `delete` node group | inference | it can set the size to zero |
| `ecs:DescribeTaskDefinition`, `lambda:GetFunctionConfiguration`, `codebuild:BatchGetProjects`, `batch:DescribeJobDefinitions`, `glue:GetJob`, `ec2:DescribeLaunchTemplateVersions`, `ec2:DescribeInstanceAttribute` | `read` | inference | [Decision 6](#decision-6-what-the-compute-is-given) |
| `codebuild:PutResourcePolicy` | `read` | inference | Added 2026-12-28. Its caller may share the project with anyone, itself included, and "[a consumer cannot edit or run a project](https://docs.aws.amazon.com/codebuild/latest/userguide/project-sharing.html)". It had no row before |

| Google permission | Deed on | Tag | Condition |
|---|---|---|---|
| `compute.instanceGroupManagers.update` | `write` group | inference | [Decision 12](#decision-12-managed-instance-groups-without-actas) |
| `compute.instanceGroupManagers.delete` | `delete` group | inference | |
| `container.pods.create`, `container.deployments.create`, `container.daemonSets.create`, `container.statefulSets.create`, `container.jobs.create`, `container.cronJobs.create`, `container.replicaSets.create`, `container.replicationControllers.create` | `write` cluster | page | |
| `container.deployments.update`, `container.daemonSets.update`, `container.statefulSets.update`, `container.cronJobs.update`, `container.replicaSets.update`, `container.replicationControllers.update` | `write` cluster | inference | |
| `container.petSets.create`, `container.petSets.update`, `container.scheduledJobs.create`, `container.scheduledJobs.update` | `write` cluster | inference | old names of the same kinds |
| `container.pods.update` | `write` cluster | page | it may change the image |
| `container.pods.exec`, `container.pods.attach` | `write` cluster | inference | |
| `container.nodes.proxy` | `write` cluster | page | |
| `container.clusters.impersonate`, `container.serviceAccounts.createToken` | `write` cluster | inference | another user of the cluster |
| `container.clusterRoleBindings.create`, `container.clusterRoleBindings.update` | `write` cluster | page | with `container.clusterRoles.bind` |
| `container.roleBindings.create`, `container.roleBindings.update` | `write` cluster | page | with `container.roles.bind` or `container.clusterRoles.bind` |
| `container.clusterRoles.update` | `write` cluster | inference | with `container.clusterRoles.escalate`. Kubernetes binds some cluster roles to every authenticated user |
| `container.roles.update` | `write` cluster | inference | with `container.roles.escalate`. Whether the caller is bound to such a role is not in the state |
| `container.mutatingWebhookConfigurations.create`, `container.mutatingWebhookConfigurations.update` | `write` cluster | page | |
| `container.initializerConfigurations.create`, `container.initializerConfigurations.update`, `container.podPresets.create`, `container.podPresets.update` | `write` cluster | inference | older ways to change a pod on its way in |
| `container.certificateSigningRequests.approve` | `write` cluster | page | with `container.certificateSigningRequests.create` |
| `container.apiServices.create`, `container.apiServices.update` | `write` cluster | inference | the caller's server answers for a part of the API |
| `container.configMaps.update`, `container.secrets.update` | `write` cluster | inference | what a pod starts with may be in them |
| `container.thirdPartyObjects.create`, `container.thirdPartyObjects.update` | `write` cluster | inference | custom resources: a controller may create anything for them |
| `container.clusters.update` | `write` cluster | page | the calls that set the administrator's password and the legacy authorization ask for this permission alone. I did not verify that a current version accepts a password |
| `container.clusters.getCredentials` | `write` cluster | inference | |
| `container.clusters.create` | `assume` of the pool's identities | inference | with `actAs` on an account. The pool is the project's |
| `container.clusters.delete`, `container.namespaces.delete`, `container.deployments.delete`, `container.statefulSets.delete`, `container.daemonSets.delete`, `container.replicaSets.delete`, `container.replicationControllers.delete`, `container.petSets.delete`, `container.cronJobs.delete`, `container.scheduledJobs.delete`, `container.jobs.delete`, `container.persistentVolumeClaims.delete`, `container.persistentVolumes.delete`, `container.thirdPartyObjects.delete`, `container.thirdPartyResources.delete`, `container.customResourceDefinitions.delete` | `delete` cluster | inference | some part of what runs in it, as P50 Decision 2 reads a part of a store |
| `container.deployments.updateScale`, `container.statefulSets.updateScale`, `container.replicaSets.updateScale`, `container.replicationControllers.updateScale` | `delete` cluster | inference | to zero |
| `container.secrets.get`, `container.secrets.list` | `read` cluster | page | |
| `container.validatingWebhookConfigurations.create`, `container.validatingWebhookConfigurations.update` | `read` cluster | page | |
| `run.jobs.runWithOverrides` | `write` job | page | |
| `run.jobs.update` | `write` job | page | with `actAs` on the account, by the same member (P47) |
| `run.jobs.delete` | `delete` job | page | |
| `run.jobs.setIamPolicy` | `write` and `delete` job | inference | the caller grants itself the rows above |
| `run.services.setIamPolicy` | `delete` service | inference | the takeover still needs `actAs` |
| `composer.environments.executeAirflowCommand` | `write` environment | page | |
| `composer.environments.update` | `write` environment | inference | |
| `composer.environments.delete` | `delete` environment | inference | |
| `run.jobs.get`, `run.services.get` | `read` | inference | [Decision 6](#decision-6-what-the-compute-is-given) |

**Every other writing action has a reason.** `sources.py` fails on an action that the service reference marks as a write, in a service that has a row, and on a writing `container`, `run`, `composer`, `cloudfunctions` or instance permission of Google's predefined roles, when it has neither a row nor exactly one reason in `data/no-row.tsv`. There are 1145 of them: 153 have a row, here or in the import's tables, and the others are in five classes. The class says that the action puts no code into compute, needs the right to pass the role, works only beside an action that has a row, acts on something the model does not have, or is a gap. The reasons are my judgment; a page is behind some of them, and the file does not say which. The reference has no resource types for some actions, and 430 EC2 actions on networks, images and volumes are left out by type alone.

**The gaps.** These reach compute, or may, and are not read. P51a writes a note for each that a set holds:

- **Existing instances.** Another root volume: `AttachVolume`, `DetachVolume`, `StopInstances`, `StartInstances`, `RebootInstances`; on Google Cloud `instances.attachDisk`, `instances.detachDisk`, `instances.start`, `instances.startWithEncryptionKey`, `instances.stop`, `instances.suspend`, `instances.resume`, `instances.reset`. A copy of the disk: `CreateImage`, `CreateSnapshots`, `CreateInstanceExportTask`, `BundleInstance`. An SSM document that an association names: `UpdateDocument`, `UpdateDocumentDefaultVersion`. Another source of packages: `CreatePatchBaseline`, `UpdatePatchBaseline`, `DeletePatchBaseline`, `RegisterDefaultPatchBaseline`, `RegisterPatchBaselineForPatchGroup`, `DeregisterPatchBaselineForPatchGroup`. Access that somebody approves: `StartAccessRequest`, `SendAutomationSignal`.
- **Fleets:** `ModifyFleet`, `ModifySpotFleetRequest`. The EC2 guide gives them the launch template's way around `iam:PassRole`.
- **Existing functions.** A shared runtime: `CreateRuntime`, `UpdateRuntime`, `DeleteRuntime`, `RestoreRuntime`, `CreateRuntimeVersion`, `UpdateRuntimeVersion`, `DeleteRuntimeVersion`, `AssociateRuntimeVersion`, `CreateRuntimeAlias`, `UpdateRuntimeAlias`, `DeleteRuntimeAlias`, `AssociateRuntimeAlias`, `PutRuntimeManagementConfig`. I found no page for the first twelve. A limit of zero stops a function: `PutFunctionConcurrency`, `DeleteFunctionConcurrency`, `PutFunctionScalingConfig`.
- **The policy of an existing instance or function:** `instances.setIamPolicy`, `functions.setIamPolicy`. The caller grants itself the delete, and the takeover when it holds `actAs`.
- **Settings of a running thing:** `PutParameter`, `DeleteParameter`, `DeleteParameters`, `LabelParameterVersion`, `UnlabelParameterVersion`, `userworkloadsconfigmaps.update`, `userworkloadssecrets.update`.
- **Stacks:** `CreateStackRefactor`, `ExecuteStackRefactor`, and the code of extensions: `SetTypeDefaultVersion`, `SetTypeConfiguration`, `DeactivateType`, `DeregisterType`, `SetAlias`, `RemoveAlias`.
- **Builds and jobs.** Whose push starts a build: `CreateWebhook`, `UpdateWebhook`. The driver of a connection and the code of a catalog function: `CreateConnection`, `UpdateConnection`, `DeleteConnection`, `BatchDeleteConnection`, `TestConnection`, `PassConnection`, `RegisterConnectionType`, `DeleteConnectionType`, `CreateUserDefinedFunction`, `UpdateUserDefinedFunction`, `DeleteUserDefinedFunction`.
- **Clusters.** A connection to a pod's port, where something may take commands: `pods.portForward`, `pods.proxy`, `services.proxy`. `clusters.connect` and `eks:MutateViaKubernetesApi` are [Decision 13](#decision-13-a-clusters-unknown-administrators).
- **Tags** that a conditional grant or a deny looks at: `*.createTagBinding`, `*.deleteTagBinding`.

**Calls that need no new row**, each a control in `checks.py`:

- `ecs:RunTask` and `ecs:UpdateService` on Fargate, and `autoscaling:StartInstanceRefresh`: the caller needs `iam:PassRole`, or runs only what is configured already.
- `states:StartExecution`, `run.jobs.run`, `cloudformation:CreateChangeSet` alone: they start, or prepare, what somebody else wrote.
- Every Create call that names a role, and `iam:PassRole` with it: P45 D-pass gives `pass` whatever the service.

**ECS Exec has to be on.** "You can't turn on ECS Exec for existing tasks. It can only be turned on for new tasks." ([ECS Exec](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-exec.html)). `UpdateService` has the switch and can force a deployment, so the two actions together are enough (`c-ecs-13`, `c-ecs-14`). A null value is unknown and read as on. A task definition that no service names has no switch in the state, and is read as on. The session also needs rights of the task role itself. They are not read, so the row is wider there on purpose.

**A launch template's default version** does not move with `CreateLaunchTemplateVersion`: I found no parameter for it on the page of the call. So `$Default` needs both actions (`c-asg-05`, `c-asg-06`).

**`iam:PassRole` through a launch template.** The page says that a user without `iam:PassRole` can change the role by way of the template. The service reference lists `iam:PassRole` among the actions of `CreateLaunchTemplateVersion`. The two disagree, or the check covers only some uses. The page describes this very case, so the row follows it.

**`ecs:StopTask` and `ec2:TerminateInstances` on a member** are not `delete`: the service or the group replaces what is stopped.

| Option | Effect |
|---|---|
| **(a) The tables** | |
| (b) Only the `page` rows | 94 rows fewer. `CreateAccessEntry` and the `RunTask` route to a host would give a false `met` |
| (c) `write` for every action the reference marks as a write | No page to read, and `UpdateService` on Fargate becomes a takeover it is not |

**Recommended and taken (2026-12-24): (a).** **Strongest argument against:** the `RunTask` rows chain three facts from three pages. No single page says that a caller without `iam:PassRole` reaches the host's role, and I tested nothing against AWS.

### Decision 5: Kubernetes

A state with a cluster rarely holds what runs in it. Three things are known: the roles of the nodes, the roles that trust the cluster, and part of who administers it.

| Option | Effect | Cost |
|---|---|---|
| **(a) One component per cluster. `write` on it is the right to run a pod of one's choice in it. It `runsAs` the node roles, the roles of its Pod Identity associations, and the identity of its OIDC issuer or workload pool, which already assumes each role that trusts it. One component per node group, which runs as the same** | Whoever administers the cluster reaches all of them | No namespaces: rights in one namespace count as rights in the cluster |
| (b) One component per service account named by a trust policy | Precise where a role names its service account | A pod can use any service account of its namespace, and a node holds the credentials of every pod on it. The precision would be false |
| (c) A note only | none | The audit's finding stays open |

**What is read:**

- **Access entries.** The policies `AmazonEKSClusterAdminPolicy`, `AmazonEKSAdminPolicy` and `AmazonEKSEditPolicy` give `write`. `AmazonEKSViewPolicy` gives nothing. An unknown policy, or a Kubernetes group on an entry, gives `write` with a note.
- **`aws-auth`**, when the state holds the `kubernetes_config_map`: `system:masters` gives `write`; another group gives `write` with a note.
- **The issuer.** A role is of this cluster when its trust names the cluster's issuer (`c-eks-01`, `c-eks-02`). The `sub` condition is then not needed: an administrator can be any service account. The note about the unread `sub` remains for a trust whose cluster is not in the state.
- **GKE.** `container.*` permissions act through IAM alone, whatever RBAC says. Each that writes has a row or a reason ([Decision 4](#decision-4-the-rows)). A binding or a role in the cluster gives more than its writer has only with `bind` or `escalate` (`c-gke-05`, `c-gke-06`). The pool is one per project, so each cluster of the project runs as every identity of the pool. A grant limited to one cluster by a condition is read as every cluster, with a note.

**What cannot be known, each with a note on the cluster:**

- The creator of an EKS cluster, and who the bindings inside a cluster admit ([Decision 13](#decision-13-a-clusters-unknown-administrators)).
- Which pods run, and from which images.

**Recommended and taken (2026-12-24): (a).** **Strongest argument against:** a team that gives developers one namespace each gets an `unmet` for all of them.

### Decision 6: what the compute is given

<!-- constrained-by ./data-policies.md#decision-9-what-a-secret-unlocks -->

**P50 left the environment of functions and machines out. This Decision takes it in, for old kinds and new.** It belongs here because the task definition, the job and the build project carry it, and none of them exists in the model before P51. There are three edges:

| Edge | Reading |
|---|---|
| Code in the container has the injected secret | A derived set `<Component>Environment` with `read` of each secret named by `valueFrom`, in the component's `runsAs`. The secret's own policy and key apply to the execution role, so the derived set needs neither |
| Code in the container has a plain value | P50's matching of values against the logins of the state. A match puts the login in `runsAs` |
| Whoever may describe the resource reads the plain value | The same match gives `unlocks: [Login]` on the component, and the `read` rows of [Decision 4](#decision-4-the-rows) |

- User data and instance metadata are read the same way: they are an environment that anyone on the machine reads.
- No value is printed, nor its length or its hash (P50).
- A value that matches nothing gives nothing. A sensitive value the state marks unknown gives P50's note.

| Option | Effect | Cost |
|---|---|---|
| **(a) The three edges, as a stage after the components exist** | Closes P50's hole. `c-env-01` and `c-env-02` are `met` today | A derived set per component that injects secrets |
| (b) Another stage after P51 | P51 is smaller | A task that holds an administrator's key is `met`, and only a note says so |

**Recommended and taken (2026-12-24): (a).** **Strongest argument against:** plain values make `read` on compute dangerous. A viewer of the whole account then holds each login found in an environment. That is the truth, and it will be the loudest change of P51.

### Decision 7: code that is pulled

Compute runs what lies somewhere else: an object in a bucket, an image behind a tag, a branch of a repository. Whoever writes it runs code as the role.

| Option | Effect | Cost |
|---|---|---|
| **(a) A field `codeFrom: [C, ...]`: whoever reaches the damage `write` on one of them reaches it on this component** | The source and the compute both keep their meaning, and chains work | One field in the grammar, the evaluator and the encoder; one rule in the oracle. The Lean proofs hold no permissions, so nothing changes there |
| (b) `runsAs` on the source, with `compromisable: true` | No new field: writing the bucket holds the role | It says that a bucket runs as a role. `cannot(X, "write", Project)` stays `met`, which is false. What the compute is given ([Decision 6](#decision-6-what-the-compute-is-given)) has to be written twice |
| (c) A note | none | The Composer page states this takeover, and a writer of the bucket gives `met` (`c-pull-01`) |

**What is read:**

- **A bucket the state holds:** the source of CodeBuild, the script of a Glue job, the DAGs of Composer, user data that is an object.
- **An image in a repository the state holds**, when the image is named by a tag. Not when it is named by a digest. This needs the repository as a component: `aws_ecr_repository` with `ecr:PutImage`, and `google_artifact_registry_repository`. **Where the tags are immutable, a push alone does not replace an image. Whoever may also free the tag, or turn the setting off, does** ([What replaces an image](#what-replaces-an-image)). The Decision first said that nobody does. P51g found that the pages say otherwise, and the user changed the wording on 2026-12-26. ECS resolves a tag to a digest at deployment, so the new image runs from the next deployment. That is a delay, and no protection.
- **A repository host outside the state** gets a note that names it: who may push there runs code as the role.
- **A function** takes its code when it is updated. `lambda:UpdateFunctionCode` already covers that, so it has no `codeFrom`. For images the page of `UpdateFunctionCode` says it: "if you update the image tag to a new image, Lambda does not automatically update the function".

**Recommended and taken (2026-12-24): (a).** `oracle.py` holds the rule, and `load.py --core` its hand-derived verdicts and two mutants. **Strongest argument against:** it is a language change for a route that a note could name, and most sources are Git hosts outside any state, where the field says nothing.

### Decision 8: guardrails, accounts, messages and networks

- **Decision 16 of P53.** A deny covers `write` on a service only when it covers every row that gives it: `ecs:ExecuteCommand` and `ssm:StartSession` together (`c-gr-01`, `c-gr-02`). A group that uses `$Latest` adds `ec2:CreateLaunchTemplateVersion` to the routes of `pass` on an EC2 role. An SCP covers `pass` today when it denies `iam:PassRole` and `iam:UpdateAssumeRolePolicy`. Beside such a group it has to deny the template action too (`c-gr-03`, `c-gr-04`). **Some `met` verdicts of today become `unmet`.** They are right: the page describes the route. The new `read` rows widen the groups of functions and instances the same way: a Deny of `lambda:GetFunction` alone no longer covers `read` (`c-gr-05`). The same effect on instances and Cloud Run services has no check.
- **`iam:PassedToService`** stays as P47 Decision 11 reads it. The launch-template route passes to EC2.
- **Accounts.** A component takes the account of its ARN, or of its project. `aws_ecs_task_definition`, `aws_autoscaling_group` and the others all have an ARN.
- **Created principals.** A created role can be put on new compute, which `pass` on it covers. No change.
- **Unknown ARNs.** The instances of a group and the tasks of a service are not in the state. An Allow covers them when it matches some such ARN, a Deny only when it matches all. This is P48's reading of copies.
- **Google deny policies.** Google's list of deniable permissions has no `container.pods.*` or other in-cluster permission (`sources.py`), so no deny policy covers `write` on a GKE cluster.
- **`resistsCompromise`.** An attached component is a foothold and a relay as an instance is, and reaches what its firewall is admitted to.
- **S3b and S3c.** They ask which components run as a role that may send. The new components become `senders`. Today such a role gets the note that no part of the state takes it. A `resistsCompromise` over a queue can become `unmet`.

| Option | Effect |
|---|---|
| **(a) The existing rules, with the last two in the network stage** | One meaning for old and new compute |
| (b) New compute only for `cannot` | No verdict of `resistsCompromise` changes, and two parts of the tool disagree about one service |

**Recommended and taken (2026-12-24): (a).** **Strongest argument against:** three kinds of verdict change in one stage number, and a user who only upgrades sees them all.

### Decision 9: cost

<!-- constrained-by ./sat-performance.md#targets -->

`perf.py` grows the models of P49's targets with one compute per four sets and times today's binary, in seconds. In `idle` nobody writes the compute. In `deploy` two sets write all of it, as a pipeline and an administrator do. In `written` each compute has a writer of its own, spread over the model. In `shared` one compute in five is a cluster that runs as six sets and has three writers. The tool stops a run at six times the budget, or at 10 s if that is more.

| Model, sets, command | P49 budget | Today | `idle` | `deploy` | `written` | `shared` |
|---|---|---|---|---|---|---|
| `audit-chain` 100 `compromise` | 2.0 | 1.02 | 1.18 | 1.17 | 1.19 | 1.87 |
| `audit-chain` 400 `verify` | 2.0 | 0.62 | 0.65 | 0.29 | 0.65 | 0.35 |
| `chain` 400 `verify` | 6.0 | 2.57 | 2.73 | 1.49 | 2.73 | 1.62 |
| `audit-sparse` 100 `compromise` | 3.0 | 1.35 | 1.45 | 2.27 to 3.28 | **9.40** | **stopped** |
| `sparse` 400 `compromise` | 4.0 | 1.99 | 2.25 | **stopped** | **4.01** | **stopped** |
| `dense` 100 `compromise` | 4.0 | 1.80 | 2.10 | 2.03 | 2.14 | 2.19 |
| `guarded` 400 `compromise` | 8.0 | 3.88 | 4.58 | **stopped** | **8.95** | **stopped** |
| `guarded` 400 `verify` | 0.1 | 0.02 | 0.02 | **stopped** | 0.03 | **0.12** |

The columns come from two runs on one machine. In the second, `deploy` and Today ran alone.

- `audit-sparse` 100 with `deploy` is on the border of its budget: 2.27 s by the method above, 2.32 s and 3.28 s in single runs, and 3.16 s while another program ran.
- **Components alone are cheap.** `idle` is within every budget.
- **Edges are what costs.** The edges of `written` as plain `pass`, with no compute at all, take 9.13 s on `audit-sparse` 100. This is P50's finding again.
- **One writer of much compute is the likely shape, and it is slow on large models.** It is felt between 200 and 400 sets (`--sizes`, one run each):

| Model, command | Sets | Today | `deploy` | The same edges as `pass` |
|---|---|---|---|---|
| `sparse` `compromise` | 200 | 0.37 | 0.75 | 0.65 |
| | 400 | 2.02 | over 40 | over 40 |
| `guarded` `verify` | 200 | 0.01 | 0.27 | 0.03 |
| | 400 | 0.02 | **over 40** | 4.01 |
| `audit-sparse` `compromise` | 200 | 18.38 | 26.08 | 24.73 |

- On `guarded` the compute itself adds to the edges: 400 sets take over 40 s through `write` and `runsAs`, and 4 s through `pass`. With fewer compute on the same 400 sets, 10 take 0.11 s and 20 take 6.62 s. The reasons are below.
- `codeFrom` was not measured here: the binary of that day had no equivalent. Since P51g it has two columns of `targets.py`, `source` and `line`, with the budgets of `deploy` but for one row ([Implemented (P51g)](#implemented-p51g)). The three rows of `targets.py` with a budget over 10 s were not run with P49's method.

| Option | Effect | Cost |
|---|---|---|
| **(a) The P49 budgets hold for the models of today, and `idle` and `deploy` become rows with the same budgets. The three `deploy` rows that fail, and the one on the border, are fixed before P51b lands. `written` and `shared` are recorded without a budget** | An import that names a deployer does not make `verify` stall | Work on the closure or the encoding, of a size I cannot state. It delays the first takeover verdict |
| (b) No new budgets; the slow rows are written down | P51b lands at once | `verify` on a large guarded model goes from 0.02 s to more than 40 s |
| (c) Fewer edges: a cluster runs as one set that passes the others | Fewer `runsAs` | A guardrail that denies `iam:PassRole` would cut the edge: a false `met` |

**Recommended and taken (2026-12-24): (a).** P51a does not wait for it. **Strongest argument against:** the shapes are synthetic, no tracked state has 400 sets, and the fix may cost more than the rest of P51.

**The speed is implemented (2026-12-24).** The table is from before Decision 8 of sat-performance.md, which is for `guarded` 400 with `deploy`. The cause, the fix and every row are in [sat-performance.md, Implemented (P51)](./sat-performance.md#implemented-p51). Every formula, chain and `--smt2` file is as before. In seconds:

| Model, sets, command | Budget | `deploy` before | `deploy` now | `idle` now | `written` now | `shared` now |
|---|---|---|---|---|---|---|
| `audit-sparse` 100 `compromise` | 3.0 | 2.27 to 3.28 | 1.07 | 0.76 | over 12 | over 12 |
| `sparse` 400 `compromise` | 4.0 | over 40 | 0.57 | 0.41 | 0.43 | 1.13 |
| `guarded` 400 `compromise` | 8.0 | over 40 | **over 32** | 0.43 | 0.54 | 2.23 |
| `guarded` 400 `verify` | 0.1 | over 40 | **over 10** | 0.02 | 0.02 | 0.02 |

- **The cause was one `cannot`, not the blocks.** Once a set that is held under a condition has two ways in, the formula of a check grows to its bound of rounds: 1,200 for `sparse`, 2,860 for `guarded`. The eleventh compute gives `S0256` its second way in, which is the jump between 10 and 20. Each round cost a pass over all pairs of sets.
- **`write` through `runsAs` was slower than `pass` because it reaches more.** In `guarded` four ceilings close 65 of the `pass` edges and none of the writes: 40 sets are reached against 398.
- **The two rows that are left needed a decision.** One check there is a formula of 88 million clauses, and no way of writing it meets the budget. [Decision 8 of sat-performance.md](./sat-performance.md#decision-8-the-formula-of-a-check-whose-rounds-do-not-end) is taken: such a check ends at the round that changes nothing. `compromise` then takes 0.74 s and `verify` 0.09 to 0.15 s, by the load of the machine. It changes no model we have.
- **`idle` and `deploy` are rows of `targets.py`** with the P49 budgets.

### Decision 10: the order

Each stage leaves a note for what the next ones read, so no main in between answers `met` in silence.

| Stage | Content |
|---|---|
| P51a | Notes only: Decision 2 (a), the four Google types out of `ignored`, and a note on each action of [Decision 4](#decision-4-the-rows) that a set holds, rows and gaps. And the five new rows on EC2 instances (`c-vm-01`), which are a wrong `met` of today on a kind that exists |
| P51b | First the speed of [Decision 9](#decision-9-cost). Then the AWS kinds but EKS: components without a network, `runsAs`, rows, the groups of Decision 16. The note says that network and environment are not read |
| P51c | Managed instance groups, Cloud Run jobs, Composer, [Decision 11](#decision-11-googles-default-accounts), [Decision 12](#decision-12-managed-instance-groups-without-actas) |
| P51d | EKS and GKE |
| P51e | What the compute is given |
| P51f | `attaches`, `guardedBy`, `senders`, and `drift` of `runsAs` |
| P51g | `codeFrom`, buckets that hold code, and image repositories |

| Option | Effect |
|---|---|
| **(a) These seven** | The silence ends first |
| (b) One stage | One review of everything. No main in between, and a very large change |
| (c) Kinds first, notes last | Silence stays until the end |

**Recommended and taken (2026-12-24): (a).** **Strongest argument against:** the output of `import` changes seven times, and each time the user regenerates files.

### Decision 11: Google's default accounts

**P48 Decision 12 quotes that the Google APIs Service Agent "is automatically granted the Editor role at the project level". A page now says when.** By default the agent holds `roles/compute.instanceGroupManagerServiceAgent`. It holds Editor "if your project was created before April 2026 or if you enable the Cloud Deployment Manager API" ([Service account types](https://docs.cloud.google.com/iam/docs/service-account-types)). Other pages still state Editor without a condition. The Compute Engine default account "might automatically be granted the Editor role on your project", depending on an organization policy.

| Option | Effect |
|---|---|
| **(a) Editor for both, unless the state shows an authoritative binding without them; the note gives the two conditions** | The state does not say when a project was created. A caller of Deployment Manager has the API enabled, which is the second condition |
| (b) The narrower default role | A false `met` for each project from before April 2026 |
| (c) Editor only when the state shows the grant | The same, for the Compute Engine default account |

**Recommended and taken (2026-12-24): (a).** It keeps the agent's reading of P48 and changes only its note; the identity of the Compute Engine default account is new. **Strongest argument against:** a new organization enforces the policy that removes the grant, so each group and each node pool without an account of its own reads as an Editor there.

### Decision 12: managed instance groups without `actAs`

A member with `roles/compute.instanceAdmin.v1` and no right on any account can write a new template and set it on the group. Compute Engine then creates the machines as the Google APIs Service Agent. Does it check that the member may use the account of the template?

- **For a check:** the role's description says that a user who manages instances that run as an account must also have Service Account User.
- **Against a check:** the pages of `instanceTemplates.insert`, `instanceGroupManagers.patch` and `setInstanceTemplate` list the permissions they need, and `actAs` is not among them. The page of `instances.insert` lists it. The page on groups says who is validated: "Compute Engine validates that the Google APIs Service Agent has the following role and permissions".

I found no page that settles it, and I did not test it.

| Option | Effect |
|---|---|
| **(a) `write` without `actAs`, with a note that names the open question** | `c-mig-01` becomes `unmet`. If Google checks, it is a false alarm with its reason beside it |
| (b) `actAs` needed, as P47 Decision 9 has it for an instance | If Google does not check, a false `met` |

**Taken: (a) (2026-12-24), without a live test (2026-12-25).** The recommendation asked for a test before P51c lands, with one project, one member with the role and one group. The user skipped it, so the reading and its note stay, and the question stays [open](#open-questions). If Google checks `actAs`, the `unmet` is too wide. This reading makes no false `met`. **Strongest argument against:** P47 already chose the other reading for instances on the strength of a page, and the role's description leans the same way here.

### Decision 13: a cluster's unknown administrators

The house rule resolves what the state does not say toward reachable, with a note. Two facts about a cluster are of that kind, and the recommendation departs from the rule for both.

| The creator of an EKS cluster | Effect | Cost |
|---|---|---|
| **(a) A note on the cluster, unless `bootstrap_cluster_creator_admin_permissions` is false. The note asks for `write` of the cluster on the set that created it** | The checks stay useful | **A false `met` for the creator, until somebody reads the note** (`c-eks-04`, `c-eks-07`) |
| (b) Every set that may call `eks:CreateCluster` | Follows the rule in part | It blames people who created nothing, and misses a creator who lost the permission |
| (c) Every set of the account | Follows the rule | Every check on a cluster is `unmet`, for every role |

| Bindings inside a cluster | Effect | Cost |
|---|---|---|
| **(a) A set that can only connect (`container.clusters.connect`, `eks:AccessKubernetesApi`) gets nothing, with a note** | A viewer is a viewer | **A false `met` when RBAC gives it more** (`c-gke-03`) |
| (b) Such a set gets `write` | Follows the rule | Each cluster viewer is an administrator. And connecting by IP address needs no such permission, so the rule would have to reach every set |

**Recommended and taken (2026-12-24): (a) for both.** The three cases named above are expected values of this recommendation: another choice changes them. **Strongest argument against:** the creator is the one principal certain to be an administrator, and this is the one place where the design leaves a known false `met` to a note.

## Checks

`prototype/permissions/compute/`. The [README](../prototype/permissions/compute/README.md) has the results. `B` is the binary.

| Command | What it shows |
|---|---|
| `python3 prototype/permissions/compute/checks.py --today B` | Each verdict of today, and the lines of the import that explain it |
| `python3 prototype/permissions/compute/checks.py --selfcheck B` | The declarations P51 must write give the verdicts of this memo, by the oracle and by today's binary; each rejected reading changes one |
| `python3 prototype/permissions/compute/checks.py B` | For the implementation |
| `python3 prototype/permissions/compute/load.py --core` | `codeFrom` and its mutants |
| `python3 prototype/permissions/compute/code_from.py B COUNT SEED` | [P51g](#implemented-p51g): what the import reads as code, against a planted world |
| `python3 prototype/permissions/compute/availability.py B` | Decision 1 |
| `python3 prototype/permissions/compute/perf.py B` | Decision 9, small sizes; `--sizes` and `--budget` give its tables |
| `python3 -I prototype/permissions/compute/sources.py --pages DIR` | Rows against the service reference and the role data, a row or a reason for every writing action, quotes against the pages |

**Terraform attributes.** The states follow the tracked ones for ECS, Auto Scaling, EKS clusters and node groups, managed instance groups and GKE. I wrote the attributes of CodeBuild, CloudFormation, Glue, Batch, Step Functions, SageMaker, capacity providers, access entries, Pod Identity, the EKS `identity` and `access_config` blocks, Cloud Run jobs and Composer from memory. The implementation must check each against the provider's documentation. P51b did for its kinds ([result](#the-providers-attributes)), and P51c for its own ([result](#checked-1)). P51g did for the attributes that name code ([the table](#where-the-code-of-a-component-is-named)).

## Implemented (P51a)

### Five rows on an instance

The rows of [Decision 4](#decision-4-the-rows) on `aws_instance` were a wrong `met`: a set with `ec2:CreateReplaceRootVolumeTask` alone gives an instance a root volume of its own and holds the instance's role (`c-vm-01`). Pages read on 2026-12-24.

| Action | Resource types ([reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html)) | How the row is matched |
|---|---|---|
| `ec2:CreateReplaceRootVolumeTask` | `instance`, `replace-root-volume-task` and `volume`, each required; `image`, `snapshot` | The instance's ARN, as `ssm:SendCommand` |
| `ssm:CreateAssociationBatch` | `document`, required; `instance`, `managed-instance` | The instance's ARN, as `ssm:CreateAssociation` |
| `ssm:RegisterTaskWithMaintenanceWindow` | `maintenancewindow` | Any window of the instance's account and Region |
| `ssm:UpdateMaintenanceWindowTask` | `maintenancewindow` and `windowtask`, each required | Any window or task of them |
| `ssm:ResumeSession` | `session` | Any session of them |

- **The last three name no instance.** "If you specify a resource-level permission ARN in a statement using this action, then it must be of this type" ([Actions table](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html)). So an Allow or a Deny on the instance's ARN does nothing to the call. The caller chooses the instance in the request (`Targets`), or the session has it. The state does not say which window or session may reach which instance, so an Allow that covers some of them gives `write`, and a Deny takes it away only when it covers every one. This is the reading of copies ([P48, Decision 11](./managed-templates.md#decision-11-new-aws-rows)).
- **A maintenance window needs no `iam:PassRole`:** "If you do not specify a service role ARN, Systems Manager uses a service-linked role in your account" ([RegisterTaskWithMaintenanceWindow](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_RegisterTaskWithMaintenanceWindow.html)).
- **The note:** `aws_iam_role.batch: ssm:ResumeSession acts on a maintenance window or a session, which names no instance; read as reaching aws_instance.app`. It is left out where the same statement writes the instance by a row that names it.
- **The caller's own sessions give nothing.** AWS's sample policy allows `ssm:ResumeSession` under `StringEquals` on `ssm:resourceTag/aws:ssmmessages:session-id` with `${aws:userid}`: "you allow a user to resume and end only the sessions that they started" ([sample policies](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-restrict-access-examples.html)). Starting one is `ssm:StartSession`, which has its own row, so the statement gives nothing more, with a note. **The other sample, `session/${aws:username}-*`, is read as reaching every instance.** The page says that it too covers only the user's sessions. By the format it gives for a session's ID, `bob-*` also matches the sessions of a user `bob-2`. A policy of this form therefore gets an `unmet` with its note, and the condition above removes it.
- **Decision 16.** The group of `write` on an instance has twelve actions, and had seven. A Deny of the seven, in an SCP, a boundary or a policy, no longer covers the deed. A Deny of all twelve on `"*"` does, and so does one of `ssm:*`, `ec2:*` and `ec2-instance-connect:*`. The twelve on the instance's ARN do not.

No tracked state changes. Of the 234 states the check scripts build, `c-vm-01` alone does.

### A note where a resource names a role

<!-- constrained-by #decision-2-which-kinds-are-in-scope -->

Every resource of a type the import has no mapping for gets one note with the roles and the service accounts of the state that its values name:

```
// note: aws_autoscaling_group.app: it names aws_iam_role.admin by way of aws_launch_template.app and aws_iam_instance_profile.admin (launch_template); whoever may change it may act as that role, and who may is not read
```

The brackets hold the attribute of the resource, never a value. The walk goes through nested blocks, lists, and strings that are JSON (container definitions, Batch properties, state machines).

| A value counts when it is | |
|---|---|
| the ARN of a role or an instance profile of the state, or for one whose ARN the state does not give, an ARN that ends in its name | in any attribute |
| the email, the full name or the unique id of a service account | in any attribute |
| the name of an instance profile | under `iam_instance_profile`, under `instance_profile` of EMR and `instance_profile_name` of Image Builder, and as the Elastic Beanstalk option `IamInstanceProfile` |
| the name of a role | in the attributes that the AWS provider documents as holding one (`ROLE_NAMES` in `compute.rs`: StackSets, EMR, Glue crawlers, SSM activations and others), and as the Beanstalk option `ServiceRole` |

- **This departs from Decision 2, which matches "never names".** `iam_instance_profile` of a launch template and `role` of a crawler usually hold a name, and the note of the Auto Scaling group depends on it. Names are matched whole, and only in the account of the resource where the state gives it.
- **Templates are followed.** A launch template by its id or its name, a launch configuration, an ECS task definition by its ARN, family or `family:revision`, and a Google instance template by its link: the resource that names one names its role.
- **An execution role has a note of its own.** The containers of a task do not get it: "its containers are started with aws_iam_role.pull (execution_role_arn), which they do not get themselves". On a resource that is no component the note goes on: "; the secrets it may give them are not read". On a component they are in the set of its environment ([P51e](#the-derived-set)).

What gets no note, and why:

| Left out | Why |
|---|---|
| `aws_iam_*`, `google_service_account*`, every `google_*_iam_*`, Access Context Manager, Cloud Identity | They are about who may do what. Nothing runs as the role there |
| A JSON object with `Statement` | A policy names a role as whom it lets in or what it is about |
| `principal`, `principal_arn`, `members`, `admins`, `target_service_accounts` and the like (`NOT_RUN_AS` in `compute.rs`) | The role is let in or matched: an EKS access entry, a Lake Formation grant, a firewall rule |
| `creator`, `last_modifier`, `owner_arn` and the like | Who made it |
| Tags, labels, descriptions | Free text |
| Environment variables | An ARN there tells the code which role to ask for. The trust of that role decides, and it is read |
| Text that contains an ARN and is no JSON (user data, YAML) | A match inside a text would be a guess |
| Resources the import models | An RDS monitoring role or the build account of a function is not in a note |
| A list under `resources` | What something is about. The `Resources` of a CloudFormation template are read |
| A role the state does not hold, or an attribute that is null | There is nothing to match |

`google_compute_instance_group_manager`, `google_compute_instance_template` and their regional types were ignored in silence. They are listed as not modeled now.

### A note on the actions a set holds

<!-- constrained-by #decision-4-the-rows -->

A set gets one note for each service of which it holds an action of [Decision 4](#decision-4-the-rows), a row or a gap, that no row of the import reads:

```
// note: aws_iam_role.atk: not read of its ecs actions: on an ECS service or task (aws_ecs_service.app), ecs:ExecuteCommand may run code in it as its role; ecs:UpdateService and ecs:DeleteService may stop or delete it
// note: aws_iam_role.admin: AdministratorAccess also holds 57 actions that are not read, on an EC2 instance (aws_instance.app), an Auto Scaling group (aws_autoscaling_group.app) and a Lambda function (aws_lambda_function.worker)
```

- **An action the policy names is always listed**, also where a `*` holds it too. Of those held by a pattern of the service (`ecs:*`), a predefined role or a managed policy, the note lists three for each effect and counts the rest. What a set holds over every service (`*`, `NotAction`, a basic role, a role the import cannot read) is one note with a count. The longest note of all states here has 905 characters (`roles/container.admin` on a cluster).
- **Only where there is something to act on.** The state holds a resource of the kind in the account of the set. Or a role of that account trusts the service of the kind, and no resource of the state names it: it runs on something outside the state. For GKE, the sign is a member of a workload identity pool (`p-1.svc.id.goog[web/app]`). An action on a kind that the state shows nothing of has no note, because otherwise every deployer would get one for each of 20 kinds. **What this misses:** a cluster or a group made outside the state whose role is outside it as well.
- **`ecs:RunTask` and the other ways to the role of a host** are named only where a service, a task definition or a capacity provider of the state may use EC2 capacity. The launch type "Defaults to `EC2`" (the AWS provider).
- **The statement has to reach it.** An Allow or a Deny is matched against the resource's own ARN where the action is on that type, and against the ARN's form otherwise. A Deny counts when it has no condition. A permissions boundary counts. **Not read here:** a condition of an Allow, an SCP, a deny policy of Google Cloud. A note may name an action that one of them takes away. It changes no verdict.
- **The table cannot drift.** `compute_actions.tsv` of the crate is generated from `rows.tsv`, `gcp-rows.tsv`, the gaps of `no-row.tsv`, and `gaps.tsv` (the effect of each gap) by `sources.py --table`. Every run of `sources.py` fails when the file differs, and a unit test asks that each row of the memo is read by the import or in the table, and never both. A later stage that adds a row takes its note away: its new target or kind does not compile until `compute_kind` or `reads` says which compute it is, and the test fails for a line that is both read and noted.
- **The predefined roles** are projected on 174 permissions. The new ones are read by the notes alone, and the notes of P46 on a role that holds no permission of the action table are as before.

No verdict, set, component or figure changes by the notes. `import --check` turns on a model generated before P51a whose state gets a note, as with every new note. `drift` does not.

### Found on the way, not changed

- `google_cloud_run_v2_job_iam_*`, `google_cloud_run_service_iam_*` and the like are not read as grants. They are listed as not modeled, and a set that holds a role only through them gets no note on its actions. **Since P51c the first is read.** `google_cloud_run_service` is not a component, so its grants still are not.

## Implemented (P51b)

<!-- constrained-by #decision-3-what-each-one-runs-as -->
<!-- constrained-by #decision-4-the-rows -->
<!-- constrained-by #decision-8-guardrails-accounts-messages-and-networks -->
<!-- constrained-by ./iam-import.md#names-and-accounts -->

The AWS kinds of [Decision 2](#decision-2-which-kinds-are-in-scope) but EKS are components, with the role they run as and the rows of [Decision 4](#decision-4-the-rows). `compute_aws.rs` finds them once for the whole state.

| Terraform | `type` | Its rows are on |
|---|---|---|
| `aws_ecs_service`, `aws_ecs_express_gateway_service`, `aws_ecs_task_definition` that no service of the state names | `container` | its tasks, its ARN, its task sets, its cluster |
| `aws_autoscaling_group` | `vm` | some instance of its account and Region, its launch template, its ARN |
| `aws_codebuild_project` | `container` | its ARN, a sandbox of its account and Region |
| `aws_cloudformation_stack` | `stack` | its ARN, which is its `id` |
| `aws_glue_job` | `job` | its ARN, a trigger of its account and Region |
| `aws_batch_job_definition` | `container` | its ARN, with a revision and without |
| `aws_sfn_state_machine` | `workflow` | its ARN |

- **Read into another component, and no longer `not modeled`:** a task definition into its service, a task set into its service, a launch template or configuration into the group that uses it, and a capacity provider into its group. A template that no group uses stays listed.
- **An ARN that the state does not give** is every ARN it may have, by the parts the state shows. An Allow covers it when it matches some, a Deny only when it matches all.
- **An unknown part of an ARN holds no colon.** So `arn:aws:ecs:*:*:service/*` matches no task, although a `*` at the end of a segment "can expand to match beyond the colon boundaries" ([IAM, Resource](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html)). The name of a Glue trigger is the exception, because the caller chooses it. `glue:CreateTrigger` on `arn:aws:glue:*:*:job/x` therefore reaches each job, by a trigger named `z:job/x`.
- **An `aws_instance` that may be a host** of ECS tasks, because the state does not tie them to one, has their roles in its `runsAs` too.
- **An instance of the state is in no group.** A policy on `instance/i-0abc`, where `aws_instance.app` has that id, does not write a group.
- **A second action** ("with …" in Decision 4) has to be allowed by the same set, by any of its policies. The conditions of both statements hold together. A Deny of either closes the way.
- **`write("*")`** needs the new actions only where the state holds something they act on. A role by way of a launch template is written by its name and never as a pattern.

### Names, accounts and Regions

A task definition by its family, a cluster, a capacity provider, a launch template and a launch configuration by their names are those of the account and the Region of what names them. Where the state does not show both, each that may be the one is read. `aws_ecs_cluster_capacity_providers` has no account at all, so its cluster may be of each account of the Region. In an account where the state does not hold a provider that it lists, a task of the caller's gets onto each group and instance that has a role. A default strategy settles the hosts of a service only where the state has as many of these resources for the cluster name as it shows accounts there. `aws_ssm_activation` has no account either, and an account may have several: it settles the machines of tasks outside AWS only where the state shows one account in the Region. In general, what only may be of the account and the Region never settles anything. This holds for a compute environment, a group without its ARN, a task set and the clusters of a provider too: each is read, and beside it what the state may not hold.

### What the state does not say

Each line is read toward reachable, and a note says so.

| Missing | Read as |
|---|---|
| The task definition of a service, or its revision | Running as each role of the account that ECS tasks may take |
| The launch template of a group, or the version it uses. The provider gives a template's **latest** version ([`ec2_launch_template.go`](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/ec2/ec2_launch_template.go)), so another number, or a `$Default` that is not the latest, is missing | Running as each role that instances of the account may take |
| The instance profile that a group or a machine names | The same |
| The hosts of a service on EC2, of a task definition on EC2, or of a Batch job where the state shows no compute environment on EC2 in its account and Region | The same, and each group and instance there may be a host |
| A provider that a cluster lists | A task of the caller's gets onto each group and instance there that has a role |
| The role of a project, a job or a machine | Each role of the account that trusts the service. A stack without one runs as its caller, and needs none |
| `enable_execute_command` | On |
| `min_size` of a group | Zero |

**A role that is named and is not in the state** leaves `runsAs` without it and a note with its ARN (Decision 3).

### Where this departs from the Decisions

- **A role that EC2 may take and that has no instance profile in the state counts as having one outside it.** Decisions 3 and 4 say "every role of an instance profile". A profile made in another state, or by the console, would then be a false `met`. `hosts.py` found it.
- **`batch:SubmitJob` on EC2 also gives the job roles of the other definitions there.** Decision 3 names the instance's role only. The host of a job is an ECS container instance, and the sentence that Decision 3 relies on for ECS is the same.
- **`aws_ecs_express_gateway_service` is a component.** Decision 2 does not list it, and Decision 4 has its row. `ecs:UpdateExpressGatewayService` writes it alone and no other service.
- **Where no host is a component**, what writes the hosts (`ecs:RunTask` and the others) writes the service or the task definition itself, which runs as the hosts' roles.
- **The expected file of `c-gr-04`** denies `write(AutoscalingGroupApp)`. The import does not: a Deny of the template action alone leaves the ways through an instance. Both give the verdict `met`.

### What it still gets wrong

A false `met`:

- **One half of a pair in each of two sets.** `ecs:UpdateService` in one role and `ecs:RegisterTaskDefinition` in another reach a host together. Decision 4 asks for both in the caller, and nothing joins them.
- **A cluster on whose machines nothing of the state says a word**: no provider, no service and no task definition on EC2. A group whose user data registers it there is not a host.
- **An `aws_instance` whose instance profile is not in the state** still runs as nobody, with a note, as since P47. A group of the same kind runs as each role that it may.
- **An older revision** of a Batch job definition that stays active (`deregister_on_new_revision = false`) may have another role. A note says so.
- P51e has read the environment and the secrets, P51f the network and `senders`, and P51g the code that is pulled.

An `unmet` that is too wide:

- Tasks on EC2 hold the roles of the host and of their neighbours although the metadata service may be closed to them.
- In a state of several accounts, a cluster whose providers' account the state does not settle has the machines of each as its hosts.
- A task definition on EC2 that no service names may be on every group and instance of its account and Region.
- A Deny of one action leaves the deed while another action gives it, even one that the caller does not hold (Decision 16).
- A permissions boundary or an SCP that allows the first action of a pair and not the second does not close it.

### Notes and `drift`

- The notes of P51a on a component's own actions and on the role it runs as are gone. They stay for what is not a component (`aws_ecs_daemon`), for compute that runs outside the state, for the `read` rows and for the gaps.
- A role that a component names and does not run as gets a note: `iam_role` of a service, `resource_access_role` of a project. So does an execution role, as before.
- A service or a group behind a target group of the state has a note that asks for its `runsAs` on a member written by hand (Decision 1).
- Since P51f `drift` compares the `runsAs` of these components. An `override` that leaves out a role that the state does not prove stays ([below](#proved-and-assumed)).
- A model generated before P51b gets `DriftUnmodeled` for each new component, until it is generated again.

- `check` gives such a component no `OrphanComponent`, with a role or without, as for the stores of P50. One with a figure still gets it, because it is meant for an availability check.

### The provider's attributes

Every attribute that the check states set is in the schema of the AWS provider 6.75.0 (`terraform providers schema -json`). Three things they do not show. A stack has no `arn`; its `id` is one. An Express service has `service_arn`. A launch template's attributes are those of its latest version. `aws_ecs_service.cluster` and `task_definition` are kept as a name or as an ARN, whichever the configuration gives.

### Checked

| Check | What it shows |
|---|---|
| `checks.py` | The flips of the ECS, Auto Scaling, CodeBuild, CloudFormation, Glue, Batch and Step Functions cases, and of `c-gr-01`, `c-gr-03` |
| `hosts.py` | Random states with two accounts and two Regions, judged by a second reading of these rules: no false `met` |
| `mutants.py` | Each row taken out, and each condition broken, is seen by one of them or by the tests of the CLI |
| The 30 tracked states | Two differ: `aws-3tier-asg` and `aws-ecs-aurora-redis`, each by its group or service, the notes on it, and the `not modeled` lines that go. `samples/terraform-aurora-redis/` is generated from the second, so it and two of its diagrams are regenerated. The other tracked models give the same `check`, `verify` and `cost`, but for the `OrphanComponent` warnings that the expected files here lose |

## Implemented (P51c)

<!-- constrained-by #decision-3-what-each-one-runs-as -->
<!-- constrained-by #decision-4-the-rows -->
<!-- constrained-by #decision-8-guardrails-accounts-messages-and-networks -->
<!-- constrained-by #decision-11-googles-default-accounts -->
<!-- constrained-by #decision-12-managed-instance-groups-without-actas -->
<!-- constrained-by ./iam-import.md#names-and-accounts -->

Managed instance groups, Cloud Run jobs and Composer environments are components, with the accounts they run as and the rows of [Decision 4](#decision-4-the-rows). `compute_gcp.rs` finds them once for the whole state. `iam_gcp.rs` holds the rows.

| Terraform | `type` | Runs as |
|---|---|---|
| `google_compute_instance_group_manager`, `google_compute_region_instance_group_manager` | `vm` | the account of the template of each of its versions |
| `google_cloud_run_v2_job` | `container` | the account of its task template |
| `google_composer_environment` | `workflow`, `compromisable: true` | the account of its nodes |

- **`google_cloud_run_job` is not a resource** of the `google` or the `google-beta` provider (8.12.0). There is nothing to read.
- **Templates are read into the group** that uses them, and are no longer `not modeled`. A template that no group uses stays listed. A template is found by its `id`, its `self_link`, its `self_link_unique`, its unique number or its name, within the project and the region that the link or the group gives. The project may stand there by its id or by its number.
- **A component without a region** in the state is in no region, with a note.

### Which account runs when none is named

<!-- constrained-by #decision-11-googles-default-accounts -->

| Kind | No account named | Source |
|---|---|---|
| Instance and instance template, no `service_account` block | **Nobody.** The default account is attached "to all VMs that you created by using the Google Cloud CLI or the Google Cloud console". Terraform calls the API, whose list of accounts is then empty | [Service accounts](https://docs.cloud.google.com/compute/docs/access/service-accounts). That the API attaches none is an inference from that sentence and from the provider's code |
| Instance and instance template, a block without `email` | The default account: "If not given, the default Google Compute Engine service account is used." | [The provider's page](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_instance) |
| Cloud Run service | The default account: "If you don't specify a service account when the Cloud Run resource is created, Cloud Run uses this service account." | [Service identity](https://docs.cloud.google.com/run/docs/securing/service-identity) |
| Cloud Run job | "If not provided, the task will use the project's default service account." | [TaskTemplate](https://docs.cloud.google.com/run/docs/reference/rest/v2/TaskTemplate) |
| Function (second generation) | "If empty, defaults to {project_number}-compute@developer.gserviceaccount.com." | [Functions API](https://docs.cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions) |
| Composer environment | the "default" Compute Engine service account | [Environments API](https://docs.cloud.google.com/composer/docs/reference/rest/v1/projects.locations.environments) |

This holds for the instances, the functions and the Cloud Run services that the import already had. Before, one without an account ran as nobody.

**The default account** is an identity of its project. It has its email where the state gives the number of the project. Otherwise its label is `the Compute Engine default service account of <project>`. It holds `roles/editor` on its project (Decision 11), with a note. It does not hold it where a `google_project_iam_binding` of `roles/editor` or a `google_project_iam_policy` on that project leaves it out. A binding with a condition, one without members, or one that may be of another project takes nothing away. P51d can use the same identity for node pools.

**The default account exists whether something of the state runs as it or not.** It is "added to your project when you enable the Compute Engine API" ([Service accounts](https://docs.cloud.google.com/compute/docs/access/service-accounts)). So whoever may act as every account of a project reaches it, and with it Editor. A state without Compute Engine does not say that the API is off, so the account is read there too, with a note. The memo did not foresee this. `groups.py` found it as a false `met`.

**The Google APIs Service Agent** keeps its reading of P48. Its note now gives the two conditions: the project was created before April 2026, or has the Cloud Deployment Manager API enabled.

### The rows and their second conditions

| Permission | Deed | Also needed |
|---|---|---|
| `compute.instanceGroupManagers.update` | `write` and `delete` group | nothing ([Decision 12](#decision-12-managed-instance-groups-without-actas)) |
| | `pass` of every account of the group's project | `compute.instanceTemplates.create` or `compute.instanceTemplates.useReadOnly`, in some project |
| `compute.instanceGroupManagers.delete` | `delete` group | |
| `compute.instances.setMetadata`, `compute.instances.setServiceAccount`, `compute.projects.setCommonInstanceMetadata` | `write` group | `actAs` on an account of the group, as for an instance |
| `run.jobs.runWithOverrides`, `run.jobs.setIamPolicy` | `write` job | |
| `run.jobs.update` | `write` job | `actAs` on its account |
| `run.jobs.delete`, `run.jobs.setIamPolicy` | `delete` job | |
| `run.services.setIamPolicy` | `write` service | `actAs` on its account |
| | `delete` service | |
| `composer.environments.executeAirflowCommand`, `composer.environments.update` | `write` environment | |
| `composer.environments.delete` | `delete` environment | |

Six rows are not in Decision 4, so the Google rows are 89 and not 83. One of the six has a page, and five are inferences:

- `compute.instanceGroupManagers.update` as `delete`: `resize` asks for this permission alone, and may set the size to zero.
- `compute.instanceGroupManagers.update` as `pass`: a new template may name any account of the project. Decision 12 says so in its text and not in the table. `useReadOnly` puts a template that exists on the group, and the state may not show which ones exist. So it is read as `create` is.
- The three permissions on an instance, for the machines of a group. A machine that is deleted is made again, so `compute.instances.delete` is no `delete` of the group. A grant on one instance reaches no group.
- `run.services.setIamPolicy` as `write`: the caller gives itself `run.services.update`, and still needs `actAs`.

**`actAs`** may come from another grant of the same member. Where a group runs as several accounts, `actAs` on one of them is enough, because it takes over the machines that run as that one. Where some machine may run as nobody, none is needed.

**Grants** count on the project, the folder and the organization, and on a job by its `_iam_member`, `_iam_binding` and `_iam_policy` resources.

**Decision 16.** A deny policy closes `write` of a group only when it denies all four permissions that give it. The groups of the other deeds are the rows above.

### What the state does not say

Each line is read toward reachable, and a note says so.

| Missing | Read as |
|---|---|
| The template of a group, one of its versions, or the `service_account` attribute of the template | Running as each account of the group's project, its default account included, or as nobody |
| A template that only may be the one a link names | The same, and as the account of that template |
| The `service_account` attribute of an instance, or the block of a service, a function, a job or an environment that holds it | The same. Such a service never runs as nobody |
| The project of a component, or the number by which it names one | Lying in each project that it may. A grant on any of them reaches it, and no deny policy closes it |
| Whether an account that only a grant names is the one of a lost template | It may be |

**An account that is named and is not in the state** leaves `runsAs` without it and a note with its email (Decision 3). Where a grant of the state names the account, it has a set of its own and stays in `runsAs`.

An unknown template is read within the project of the group: attaching an account of another project is off by default. The constraint `iam.disableCrossProjectServiceAccountUsage` "is enforced by default" ([Attach service accounts](https://docs.cloud.google.com/iam/docs/attach-service-accounts)).

### What it still gets wrong

A false `met`:

- **A template that is not in the state and names an account of another project.** `pass` is given within the project of the group.
- **An older template.** A group that is not `PROACTIVE` keeps machines with the account of the template before. A note says so.
- **An account that is not in the state and that no grant names.** Nothing of the output shows it. A right on every account of its project reaches one that a grant names since P54d ([departure 15](./callers.md#departures-of-p54d)).
- **One half of a pair in each of two sets**, as in P51b.
- **A `google_project` with both `folder_id` and `org_id` null.** The provider writes that only for a project without a parent. A grant on a folder or the organization does not reach it.
- **`storage.hmacKeys.create`** gives a key of an account that is in the state, and not of the default account.
- **A project-level grant on a Cloud Run service, a function, an instance or a Cloud SQL instance** whose project the state gives only by an unknown number. The kinds of P51c are read as lying in each project they may, and these older kinds are not yet.
- P51e has read the environment and the secrets, P51f the network and `senders`, and P51g the images and the bucket of the DAGs.

An `unmet` that is too wide:

- `write` of a group without `actAs`, if Compute Engine does check it (Decision 12).
- Editor of the default account in an organization that enforces `iam.automaticIamGrantsForDefaultServiceAccounts`. "If you created your organization after May 3, 2024, this constraint is enforced by default." ([Change the service account](https://docs.cloud.google.com/compute/docs/instances/change-service-account)).
- The default account of a project where the Compute Engine API is off, and one whose Editor `google_project_default_service_accounts` took away. That resource is not read.
- Each account of a project, where the template of a group is not in the state. The same with `compute.instanceTemplates.useReadOnly`, where the state shows every template.
- An account of another project that a grant of the state names may be the one a group is given. It is read as one that something runs as.
- A default account that a grant names by a number the state does not explain is Editor on each project that it may be of.
- The Google APIs Service Agent keeps Editor under a `google_project_iam_policy` that has no binding of Editor at all, as since P48. The default account does not.
- A deny of `actAs` leaves `pass` where a group is in the project, because `compute.instanceGroupManagers.update` also gives it (Decision 16).

### Notes and `drift`

- The notes of P51a on a component's own actions, and on the account it runs as, are gone. They stay for the gaps, and for a template that no group uses.
- A group has a note that names the open question of Decision 12, also when it runs as nobody. One behind a backend service of the state has a note that asks for its `runsAs` on a member written by hand.
- A Composer environment had a note that names its bucket. Since P51g the bucket is in its `codeFrom` ([below](#where-the-code-of-a-component-is-named)).
- Since P51f `drift` compares the `runsAs` of these components ([below](#proved-and-assumed)).
- `check` gives such a component no `OrphanComponent`.

### Checked

Every attribute that is read here, and every one that the check states set, is in the schema of the provider 8.12.0 (`terraform providers schema -json`). Nothing was run against a cloud.

| Check | What it shows |
|---|---|
| `checks.py` | The flips of `c-mig-*`, `c-job-*` and `c-dag-01` |
| `groups.py` | Random states with two projects, by id, by number and unknown, judged by a second reading of these rules: no false `met` in 48,000 states (seeds 101, 202, 303 and 404). Its first lines list what it does not build. A grant on the organization is not in it either; a test of the CLI has one |
| `mutants.py --google` | Each row taken out, and each condition broken, is seen by one of them or by the tests of the CLI |
| The 30 tracked states | Eight differ. Six gain their managed instance group and its notes, and lose its `not modeled` lines. One of them (`pgsecure`) also gains the default account of its project, a note on each of the two names of that account, and two fewer actions in the note on what `ci` holds. Its account of a partner has no `trusts: []` any more. The two of `gcp-iam-escalation` gain the default account, because `user:ops@example.com` may act as every account of the project; the eight verdicts of `p45-checks` stay. The generated files that were up to date before are regenerated. `generated.infra` of `gcp-global-lb-2region` was already out of date and is left as it was. The other tracked models give the same `check`, `verify` and `cost`, but for the `OrphanComponent` warnings that such a component loses |

## Implemented (P51d)

<!-- constrained-by #decision-3-what-each-one-runs-as -->
<!-- constrained-by #decision-4-the-rows -->
<!-- constrained-by #decision-5-kubernetes -->
<!-- constrained-by #decision-8-guardrails-accounts-messages-and-networks -->
<!-- constrained-by #decision-11-googles-default-accounts -->
<!-- constrained-by #decision-13-a-clusters-unknown-administrators -->
<!-- constrained-by ./iam-import.md#names-and-accounts -->

`aws_eks_cluster`, `aws_eks_node_group`, `google_container_cluster` and `google_container_node_pool` are components with `type: "kubernetes"`, `compromisable: true` and no figure. A node group or a node pool runs as its whole cluster does, as Decision 5 says: a pod of the caller's may start on it. So what writes the cluster writes it too. `compute_aws/eks.rs` and `compute_gcp/gke.rs` find them. The rows are in `iam_actions.rs` and `iam_gcp/gke.rs`.

A node pool that is only an inline `node_pool` block of a cluster is no component. Its account is in the `runsAs` of the cluster.

### How a role or an account enters a cluster

Every attribute of the two providers (`aws` 6.75.0, `google` 8.12.0) and of `kubernetes` 3.6.0 through which one does:

| Attribute | Read as |
|---|---|
| `aws_eks_node_group.node_role_arn` | runs, and writes the cluster as a node |
| `aws_eks_cluster.compute_config.node_role_arn` (Auto Mode) | the same, unless `enabled` is false |
| `aws_eks_access_entry` of a `type` that is not `STANDARD` | the same. The role of a `FARGATE_LINUX` entry writes and does not run |
| `aws-auth`, a mapping to `system:nodes` | the same |
| `aws_autoscaling_group` or `aws_instance` with the tag `kubernetes.io/cluster/<name>` | the same, by its instance profile |
| `aws_eks_fargate_profile.pod_execution_role_arn` | writes, and does not run, with a note. "The containers running in the Fargate Pod can't assume the IAM permissions associated with a Pod execution role." ([Pod execution role](https://docs.aws.amazon.com/eks/latest/userguide/pod-execution-role.html)) |
| `aws_eks_pod_identity_association.role_arn` and `target_role_arn` | runs |
| `aws_eks_addon.service_account_role_arn` and its `pod_identity_association.role_arn` | runs |
| `aws_eks_capability.role_arn` | runs, with a note: AWS acts as the role for whoever writes the objects that the capability watches |
| `aws_eks_cluster.identity.oidc.issuer` | runs as the provider of that issuer, which assumes each role that trusts it |
| `aws_eks_cluster.role_arn` | **not read**, with a note. It is the role of the control plane |
| `aws_eks_access_entry` and `aws_eks_access_policy_association`, `principal_arn` | writes, see [below](#who-the-cluster-itself-lets-in) |
| `aws_eks_identity_provider_config` | **not read**, with a note |
| `google_container_node_pool.node_config.service_account` | runs |
| `google_container_cluster.node_pool.node_config.service_account`, `.node_config.service_account` | runs. `node_config` is left out where `remove_default_node_pool` is true and the state shows another node pool |
| `google_container_cluster.cluster_autoscaling.auto_provisioning_defaults.service_account` | runs, unless `enabled` is false. Autopilot has it whatever `enabled` says |
| `google_container_cluster.workload_identity_config.workload_pool` | runs as every identity of that pool |
| `google_container_cluster.user_managed_keys_config`, `enable_legacy_abac` | **not read**, with a note |

**No account on a GKE node** is the Compute Engine default account of P51c: "If not specified, the "default" service account is used." (the provider's page of `google_container_cluster`). A null, an empty text and `default` are all that.

**A workload identity** is read in both forms, `serviceAccount:P.svc.id.goog[NAMESPACE/NAME]` and `principal://` or `principalSet://` with the pool in its path. The pool is the one that the cluster's own attribute gives, and may be of another project.

### Which cluster

- **On AWS** a satellite names its cluster by a bare name. It is read on the cluster of that name in the account and the Region of its own ARN. Where the state does not give these, it is read on each cluster that it may be of, with a note.
- **`aws-auth` names no cluster.** With several in the state it is read on each, with a note, but for one whose mode is stated to be `API`. It is read from `kubernetes_config_map`, `kubernetes_config_map_v1`, `kubernetes_config_map_v1_data` and `kubernetes_manifest`. A map that is not in a form that is read lets every role, or every user, of the state in.
- **Two clusters of one Region differ in the path of their issuer**, after `/id/`. The host `oidc-eks.<region>.api.aws` is the same issuer as `oidc.eks.<region>.amazonaws.com`.
- **A GKE node pool** names its cluster by its `id`, by its full name, or by its name within the project and location of the pool.
- **A node group or a node pool whose cluster is not in the state** also runs as each role that a pod may have, or as each account of its project and each workload identity of the state, with a note.

### Who the cluster itself lets in

This is past IAM. The cluster knows its caller by `sts:GetCallerIdentity`, and no policy takes that call away ([GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)). So no Deny, boundary or SCP is asked. The set gets `write` as an item of its own.

| In the state | Read as |
|---|---|
| An access policy but `AmazonEKSViewPolicy` | `write`. One that Decision 5 does not name has a note |
| An entry with a Kubernetes group, or a mapping to a group | `write`. Any group but `system:masters` has a note |
| A `STANDARD` entry with neither, a mapping without a group | nothing |
| A role of nodes, which is in the group `system:nodes` | `write`, with a note |
| An entry without its `type`, its groups or its principal | `write`, for each set that it may be |
| **The creator, a set that can only connect, a cluster without its `aws-auth` in the state** | **a note, and no `write`** ([Decision 13](#decision-13-a-clusters-unknown-administrators)) |

The third is not one of the two facts of Decision 13. [Decision 5](#decision-5-kubernetes) reads the map only "when the state holds" it, so its absence admits nobody, and a note says so.

### The rows of a cluster

The rows of [Decision 4](#decision-4-the-rows) are read with their second conditions. On AWS each also writes the node groups. The rows on a machine write the cluster whose nodes are no component of the state, and each node group.

| Permission | Also needed |
|---|---|
| `eks:UpdateNodegroupVersion` | `ec2:CreateLaunchTemplateVersion` |
| `eks:CreateAccessEntry`, `eks:UpdateAccessEntry`, on a cluster of the mode `CONFIG_MAP` | `eks:UpdateClusterConfig` |
| `container.roleBindings.*`, `container.clusterRoleBindings.*` | `bind` on a role of the kind |
| `container.roles.update`, `container.clusterRoles.update` | `escalate` on the kind |
| `container.certificateSigningRequests.approve` | `container.certificateSigningRequests.create` |

The second permission has to be held on the same cluster. It may come from another grant of the same member. Where a set holds one half, a note says so.

Eleven Google ways are not in Decision 4. `sources.py` still counts 89 Google rows, because these are not in its data:

| Permission | Deed | Why |
|---|---|---|
| `container.clusters.create` | `assume` of the identities of the pool | A new cluster of the project is in the same pool. It needs `actAs` on some account, for its nodes. *Inference* |
| `container.clusters.update` | the same, where the project has a cluster | It may turn Workload Identity Federation on. *Inference* |
| `container.clusters.update` | `delete` of the cluster and of a node pool | `nodePools.delete` and `nodePools.setSize` ask for this permission ([nodePools](https://docs.cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters.nodePools/delete)) |
| `container.clusters.delete` | `delete` of a node pool | It goes with its cluster |
| `compute.instanceGroupManagers.update` | `write` and `delete` of the nodes; `pass` of each account of the project with a new template | The nodes are the machines of a group, as in P51c. *Inference* |
| `compute.instanceGroupManagers.delete` | `delete` of the nodes | |
| `compute.instances.setMetadata`, `.setServiceAccount`, `compute.projects.setCommonInstanceMetadata` | `write` of the nodes, with `actAs` | As in P51c |

An Autopilot cluster has no such machines: "Autopilot blocks SSH access to nodes" ([Autopilot](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/autopilot-overview)).

**Decision 16.** Google's list of deniable permissions has six of `container.clusters` and none of what is inside a cluster. So a deny policy closes `write` for a set only when every way that the set has is one of the six. A guardrail over a project does not protect the identities of its pool, which are not in the project.

### What the state does not say

Each line is read toward reachable, with a note.

| Missing | Read as |
|---|---|
| The nodes of an EKS cluster | Each role of the account that EC2 may take. Each writes the cluster too, as the role of any node does |
| The role of a node group, an association or a capability | Each role of the account that trusts the service |
| The issuer of a cluster | Each provider of EKS in its Region that a role trusts and that is no other cluster's |
| The node pools of a GKE cluster, or the account of one | Each account of its project, the default one included |
| The role of Auto Mode's nodes, where it is on or may be. A node class in the cluster may name it instead | Each role of the account that EC2 may take |
| Whether Auto Mode is on (`compute_config`), or auto-provisioning (`cluster_autoscaling`), where the state does not give the block | On, as each role or account that new nodes may have. An empty list is a statement that it is off |
| The workload pool of a cluster | Each pool that the state names. An empty list is a statement that there is none, but for Autopilot |

A role or an account that is named and not in the state leaves `runsAs` without it. A note gives its ARN or email.

### What P51d still gets wrong

A false `met`, each with a note unless the line says otherwise:

- **The creator of an EKS cluster, and a set that can only connect** (`c-eks-04`, `c-eks-07`, `c-gke-03`): Decision 13.
- **`aws-auth` that the state does not hold**, or that is in another form (`kubectl_manifest`, a Helm chart). In another form it has no note of its own.
- **Bindings inside a cluster**: to a name, to a group, to `system:authenticated`, and by legacy authorization.
- **Callers of another identity provider** of the cluster, and `mapAccounts`.
- **An account of another project on GKE nodes that the state does not describe.** An unknown account is read within the project of the cluster, as in [P51c](#what-the-state-does-not-say-1). The note says so.
- **An account that a ComputeClass puts on new nodes** of a GKE cluster.
- **Whoever may use the keys** by which a cluster signs its tokens, and the client certificate of `master_auth`. The second has no note.
- **A cluster that neither it nor a node group shows.** Its access entries and associations alone make no component. No note.
- **A node group, a node pool, an entry or an association that the state does not hold**, where it holds another of the cluster. A state that shows a node group, a node or a Fargate profile is read as showing what the pods run on. The note on the cluster names the nodes, and not the entries.
- **Hybrid nodes** through Systems Manager, whose ARN is one of a managed instance and not of an instance, and jobs of AWS Batch on EKS. No note.
- **`actAs` that is granted only on an account outside the state** that no other grant names. The grant is dropped, with a note.
- **One half of a pair in each of two sets**, as in P51b.
- P51e has read the `read` rows and the environment, P51f the network, and P51g the images.

An `unmet` that is too wide:

- **A namespace.** A right in one is a right in the cluster (Decision 5). A role that one service account may take is taken by whoever writes the cluster.
- **A node's role writes the cluster.** What a kubelet may do is narrower. Without this, a mapping to `system:nodes` would be the one group read as harmless.
- **An SCP that denies a way into a cluster** closes nothing for any set of an account that holds a set let in past IAM. That is each account with a node role in the state. A guardrail in the language takes a deed from every set it bounds, and the import writes none that would take the admission too.
- **A permissions boundary** is not asked about the second permission of a pair.
- **A GKE grant limited to one cluster** by a condition is read as every cluster, with a note. So is a `principalSet` of one cluster: each cluster of the pool runs as it.
- **The session policy of a Pod Identity association**, and a setting that keeps containers from the metadata service. Notes.
- **A node pool whose cluster is a data source** is read as one whose cluster is not in the state.

### Notes and `drift` of a cluster

- The notes of P51a on what a set may do in a cluster are gone where a row reads it. They stay for the gaps, and where the state holds no cluster of the project.
- The notes on a cluster say what is not known: its creator, its bindings, its pods, its map, and its images.
- Since P51f `drift` compares the `runsAs` of these components ([below](#proved-and-assumed)).
- `check` gives such a component no `OrphanComponent`.

### Checked for P51d

Nothing was run against a cloud. Every attribute that is read is in the schemas of the three providers (`terraform providers schema -json`).

| Check | What it shows |
|---|---|
| `checks.py` | The flips of `c-eks-*` and `c-gke-*`. `c-eks-04`, `c-eks-07` and `c-gke-03` stay `met` with their note |
| `eks.py`, `gke.py` | Random states judged by a second reading of these rules, with Decision 13 in it: no false `met` in 48,000 states each (seeds 101, 2026, 61225 and 999331). Their first lines list what they do not build |
| `mutants.py --eks --gke` | Each row taken out, and each condition broken, is seen by one of them or by the tests of the CLI |
| The tracked states | Three of the 30 differ: `aws-eks`, `loki-aws` and `cortex-gcp`. Each gains its cluster and its node groups or node pool with their notes, and loses their `not modeled` lines. On AWS the role of the nodes writes the cluster, and the cluster's own role writes and deletes the node groups, because `AmazonEKSClusterPolicy` allows `ec2:ModifyInstanceAttribute` and `autoscaling:UpdateAutoScalingGroup`. `cortex-gcp` had no set before. Its nodes name no account, so it gains the default account of its project and the accounts that an Editor reaches. The generated files of the last two are regenerated. That of `aws-eks` was already out of date and is left as it was. No tracked model gives another `check`, `verify` or `cost`, but for the `OrphanComponent` warnings that a cluster loses |

## Implemented (P51e)

<!-- constrained-by #decision-4-the-rows -->
<!-- constrained-by #decision-6-what-the-compute-is-given -->
<!-- constrained-by ./data-policies.md#decision-9-what-a-secret-unlocks -->
<!-- constrained-by ./iam-import.md#names-and-accounts -->
<!-- constrained-by ./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers -->

### Who may read the settings of a component

The `read` rows of [Decision 4](#decision-4-the-rows) are in the action tables. A `read` of compute is a read of its settings and of the values in them. Other calls return the same settings, and a `Deny` closes a deed only when it covers every row that gives it. So those calls have rows too, each an inference from the page of the call:

| Kind | The rows |
|---|---|
| Lambda function | `lambda:GetFunction` (before P51), `lambda:GetFunctionConfiguration`, `lambda:ListVersionsByFunction`, `lambda:ListFunctions` |
| EC2 instance | `ec2:DescribeInstanceAttribute`, `ec2:GetLaunchTemplateData` |
| ECS service or task definition | `ecs:DescribeTaskDefinition`, and on an Express service `ecs:DescribeExpressGatewayService` |
| Auto Scaling group | `ec2:DescribeLaunchTemplateVersions` or `autoscaling:DescribeLaunchConfigurations`, by what it launches, and the two rows of an instance |
| EKS node group | `ec2:DescribeLaunchTemplateVersions` and the two rows of an instance |
| CodeBuild project | `codebuild:BatchGetProjects`, `codebuild:BatchGetBuilds`, `codebuild:BatchGetBuildBatches`, `codebuild:BatchGetSandboxes` |
| CloudFormation stack | `cloudformation:DescribeStacks`, `cloudformation:GetTemplate`, `cloudformation:GetTemplateSummary`, `cloudformation:DescribeChangeSet` |
| Glue job | `glue:GetJob`, `glue:GetJobs`, `glue:BatchGetJobs` |
| Batch job definition | `batch:DescribeJobDefinitions`, `batch:DescribeJobs` |
| State machine | `states:DescribeStateMachine`, `states:DescribeStateMachineForExecution` |
| Cloud Run service | `run.services.get`, `run.services.list`, `run.revisions.get`, `run.revisions.list` |
| Function of Google Cloud | `cloudfunctions.functions.get`, `cloudfunctions.functions.list`, and the four of its service |
| Cloud Run job | `run.jobs.get`, `run.jobs.list`, `run.executions.get`, `run.executions.list`, `run.tasks.get`, `run.tasks.list` |
| Compute Engine instance | `compute.instances.get`, `compute.instances.list` |
| Managed instance group | The same two, `compute.instanceTemplates.get` and `compute.instanceTemplates.list` |
| Composer environment | `composer.environments.get`, `composer.environments.list` |
| GKE cluster | `container.secrets.get`, `container.secrets.list`, `container.validatingWebhookConfigurations.create`, `container.validatingWebhookConfigurations.update` |
| EKS cluster | `eks:DescribeAddon`, where an add-on of the state has settings |
| GKE cluster and node pool | `container.clusters.get`, `container.clusters.list`, `compute.instances.get`, `compute.instances.list`, `compute.instanceTemplates.get`, `compute.instanceTemplates.list`, where a node has metadata |
| GKE cluster | `container.configMaps.get`, `container.configMaps.list`, where the state holds a config map; `container.pods.get`, `container.pods.list`, where it holds a workload |
| Instance, managed group, GKE cluster and node pool | `compute.projects.get`, where the state holds metadata of the project |

- Seven actions of AWS have no resource type, so a policy names them on `"*"` alone. A `Deny` of `ecs:DescribeTaskDefinition` on the ARN of a task definition closes nothing.
- "You can grant cross-account access for most API actions that operate on an existing function" ([Lambda](https://docs.aws.amazon.com/lambda/latest/dg/permissions-function-cross-account.html)). So another account that may call `GetFunctionConfiguration` or `ListVersionsByFunction` on a function by name is read as allowed there, with the note P45 has for `GetFunction`. A build project may be shared the same way ([shared projects](https://docs.aws.amazon.com/codebuild/latest/userguide/project-sharing.html)).
- The `.list` permissions of Google Cloud are calls on a project. A grant on one service does not give them.
- **The rows with a "where" give `read` only there.** Whoever lists the clusters of a project does not read what is in them, so an unconditional row would say too much.
- The four rows of a GKE cluster are the ones that P51d left. Google's list of the permissions that a deny policy can name does not have them, so no deny policy closes them.

### What a component is given

`given.rs` and `given/` read what each component is given. The matcher of [P50](./data-policies.md#decision-9-what-a-secret-unlocks) compares it (`secrets.rs`), and `logins.rs` writes the three edges. An execution role is still not in `runsAs`.

| Place | What the provider stores | Who may describe it |
|---|---|---|
| `aws_lambda_function`: `environment.variables`, `image_config` | plain text | yes |
| `aws_instance`: `user_data`, `user_data_base64` | the first in clear since version 6 of the provider, and a SHA-1 before; the second in Base64 ([upgrade guide](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/guides/version-6-upgrade.html.markdown)) | yes |
| `aws_launch_template.user_data`, for a group and for a node group | Base64, of the latest version only | yes |
| `aws_launch_configuration`: `user_data`, `user_data_base64` | a SHA-1; Base64 | yes |
| `aws_ecs_task_definition.container_definitions` | JSON in a text: `environment`, `command`, `entryPoint`, the options of the log driver, and any other text | yes |
| the same: `secrets`, `logConfiguration.secretOptions` | the name of a secret or a parameter | injected |
| `aws_ecs_task_definition`: `proxy_configuration.properties`, `volume.docker_volume_configuration.driver_opts` | plain text | yes |
| `aws_ecs_service.service_connect_configuration` | plain text; its `secret_option` | yes; injected |
| `aws_ecs_express_gateway_service.primary_container` | plain text; its `secret` | yes; injected |
| `aws_batch_job_definition`: `container_properties`, `ecs_properties`, `node_properties` | JSON in a text, with `environment`, `command`, `secrets` | yes; injected |
| the same: `eks_properties`, `parameters` | plain text | yes |
| `aws_codebuild_project.environment.environment_variable` | by its `type`: plain text, a secret, a parameter | yes; injected |
| the same: `source` and `secondary_sources`, `buildspec` in line | YAML or JSON; `env/secrets-manager` and `env/parameter-store` in it | yes; injected |
| `aws_cloudformation_stack`: `parameters`, `outputs`, `template_body` | plain text. `NoEcho` is asterisks | yes |
| `aws_glue_job`: `default_arguments`, `non_overridable_arguments` | plain text | yes |
| `aws_glue_trigger.actions.arguments`, `aws_glue_connection`: `connection_properties`, `athena_properties`, `authentication_configuration` | plain text; the secret of a connection | no: inside only. A job reads its connection with its own role, so the secret counts as injected. *Inference* |
| `aws_sfn_state_machine.definition` | JSON in a text | yes |
| `aws_eks_addon.configuration_values` | JSON or YAML in a text | yes, by `eks:DescribeAddon` |
| `kubernetes_secret`, `kubernetes_config_map`, the workloads, `kubernetes_manifest`, `kubectl_manifest`, `helm_release` | plain text, and Base64 in a manifest | on EKS inside only, since no action of IAM reads it; on GKE by the rows above |
| `google_cloud_run_v2_service`, `google_cloud_run_v2_job`: `template`; `build_config.environment_variables` of a service | `env` with a value or with `value_source`, `args`, `command`, a volume `secret` | yes; injected |
| `google_cloudfunctions2_function`: `environment_variables` of `service_config` and of `build_config` | plain text | yes |
| the same: `secret_environment_variables`, `secret_volumes` | a short name and a project | injected |
| `google_compute_instance`, the two instance templates: `metadata`, `metadata_startup_script` | plain text | yes |
| a managed group: `all_instances_config.metadata`, and `preserved_state.metadata` of a per-instance configuration | plain text | yes |
| `google_compute_project_metadata`, `google_compute_project_metadata_item` | plain text. It "applies to all VMs in a project" ([metadata](https://docs.cloud.google.com/compute/docs/metadata/overview)) | by `compute.projects.get` |
| `google_composer_environment`: `env_variables`, `airflow_config_overrides` | plain text | yes |
| `google_composer_user_workloads_secret`, `google_composer_user_workloads_config_map` | Base64, plain text | no: inside only |
| GKE nodes: `node_config.metadata` of a cluster, of a pool in it and of a node pool | plain text | yes |

- **Containers and their host share what they are given.** Whoever is on an EC2 host reads what each task on it has, and a container on it reads the user data of the host. The import has the same pairs for their roles (P51b).
- **The hosts of a Batch job on EC2 are no component**, so the job itself has the user data of the launch templates that the compute environments name. Only who is inside reads it.
- **A host that the state does not show is a value that cannot be read**, for who is inside: a job without a managed compute environment on EC2 in its account, and tasks that nothing ties to their hosts.
- **A cluster has what every Kubernetes and Helm resource of the state holds.** None of them names its cluster.
- **A parameter of Systems Manager** gives its value to who is inside. Parameters are no component, so there is no `read` of one. `/aws/reference/secretsmanager/NAME` is the secret of that name.
- **A secret is found by each form of its name**, in the account and the Region of the component: an ARN with or without its six characters, with the key of its JSON, a stage and a version; on Google Cloud a short name, or a full name with the id or the number of the project. A name that only may be the same is read as each candidate, with a note. One that the state does not hold has a note with its name.

### The derived set

`LambdaFunctionXEnvironment` has the label "what the containers of aws_lambda_function.x are given" and `read` of each injected secret. A secret is in the container already, so nothing on the way to it counts:

- The set is in the account `Derived`, as the logins of P50 are. It is in no account of a provider, so no SCP binds it.
- It is in the `admits` of each of its secrets and of their keys, and holds `read` of a key that its reader needs.
- **Where a guardrail with `bounds: ["*"]` would take these reads, `bounds` lists every other set of the state and `IdentityAnyone` instead.** The guardrail then binds a set that you add by hand only when you add its name. `drift` shows the new list on a model that was imported before.

### How a value is read

Three cases are kept apart. A known value that matches nothing gives nothing. A known value that matches gives the login. A value that cannot be read never gives nothing in silence.

**A value cannot be read** when its attribute or its key is missing, when it is null inside something that is there, masked, marked as sensitive and null, a SHA-1, compressed, or no Base64 or no JSON where the provider writes that. So it is when the state does not show the template, the definition or the connection that has it. It then gets P50's note and P50's reading: every login whose own place is not proven, for who is inside and for who may describe it. Containers that cannot be read may be given each secret of their account or project.

The words of [Decision 6](#decision-6-what-the-compute-is-given) leave open how far that goes. These readings are narrower, each with its own note, because the full one would put every login into most ordinary states:

| In the state | Read as | The note |
|---|---|---|
| **An optional attribute that is null**, such as `user_data`, `metadata` or `args` | nothing. The provider writes null both for what is not set and for what the API returns as empty (`normalizeNullValues` of the [Terraform SDK](https://github.com/hashicorp/terraform-plugin-sdk/blob/main/helper/schema/grpc_provider.go)). Null for the `variables` of a function, for the definitions of a task and for the data of a Kubernetes secret is not that, and is read as unknown | "the state gives null for ..., as the provider also writes what is not set; it is read as giving nothing" |
| **The address of a database and another password than the state's** | nothing, unless one URL has both. It may be the password of a user made with SQL | "it names the address of ..., and no password of it that the state gives; one of a user that is in no state is not read" |
| **A credential that the state does not give**, and a text that may be it | the login, where the address or the id of the key stands beside a text that is long enough. Nothing where only the text is there | "the state does not give the value of ..., so what it is given cannot be compared with it, and is read as holding none" |

- **P50 reads an address in a secret as a login. In an environment it is none.** A host stands beside a password that is injected as often as not, and a viewer sees only the host.
- **No name of a variable decides.** P50 looks at the keys of a secret's JSON, whose form AWS documents. The names of an environment are free, so `DB_PASSWORD` and `X` read the same.
- **An environment proves the place of no credential.** Whoever put a password there may have put it elsewhere too.
- The matcher reads more than before, for secrets too: Base64 and JSON objects inside a longer text, `\n` and other escapes, and gzip as unknown. Base64 in lines is read by their width, since the `EOF` of a here document or the boundary of a message looks like one more line of it. A secret whose value looks like JSON and is not is still unknown, and its words are read the same way.
- In the 30 tracked states no value that cannot be read is left. The null of an optional attribute stands on 42 instances of AWS and on every instance of Google Cloud. One login is assumed: `gcp-cloudrun-sql` gives its service the address of a database whose password the state does not hold.

### What P51e still gets wrong

A false `met`, each with a note unless the line says otherwise:

- **The three readings of the table above.**
- **A credential whose place is known**, in a value that cannot be read. Decision 9 of P50 looks only for those that are in no secret of the state. A second copy in an environment that is not shown is `met`, and a note says that what the component is given is not all read.
- **An injected secret whose value is the password of one database**, where another one with the same password is in the state without it. P50 reads the secret as the login of the first. *No note.*
- **Containers whose references are not shown** may be given a secret of another account or project. The import reads those of their own.
- **A secret or a parameter outside the state.** What it holds is not known.
- **Older versions that can still be described**: a revision of a task definition, a version of a launch template, a published version of a function, a revision of a Cloud Run service. The state holds the latest or the one in use. *No note.*
- **The user data of hosts of Batch that started from an earlier version** of their launch template. *No note.*
- **What a run is given by whoever starts it**: overrides of a task, arguments of a Glue run, the input and the history of a state machine, variables of one build. *No note.* `glue:GetJobRun`, `glue:GetJobRuns`, `ecs:DescribeTasks` and `states:GetExecutionHistory` have no row for the same reason.
- **`glue:GetConnection`, `glue:GetTrigger`, `ec2:GetConsoleOutput`**, and the permissions on the user workloads of Composer. What a connection or a trigger holds is read for who is inside only. *No note.*
- **An environment file in a bucket** (`environmentFiles`), a build specification in a repository, and `{{resolve:...}}` in a template or a parameter of a stack: what they give is not read. Since P51g whoever writes the bucket writes the compute ([below](#where-the-code-of-a-component-is-named)).
- **Kubernetes objects that no resource of the state holds**: External Secrets, the CSI driver, what a chart makes. The `get` permissions of GKE on workloads other than pods have no row. *No note on the second.*
- **A password in two parts**, one that the code derives, and an encoding that is not Base64. *No note.*
- **A password that is found inside a longer password of another database.** P50 then takes its place as proven, so an unknown value is not read as holding it. *No note.*
- **A caller of another account** who may read a component by a resource policy that the state does not give. A note, as for `GetFunction`.
- **The credentials of an image registry** (`repositoryCredentials`, `registry_credential`), the token of the repository of a Glue job (`source_control_details`) and what a deployment of ECS tells a hook (`hook_details`).
- **A secret or a parameter whose own account is not in the state** is read as each that may be the one. The note names them.
- **Compute that the import does not model**: `google_cloudfunctions_function`, `google_cloud_run_service`, `google_cloud_run_v2_worker_pool`, `aws_spot_instance_request`, `aws_spot_fleet_request`, `aws_ec2_fleet`, App Runner and Beanstalk. A `not modeled:` line.

An `unmet` that is too wide:

- **Whoever gets into a task on EC2 that nothing ties to its hosts** is read as holding every login whose place is not proven. An override of its `runsAs` narrows it.
- **Whoever reads one part of the settings reads all.** `unlocks` is on the component. `cloudformation:DescribeStacks` reads the template too, and a viewer of the metadata of GKE nodes reads the secrets of the cluster.
- **A cluster has the objects of every cluster** of the state.
- **A long text beside the address of a database whose password is not in the state** counts as the password.

### Notes and `drift` of what is given

- The notes of P51b to P51d no longer say that the environment and the secrets are not read. Since P51g the images are read too.
- `drift` compares `unlocks` on every kind of this section, and `runsAs` on instances, functions and Cloud Run services as before. A login that the state does not prove may be left out by hand: `override LambdaFunctionX { runsAs: [IamRoleRun], unlocks: [] }` is no difference.

### Checked for P51e

Nothing was run against a cloud. Every attribute is in the schemas of the providers.

| Check | What it shows |
|---|---|
| `checks.py` | The flips of `c-env-*` and `c-gr-05` |
| The older checkers of P47 to P51d | The same counts as before, on the same seeds |
| The tracked states | 17 of the 30 differ, and no verdict of a tracked model does. Twelve differ only in notes: the null of user data, of metadata and of arguments, and shorter notes on what is not read. In four, `cortex-gcp`, `pgsecure` and both of `gcp-iam-escalation`, a set gains `read` of compute. `gcp-cloudrun-sql` gains a login: the environment of its service names the address of a database whose password is not in the state |
| `given.py` | 64,000 random states (seeds 7, 31337, 555001 and 20261225; 586,152 checks), each form of 83 places in each run, judged by what was planted: no false `met` but for the readings named above, which are counted. Each needs its note, but for the injected secret whose value is the password of two databases (20 of the checks). Its first lines list what it does not build |
| `canary.py` | A value of its own in each form of each place: no value, no Base64 and no hash of one in some 54,000 outputs of 20 commands and views, and the same model for values of another length |
| `mutants.py --given --canary` | Each of the 72 rows taken out, 101 conditions broken and 3 values printed, one at a time: each is seen |

## Implemented (P51f)

<!-- constrained-by #decision-1-what-such-compute-is-in-the-model -->
<!-- constrained-by #decision-3-what-each-one-runs-as -->
<!-- constrained-by #decision-8-guardrails-accounts-messages-and-networks -->
<!-- constrained-by ./compromise.md#language-additions -->
<!-- constrained-by ./terraform.md#drift-check -->

Each component of P51b to P51d now has `attaches` and `guardedBy`, is a sender of the queues and topics it may write, and `drift` compares all of it. A service in a public subnet behind a security group that admits every address is a foothold: `availability.py` writes that scene as a state, and the import gives the answer by itself.

**Without `attaches` a component is out of the search, and that is not safe.** As a target it is `not decided`. As a hop it is silently skipped, so a path through it is a false `met`. Without `guardedBy` everybody whom the routes carry connects to it, but no `allows` of a security group matches it as a source, which is a false `met` one step further. So each component has at least one network and one firewall, whatever the state leaves out. The one exception is a CloudFormation stack or a Step Functions machine, which runs in no network of yours and has a note.

### Proved and assumed

A set, a network or a guard that the state proves is compared whole by `drift`. One that is **assumed** is what the import reads toward reachable, and an `override` may leave it out. This is the rule of P51e's logins, `may_run_as`.

| Source of a role or an account | Read as |
|---|---|
| The task role of the task definition that a service or a task set surely runs; the `task_role_arn` of an Express service | proved |
| `service_role`, `role_arn`, `iam_role_arn` of CodeBuild, Glue, Step Functions and CloudFormation; `jobRoleArn` and `taskRoleArn` of a Batch definition | proved |
| The profile of a launch configuration, or of the launch template version that the state holds, where the name and the account are sure | proved |
| The `node_role_arn` of a node group on that group, and that of Auto Mode on the cluster | proved |
| A Pod Identity association, an add-on or a capability of a cluster that is surely the one; the issuer that the state gives of a cluster | proved |
| The account of the template of a managed instance group that is surely its; that of a Cloud Run job or of Composer; `node_config`, an inline `node_pool` and auto-provisioning of a GKE cluster; its own workload pool | proved |
| The default account of a project whose number is known, where nothing names one | proved |
| The keys and tokens in the environment of the component itself | proved |
| The role of the host of a task, and the roles of the tasks and jobs beside it | assumed |
| "Every role that instances of the account may take", where the state does not show the host, the template or the profile | assumed |
| Each of several roles of one name in several accounts | assumed |
| On a cluster: the roles of its node groups, access entries, `aws-auth` and self-managed nodes; on a node group: the roles and issuers of the pods of its cluster | assumed |
| An issuer that the state does not give | assumed |
| The roles of the tasks on an `aws_instance` that only may be their host | assumed |
| A template that only may be the one, or one of another project with that project's default account | assumed |
| Every account of a project, and an unknown workload pool | assumed |
| On a GKE cluster: the accounts of separate node pools; on a node pool: the accounts and the pool of its cluster | assumed |
| The logins of what runs beside it | assumed |

The networks and guards follow the same line. What an attribute of the component names is proved. What the import adds because an attribute says nothing is assumed, and so is the place of a host, of a node group on its cluster and of a Batch environment on a job definition.

- A model has to keep one network and one firewall of its own. `attaches: []` and `guardedBy: []` are differences, because an empty list takes the component out of the search.
- Where unknown rules are among the guards, a firewall that you write by hand may stand in for them. Where the state gives every guard, it is a difference.
- `Internet` is compared on both clouds, where the state proves that the component is on it or that it is not. Where it proves neither, the generated file has to say `uncertain(Internet)`, and an `override` may settle it either way (P62). A file generated before that says `Internet`, which is a difference: import it again. Of the older kinds only those of Google Cloud compare it ([terraform.md](./terraform.md#interpretations-in-t3)).

### How an unknown network is read

Each attribute below is in the schema of its provider (`hashicorp/aws` 6.75.0, `hashicorp/google`). "Unknown" is null, absent, partial, or a name that the state does not hold, unless the table says otherwise.

- **An unknown subnet** is every subnet of the VPC, the VPC itself and `uncertain(Internet)`, which an attacker uses and a flow does not ([network.md](./network.md#attachments-that-may-be-missing)). The VPC is known by another subnet, by a security group or by `vpc_id`. Without one it is every VPC of the account and Region.
- **A known subnet without its route table** in the state has `uncertain(Internet)`, since it has the main table of its VPC. Since P62 so is one whose route goes to an internet gateway that the state does not hold ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)).
- **An unknown security group** is every group of the VPC, and `UnknownRules`, a firewall that admits everybody whom the routes carry.
- **A component that may be in a network the state does not hold** reaches each other one of that kind, and they reach it.
- **A rule that admits a private range** admits also the components that may have an address there, in a subnet that the state does not hold. A range of a VPC that the component is surely not in admits nothing more.
- **Each network that is only assumed has the mark `uncertain(...)`** (P65). An attacker uses it, and a flow does not ([network.md](./network.md#attachments-that-may-be-missing)). Before, a flow of a service whose subnet was missing went over every subnet of the VPC, and outlived its own.
- Each has a note that names the attribute and the override that narrows it.

| Kind | Network | Guard | Null, absent, empty |
|---|---|---|---|
| ECS service, task set, `awsvpc` | `network_configuration.subnets` | `.security_groups` | The block null or absent: unknown, and its hosts. `[]` with `awsvpc`: unknown. `security_groups: []`: the default group of the VPC, and unknown where the state does not name that |
| The same with `bridge`, `host`, or null | Those of its hosts: proved for what every host is on, where the state ties the service to groups of machines by its capacity providers; assumed otherwise | Those of its hosts, assumed | `network_mode` null is `bridge`. Hosts that the state does not show: unknown |
| The same, started by something else | What a target of an EventBridge rule, a schedule, a pipe or an `ecs:runTask` of a state machine gives, assumed, beside its own | The same | A network that is not given, or that a run gives (`$.` or `{% %}`): unknown. A definition that is not given: any service of the account and Region |
| Task definition that no service runs | Unknown, and its hosts | Unknown | Always, by its kind |
| Express service | `network_configuration` | The same, and `UnknownRules` for the load balancer that ECS makes | Null or `[]`: the default VPC, which no attribute names: unknown |
| Auto Scaling group | `vpc_zone_identifier` | `vpc_security_group_ids` or `network_interfaces.security_groups` of the template; `security_groups` of the configuration | Without subnets, by `availability_zones` alone: the default VPC, unknown. The subnet of a template is not read: Auto Scaling "ignores the subnets defined in the launch template". A version that the state does not hold, `security_group_names`, or an existing interface: unknown groups |
| Batch job definition | Each compute environment of the account and Region, and unknown | The same; the template where the environment gives none | Always unknown too: the queue is named by `SubmitJob`, not by the definition. Fargate and EC2 are read alike. On EKS: unknown |
| CodeBuild project | `vpc_config` | `vpc_config.security_group_ids`, and the groups of `docker_server`. On a fleet (`environment.fleet`), those of its `vpc_config` | `[]`: outside every VPC, which reaches the Internet and is reached by nobody. Null or absent: unknown. So is a fleet that the state does not hold, or a state that does not say whether there is one |
| Glue job | `connections`, then `physical_connection_requirements` of each | `security_group_id_list` | `connections` null or `[]`: outside every VPC. Absent, or a connection that the state does not hold: unknown |
| CloudFormation stack, Step Functions machine | None | None | A note says that `resistsCompromise` has no verdict on it |
| EKS cluster | `vpc_config.subnet_ids`; the Internet where the public endpoint is on; the places of its nodes, assumed | `security_group_ids`, `cluster_security_group_id`, and a firewall for the endpoint with `public_access_cidrs` | `endpoint_public_access` null: on. Ranges null or `[]`: everybody. Auto Mode: its nodes are anywhere in the VPC |
| EKS node group | `subnet_ids` | The groups of its template, or the cluster's group, and a firewall for `remote_access` | A key without groups opens SSH to everybody. A cluster that the state does not hold: its group is unknown |
| Fargate profile, on its cluster | `subnet_ids` | The cluster's group | The same |
| Managed instance group | `network_interface` of its template | The firewall rules of the network that match `tags` or the account of the template | An external address is that of `access_config`, of `ipv6_access_config`, of `stateful_external_ip` of the group, or of `preserved_state.external_ip` of one instance. Null or absent for one of them: it may have one. Tags null: none. Tags absent: every rule, and `UnknownRules`. A template or an interface that the state does not give: every network of the project |
| Cloud Run job | `vpc_access`, by `network_interfaces` or `connector` | `NoConnection`: a job only sends | `[]`: the Internet alone. Null or absent: unknown. `egress` other than `ALL_TRAFFIC`: the Internet too |
| Composer environment | `node_config` | The rules by its tags, and a firewall for the web server with `allowed_ip_range` | Third generation, all three attributes null: a network of Google's, and a note. No range: everybody |
| GKE cluster | `network`, `subnetwork`, the subnetworks of its pools | The rules by its tags and by its accounts, that of `auto_provisioning_defaults` among them; the rules that GKE makes for its nodes; its endpoints with their authorized networks | `private_cluster_config` null: public. Authorized networks null or `[]`: everybody. Ranges count only where `gcp_public_cidrs_access_enabled` is false, as they otherwise admit every address of Google Cloud. The endpoint by DNS name lets in everybody where `allow_external_traffic` is true or not known |
| GKE node pool | `network_config.subnetwork`, or the cluster's | The same rules | `enable_private_nodes` null: public where the cluster is, and on the Internet by assumption where not: the provider writes what the API gives, so null is not "as the cluster" |

**`assign_public_ip`, `map_public_ip_on_launch` and `associate_public_ip_address` narrow nothing.** A task without a public address in a public subnet is still read as reached from the Internet, as an `aws_instance` is. This is an `unmet` that is too wide. The flag may differ between a subnet, a template and a service, and an Elastic IP may be added outside Terraform.

In the 11 tracked states with such compute, no subnet or network of the 18 components is unknown. The rules of 10 of them are: seven times the state gives null for the security group of an EKS cluster, once a group names a template that the state does not hold, and twice the network has no firewall rule in the state. These states were made with a mock provider, which leaves computed attributes null.

### Senders

- **What runs as a role that may send is a sender**, on SQS, SNS and Pub/Sub, by the rules of S3b and S3c for grants, resource policies and other accounts. One reader, `takers.rs`, says who runs as what, for both clouds.
- **An assumed role that may send makes a sender too**, with a note that names the role.
- **The pods of a cluster send** as the roles whose trust names its issuer, and as the accounts that its workload pool may impersonate.
- **A login of P51e sends.** The access key of an `aws_iam_user` in plain text, in a secret, or in the environment of a neighbour makes the component a sender by the policies of the user and its groups. The key of a service account does the same on Pub/Sub. A login of a database or a signing key sends nothing.
- **`drift` and an override of `runsAs`.** A sender by an assumed set may be left out of `senders` only when the model's `runsAs` no longer has any set by which it sends. So the override that the notes recommend, applied to both fields, is no difference, and a model that drops the sender but keeps the role is one. An override of `runsAs` alone is no difference either: the component stays a sender until you take it out there, which is the wide reading.
- **A component that takes messages out of a queue** is no reader, because it fulfils no role that `deliversTo` could name. What a message does to it is not followed. A note on the queue or the subscription says so.

### Load balancers

A component is never a member of a target group ([Decision 1](#decision-1-what-such-compute-is-in-the-model)), so no figure of availability changes. `resistsCompromise` therefore does not see the way through a balancer. It sees the component as reached where the rules of its own group admit the balancer's range or everybody. Each component behind a target group, a classic load balancer, a VPC Lattice target group, a backend service or a target pool has a note, whether or not it has a role. The path is seen when you write a member of that role by hand, as `BatchA` in [compromise.md](./compromise.md#s2b-example).

### What P51f still gets wrong

A false `met`, each with a note:

- The way through a load balancer.
- What services, ingresses and pods of a cluster expose, and the security groups of single pods. The cluster and each node group or node pool have the note.
- A message that a component reads itself.
- The endpoint of the GKE cluster that a Composer environment runs in.

A false `met` without a note:

- **A subnet that another account shares** (AWS RAM). An unknown subnet is looked for in the account and Region of the component. Where the state holds the shared subnet only under its owner, the component is read as in the other ones, and as on the Internet.
- **A public range used inside a VPC.** The rule on private ranges knows RFC 1918, RFC 6598 and `fc00::/7`.

An `unmet` that is too wide:

- `UnknownRules` admits everybody whom the routes carry, on all ports.
- A component is one node of the search, in all of its networks and behind all of its firewalls. A cluster with a private control plane and a public node group is reached as a whole.
- A public address that is off, as above.
- A Batch job definition whose only environment the state shows is still anywhere.
- An EKS or GKE endpoint is read as reached by whom it lets in, although Kubernetes or IAM still has to admit the caller.

### Notes and `drift` of the networks

- The notes "its network is not read" and "is not read as a sender yet" are gone.
- The `bounds:` line names no kind of this memo any more.
- **A model that an older import generated fails `drift` until it is generated again**, because `attaches` is always compared and the older model has none.

### Checked for P51f

Nothing was run against a cloud. Every attribute is in the schemas of the providers.

| Check | What it shows |
|---|---|
| `net.py` | 64,000 random states (seeds 7, 31337, 555001 and 20261226; 659,628 checks), each of 294 forms of the attributes in each run, judged by what was planted: no false `met` but for three readings, which are counted and need their note. They are the way through a load balancer (126 of the checks), and two holes of the instances and load balancers that the import already had: a subnet without its route table (815), and a subnet or a group that the state does not hold (43). In the 21,336 states that say all, every answer is exact. P62 closed the hole of the subnet without its route table |
| `availability.py` | The exposed service, written by hand and by the import. No figure of availability changes |
| `checks.py`, `sources.py`, and the older checkers of P47 to P51e | The same counts as on the base, on the same seeds |
| `mutants.py --net` | 178 conditions broken, one at a time: each is seen, three of them only since P51g gave each a test. The 20 of the review and the 3 whose code it changed ran on the last version, the others before the review |
| The tracked models | 1,644 models on `check`, `verify`, `cost` and `compromise`: no verdict changes. `samples/terraform-gcp-secure` and `samples/terraform-pubsub-secure` gain one minimal set, `{InstanceBastion, RegionInstanceGroupManagerBatch}`, on `resistsCompromise(BatchA, 1)`, which was `unmet` before |

`net.py` found several false `met`s in the first versions of this stage. Two components in a network that the state does not hold did not reach each other. A node group whose cluster is not in the state did not have the cluster's group. A null `enable_private_nodes` was read as "as the cluster". A Batch job was only in the environments that the state shows.

**A review of the finished stage found five more, which `net.py` did not build then.** Each is a place that the state gives in another resource or attribute, and none had a true note:

- A CodeBuild project on a fleet was "outside every VPC". The documentation says to "connect your fleet to a VPC to access private resources during usage". No page says whether the project's own VPC still counts, so both are read.
- A task that EventBridge, Scheduler, Pipes or Step Functions starts was only where the service of its definition is.
- A rule by the account of the nodes that a GKE cluster makes by itself did not match the cluster.
- An external address that a managed group keeps was not read. "For existing instances without external IP addresses, the MIG assigns and reserves static IP addresses". For a new instance the page does not say it, and the reading is the same.
- A null `ipv6_access_config` was "no address".

A task that a program starts by `RunTask` is in no resource, so its network is not read.

## Implemented (P51g)

<!-- constrained-by #decision-7-code-that-is-pulled -->
<!-- constrained-by #decision-9-cost -->
<!-- constrained-by ./sat-performance.md#decision-8-the-formula-of-a-check-whose-rounds-do-not-end -->

### The field `codeFrom`

`codeFrom: [C, ...]` on a component names what holds its code. Whoever reaches the damage `write` on `C` reaches it on the component, along a chain too. Nothing else follows: no `read`, no `delete`. The deed is the one on `C`, with its policy, its key, its account and its guardrails. So a deny of `write` on the compute does not stop this way in, and a deny on `C` does ([permissions.md](./permissions.md)).

- **A chain costs no round.** The sources of a component are a set of the model that no attacker changes: `Model::code_of` finds them once, nearest first. The solver asks for the `write` of each beside that of the component itself. No bit of a round belongs to the field, so the bound on the rounds, and the stop of [Decision 8 of sat-performance.md](./sat-performance.md#decision-8-the-formula-of-a-check-whose-rounds-do-not-end), do not see it. `a_chain_of_sources_adds_no_round` compares a chain of 1 with one of 300.
- **Cost ([Decision 9](#decision-9-cost)).** `targets.py` has two columns: `source`, where every compute takes its code from one bucket that two sets write, and `line`, where each takes it from the one before, up to 100 deep. `source` keeps the budgets of `deploy`. So does `line`, but for `verify` of `guarded` 400: 0.175 s against 0.083 s, because a round then asks for 5,050 writes and not for 100. That row has a budget of 0.3 s.
- **A cycle is legal** and says that each of its components gives the others their code. A component that names itself is an error: it says nothing.
- **An entry needs no compute.** A bucket may take its content from a build. That is what makes a chain.
- **No `OrphanComponent`** for a component that some `codeFrom` names, nor for one of `type` `registry`.
- The Lean proofs hold no permissions, so nothing changes there.

### Which component a source is

| Resource | In the model | `write` on it |
|---|---|---|
| `aws_s3_bucket`, `google_storage_bucket` | The component of [P50](./data-policies.md#decision-1-what-a-store-is-in-the-model) | P50's rows. The bucket stands for each of its objects |
| `aws_ecr_repository` | A `Component` with `type: "registry"` and `shareable: true`, `in` its Region, with its account | [The rows](#the-rows-of-the-repositories) |
| `aws_ecrpublic_repository` | The same. "Anyone can pull images from a free repository", so everyone reads it | The same |
| `google_artifact_registry_repository` with `format` `DOCKER`, or with none in the state | The same, `in` its location, in its project | The same |
| The same in another format, such as `PYTHON` | None, `not modeled:` | A note where something takes code from outside the state |
| `google_container_registry` | None, `not modeled:`. "All `gcr.io` URLs are hosted on Artifact Registry", so an image of `gcr.io/PROJECT/...` is looked for in the repository `gcr.io` of the project | |

A repository has no figure of availability, no recovery time and no `OrphanComponent`. **One without a `monthlyCost` makes the total of `cost` `not decided`**, as a bucket does (P50; the user chose the same for both on 2026-12-26). `override` gives it its price.

A policy on a repository is read as that of a bucket is (P50): `aws_ecr_repository_policy`, `aws_ecr_registry_policy`, `aws_ecrpublic_repository_policy`, and the three IAM resources of Artifact Registry.

- **In one account either of the two policies is enough.** "A user or role only needs to be allowed permission for an action through either a repository policy or an IAM policy but not both", and a Deny in one of them denies.
- **A caller of another account needs both**, as with a bucket.
- **The registry policy counts for each repository of its registry**: "Amazon ECR allows all ECR actions in the policy and enforces the registry policy in all ECR requests."
- A repository whose policy the state does not hold has the note of P50 that its resource policy is not in the state.

### Where the code of a component is named

One reader, `given.rs`, reads each setting for P51e and for this. `code.rs` finds the component that a name means. "Assumed" is what an `override` of `codeFrom` may leave out ([Notes and `drift`](#notes-and-drift-of-the-code)). Each attribute is in the schemas of `hashicorp/aws` 6.75.0 and `hashicorp/google`.

| Attribute | Read as | When the new code runs |
|---|---|---|
| `aws_codebuild_project`: `source`, `secondary_sources` of type `S3`: `location` | proved. Not when `source_version`, or that of `secondary_source_version`, is set: it is the version of the object | at each build |
| the same, of type `CODEPIPELINE` | the store of artifacts and the source actions of each `aws_codepipeline` whose action names the project: proved | at each run of the pipeline |
| the same, of a Git host | a note that names the host. None where the version is the hash of a commit | |
| `buildspec` with an ARN or a URL | proved. A path in the source is the source, and a text in line is a script | at each build |
| `environment.image` | an image | at each build |
| `cache` of type `S3` | assumed: another build may have written it | at each build |
| `file_system_locations` | a note | |
| `aws_glue_job`: `command.script_location` | proved | at each run |
| `default_arguments`, `non_overridable_arguments`; `arguments` of an `aws_glue_trigger`: `--extra-py-files`, `--extra-jars`, `--extra-files`, `--additional-python-modules`, `--python-virtual-env`, `--python-virtual-env-storage-prefix`, `--scriptLocation`, `--s3-py-modules`, `--working-dir` | proved, each path of the list. A package by its name has a note | at each run |
| `aws_glue_connection.connection_properties`: `JDBC_DRIVER_JAR_URI`, `CONNECTOR_URL` | proved | at each run |
| `aws_glue_job.source_control_details` | not read. A job is copied from its repository by an update, which has a row | |
| `aws_cloudformation_stack`: `template_url` | proved. Any update with the same URL reads the file again | at the next update |
| the same: `template_body`, and `aws_instance`, `aws_launch_template`, `aws_launch_configuration`: user data | a script | at the next update, or at the first start of a machine |
| `aws_launch_template.image_id` with `resolve:ssm:`, `disk.source_image` of an instance template | a note: a machine image is no component | |
| `aws_ecs_task_definition.container_definitions`, `aws_ecs_express_gateway_service.primary_container`, and the JSON texts and `eks_properties` of `aws_batch_job_definition`: `image` | an image | at the next deployment or start |
| the same: `command`, `entryPoint` | a script | |
| the same: `environmentFiles` | assumed | at the next start of a task |
| the same: `config-file-value` of the log router, with an ARN | assumed. A path is in the image | at the next start of a task |
| the same: volumes on EFS, FSx and S3 Files | a note | |
| `aws_cloudwatch_event_target`, `aws_scheduler_schedule`, `aws_pipes_pipe`, `aws_sfn_state_machine`: what they start a build, a job or a task with (`SourceLocationOverride`, `BuildspecOverride`, `ImageOverride`, `Arguments`, `environmentFiles`) | assumed | at that start |
| `aws_codepipeline`: an action that deploys an ECS service or a stack | its artifacts, assumed | at each run |
| `google_cloud_run_v2_service`, `google_cloud_run_v2_job`: `image` of each container and sandbox, `base_image_uri` | an image. The base images that Google keeps have no note | at the next revision or execution |
| the same: `volumes.gcs` | assumed | as the program reads it |
| the same: `volumes.nfs` | a note | |
| `source_code.cloud_storage_source`, `build_config.source_location` of a service | proved. Not with a `generation` | at the next deployment |
| `google_composer_environment`: `config.dag_gcs_prefix`, `storage_config.bucket` | proved | at once |
| the same: `pypi_packages` | a note | |
| `metadata` and `metadata_startup_script` of machines, templates, managed groups, per-instance configurations, GKE nodes and the project: `startup-script-url` and the other keys that end in `script-url` | proved | at each boot |
| the same: `startup-script`, `shutdown-script`, `user-data` and any text with several lines | a script | at each boot |
| the same: `gce-container-declaration` | an image | at each boot |
| `aws_eks_cluster`, `aws_eks_node_group`, `google_container_cluster`, `google_container_node_pool` | every repository of the cloud, assumed, because workloads may be in no state, and a note on those that the state does not hold | |
| `image` in the workloads, manifests and Helm values of the state; `bucketName` of the Cloud Storage driver | an image; a bucket, assumed | at the next start of a pod |
| `aws_lambda_function`: `s3_bucket`, `image_uri`, `layers`; `aws_lambda_layer_version`; `google_cloudfunctions2_function`: `build_config.source` | not read, on purpose. A function takes its code when it is updated: "Lambda does not automatically update the function". A layer version is "an immutable snapshot" | never |
| `aws_sfn_state_machine` | has no code of its own; what it starts has | |
| `aws_codebuild_fleet.image_id`, `aws_codebuild_webhook`, Image Builder, `aws_cloudformation_stack_set`, CodeDeploy, `google_cloudbuild_trigger`, `google_clouddeploy_target`, `google_cloud_run_v2_worker_pool` | not read. Each is listed as `not modeled:`; a fleet is read for its network only | |

- **A script gives each bucket and each image whose name stands in it**, assumed: it may also only write there. That is `s3://`, `gs://`, a URL, an ARN, the bare name of a bucket of the state, an image with the host of one of the two clouds, and what `docker`, `podman`, `nerdctl` or `finch` runs, pulls or creates.
- **A variable of a script is what the script gives it**, where that is one value that stands there: `REG=HOST`, then `docker run $REG/web:v1`. One that has two values, that depends on a condition, that a command prints or that the script does not set may name anything: each bucket or each repository of the state, assumed, with a note. Another bucket that the same script names changes nothing in that.
- **A bucket into which another one is replicated has that one in its `codeFrom`** (`aws_s3_bucket_replication_configuration`, or the older block of the bucket). "To automatically replicate new and updated objects as they are written to the source bucket, use live replication" ([Replicating objects](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication.html)). It is proved where the rule is `Enabled` and the state holds both. A rule that is `Disabled` copies nothing. A source outside the state has a note on the bucket.
- **An environment file is assumed.** "The task execution role is required to use this feature": it reads the file, and the container gets the variables. No page says that a variable is code, but `LD_PRELOAD` and `NODE_OPTIONS` are variables. Whoever writes the file gets `write`. Who reads its content is the readers of the bucket.
- **What an attribute names on another component counts for this one**: the hosts of a task do not take the code of the task, but a node group has the sources of its cluster, since the pods run on its nodes.

### How a name is read

| Named by | Read as |
|---|---|
| `arn:aws:s3:::B/k`, `s3://`, `s3a://`, `s3n://`, `gs://` | the bucket |
| `https://` with the bucket in the host or first in the path; dual-stack, FIPS and accelerated hosts; `storage.googleapis.com`, `storage.cloud.google.com` and the JSON API | the bucket |
| `?versionId=`, `?generation=`, `gs://B/k#GENERATION` | nobody replaces it, as an image by its digest |
| an access point, by its ARN, its alias (`-s3alias`) or its host | the bucket of the `aws_s3_access_point` of the state. One that the state does not hold: each bucket, assumed |
| a name with `$`, `{`, `%`, `<` or `*`; a value that is absent, partial or masked, or JSON that cannot be read | each bucket, or each repository, of the state, assumed, with a note |
| null of an optional attribute | nothing, with the note of P51e on a null |
| a bucket that the state does not hold | nothing, and a note that names the bucket and says that whoever may write it runs code in the component |

A prefix is read as its bucket. A grant on another prefix of the bucket gives `write` on the bucket (P50), so it counts here too. That is too wide.

**An image** is `[HOST/]PATH[:TAG][@DIGEST]`:

| Reference | Read as |
|---|---|
| `...@sha256:...`, with a tag or without | no source: a digest names its content |
| no tag | the tag `latest` |
| `ID.dkr.ecr.REGION.amazonaws.com/NAME`, `dkr.ecr-fips`, and `ID.dkr-ecr.REGION.on.aws/NAME` | the repository of that account, Region and name. Where the state leaves out one of the three, the repository is assumed |
| the same, below the prefix of an `aws_ecr_pull_through_cache_rule` | the repository, and what is upstream: another one of ECR, or a note that names the host. "Amazon ECR checks the upstream registry for a new version of the image with that specific tag" at least once every 24 hours |
| the same, where `aws_ecr_replication_configuration` copies into its registry | also the repository of the same name that it copies from. "A replication action only occurs once per image push", so one step |
| `public.ecr.aws/ALIAS/NAME` | the `aws_ecrpublic_repository` with that URI |
| `REGION-docker.pkg.dev/PROJECT/REPO/IMAGE`, with a project of a domain too | the repository of that location and project |
| the same, where the repository is virtual or remote | the repositories that it serves, on and on, or a note that names the host of the remote |
| `gcr.io`, `us.gcr.io`, `eu.gcr.io`, `asia.gcr.io` | the repository of that name in `us`, `us`, `europe`, `asia` |
| `nginx`, `org/app`, any other host | a note that names the place and says that whoever may push there runs code in it |

### What replaces an image

On ECR an immutable tag is only safe from a push. "After tag immutability is turned on, the ImageTagAlreadyExistsException error is returned if you push an image with a tag that is already in the repository". But `BatchDeleteImage` takes the tag away: "When you remove the last tag from an image, the image is deleted from your repository". Then a push gives the tag to another image. So whoever may delete and push replaces it.

| The tag is | `write` on ECR | `write` on Artifact Registry |
|---|---|---|
| mutable, or the state does not say | `ecr:PutImage` alone | `uploadArtifacts` or `tags.update` alone; `tags.create` beside something that frees a tag |
| immutable | `ecr:PutImage` with one of `ecr:BatchDeleteImage`, `ecr:PutImageTagMutability`, `ecr:PutLifecyclePolicy`, or with both `ecr:DeleteRepository` and `ecr:CreateRepository` | the same beside `repositories.update` or `repositories.delete`. A tag cannot be deleted here: "If a repository has immutable tags enabled, tagged artifacts can't be deleted" |

- **A lifecycle policy of the state may free an immutable tag by itself.** "The supported values are `expire` (to delete images) and `transition` (to move images to archive storage)" ([Lifecycle policy properties](https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html)), and images expire "within 24 hours after they meet the expiration criteria". Whoever may push brings that about, by the number of images or by one more tag. So a rule that deletes images with a tag makes the repository mutable. The pages of the lifecycle policies say nothing of immutable tags, so I read no protection into them. A policy that cannot be read counts as such a rule. One that is not in the state is named in the note of the repository.
- **The second action is needed on the same repository**, from the same set. Two sets that share the work are not joined ([Still wrong](#what-p51g-still-gets-wrong)).
- **Exclusion filters.** With `IMMUTABLE_WITH_EXCLUSION` a tag that a filter names is mutable, and with `MUTABLE_WITH_EXCLUSION` immutable. The import looks at each tag that something of the state uses. One that is mutable, or that the state does not give, makes the repository mutable.
- **A new tag in an immutable repository** can be pushed by `ecr:PutImage` alone. That is no `write`: nothing runs it until the compute names it, which is a `write` on the compute.
- **A push needs more actions** (`InitiateLayerUpload`, `UploadLayerPart`, `CompleteLayerUpload`, `BatchCheckLayerAvailability`, `GetAuthorizationToken`). `PutImage` alone counts: it can put a tag on an image that is there already.
- **A new image runs at the next deployment or start.** ECS resolves a tag to a digest at each deployment. That is a delay, and no protection (Decision 7).
- **A virtual or a remote repository takes no push.** `repositories.update` writes it, because its settings say what it serves.
- **Repositories of ECR Public have no such setting in the provider**, so a push always moves a tag.

### The rows of the repositories

The pages and quotes are in `data/image-rows.tsv`. An inference is marked with *i*.

| Deed | ECR | ECR Public | Artifact Registry |
|---|---|---|---|
| `write` | `ecr:PutImage`, `ecr:ReplicateImage` (immutable: with `ecr:ReplicateImageDelete`), `ecr:CreatePullThroughCacheRule` *i*, `ecr:UpdatePullThroughCacheRule` *i* | `ecr-public:PutImage` | `repositories.uploadArtifacts`, `tags.update` *i*, `tags.create` *i*, `repositories.update` *i* of a virtual or remote one |
| `read` | `ecr:GetDownloadUrlForLayer`, `ecr:PutReplicationConfiguration` *i* | everyone | `repositories.downloadArtifacts`, `repositories.exportArtifacts` *i*, `files.download` *i* |
| `delete` | `ecr:BatchDeleteImage`, `ecr:DeleteRepository`, `ecr:PutLifecyclePolicy` *i*, `ecr:ReplicateImageDelete` | `ecr-public:BatchDeleteImage`, `DeleteRepository` | `repositories.delete`, `repositories.deleteArtifacts`, `packages.delete`, `versions.delete`, `tags.delete` *i*, `repositories.update` *i* |
| `grant` | `ecr:SetRepositoryPolicy`, `ecr:PutRegistryPolicy` *i* | `ecr-public:SetRepositoryPolicy` | `repositories.setIamPolicy` |
| takes a Deny away | `ecr:DeleteRepositoryPolicy`, `ecr:DeleteRegistryPolicy` *i* | `ecr-public:DeleteRepositoryPolicy` | |

- Each other writing action of the three services has one reason in `data/no-row.tsv`.
- **A deny policy of Google cannot name the permissions to delete a tag, a version or a package, nor to change a tag** (its list on 2026-12-26), so no such policy covers `delete`, nor `write` by `tags.update`.
- `aws_ecr_repository_creation_template` is `not modeled:`. Its settings "are only applied during repository creation", so they change nothing that the state holds. It may give a repository that a cache makes later a policy that nobody sees here.

### What P51g still gets wrong

A false `met`, each with a note:

- **A source outside the state**: a bucket, an image of a pod, a registry, a Git host, an index of packages, a file system, a machine image. The note names it.
- **An attribute that is null** although something is set (a sensitive value, for example).
- **A bucket or a repository that the state gives without its name and its ARN**, whose grants P50 cannot match.
- **A policy of a repository or of a registry that the state does not hold.**
- **Two sets that share the halves of an immutable tag**: one may delete and the other push. The import does not join them, as with each second condition of P51c. The set that pushes has the note that names what it lacks.

A false `met` without a note:

- **An environment variable, a parameter or a file that only names a bucket or an image**, which the program then runs. The import cannot tell that from data.
- **A script that takes its code in another way**: an image by `docker compose`, `ctr` or `kubectl`, or a bucket by a variable with no `s3://` or `gs://` beside it.
- A bucket that is deleted and made again, and what DataSync and Storage Transfer Service copy, are read since [P51h](#implemented-p51h).
- **What deploys from outside**: CodePipeline into a function, CodeDeploy, Cloud Build triggers, Cloud Deploy. Whoever writes their source writes the compute at the next run.
- **`{{resolve:ssm:...}}`** in a template: whoever writes the parameter changes the stack at its next update.
- **What a program starts by an API**, as in P51f.

An `unmet` that is too wide:

- **A cluster runs every image of the state**, and each of its nodes too.
- **One mutable or unknown tag makes the repository mutable** for all that use it. So does one by which a replica of it is used.
- **A Deny of only some of the actions that write** covers nothing (P44).
- **A grant on another prefix of a bucket**, as above. Overwriting an object of Cloud Storage without `storage.objects.delete` is read as possible.
- **A replica whose own tags are immutable** still follows its source, with a note. A cache does not where the state holds its repository: immutability "will prevent Amazon ECR from updating images using the same tag".
- **A rule that replicates a bucket** counts for the whole bucket, whatever its filter, and for a chain of buckets, though S3 copies no replica again.
- **A lifecycle policy** counts whatever tags it selects.
- **A rule of a cache that is made or changed** writes each repository of its registry.
- **`repositories.delete` beside a push** on Artifact Registry, without the permission to make the repository again.
- **A caller of another account** needs no policy of the bucket where the state gives no account of it (P50).

### Notes and `drift` of the code

- The notes of P51b to P51e that named the code and the images as not read are gone. `drift` compares `codeFrom` on every kind of [the table](#where-the-code-of-a-component-is-named).
- **An assumed source may be left out by hand**: `override EksClusterMain { codeFrom: [] }` is no difference. One that the state proves has to stay. Another component of the state is a difference, and one that you wrote by hand, such as a repository of code, is none.
- **A model that an older import generated fails `drift` until it is generated again** where the state has a proven source, or a repository of images.

### Checked for P51g

Nothing was run against a cloud. Every attribute is in the schemas of the providers.

| Check | What it shows |
|---|---|
| `checks.py` | `c-pull-01` to `c-pull-03` flip, and the earlier ones still do |
| `code_from.py` | 64,000 random states (8,000 on each of the seeds 616, 4711, 90001, 271828, 1618, 8086, 1234567 and 424242; 220,058 checks), 459 forms of 71 places in each run, judged by a search over what was planted: no false `met` but for four readings, which are counted and need their note. In the 17,139 states that say all, every answer is exact but for the wider readings above. Its first lines list what it does not build |
| `terraform_code.rs` | The source bucket of a build whose role pushes to a repository gives the role of the service that runs an image of it by its tag, imported, on each cloud |
| `sources.py` | Each writing action of ECR, ECR Public and Artifact Registry has a row or one reason |
| `availability.py` | Repositories and `codeFrom` change no figure. The compute itself makes a cost `not decided`, as before |
| `mutants.py --code --field` | 121 conditions broken, 36 rows on repositories taken out, and 9 conditions of the field, one at a time: each is seen. The whole of `mutants.py`, 980 mistakes, ran before the review. Three conditions of P51f were seen by no check then, on its own version either: `group: what may carry one is no source`, `Google: a private range lets in no other` and `GKE: the nodes do not get to each other`. Each has a test now and is seen |
| The older checkers of P47 to P51f | The same counts as on the base, on the same seeds |
| The tracked models | 1,398 models on `check`, `verify`, `cost` and `compromise`: no verdict changes. Of the 30 tracked states 14 differ, and only in notes |

`code_from.py` found false `met`s in the first version: a log router's file that was null or that a run fills in, a Batch job whose properties the state leaves out, blocks that the state leaves out, a repository without its ARN, a cache or a replication whose settings are not known. Each is now read as reachable.

**A review by hand found four more false `met`s without a note**, of forms that `code_from.py` did not draw: a lifecycle policy that frees an immutable tag, a bucket into which another one is replicated, a bucket that a script names by a variable beside another one by its name, and an image that a script names by a variable. It draws them now, and fails on the version before the review.

## Implemented (P51h)

<!-- constrained-by ./data-policies.md#decision-3-the-aws-rows -->

Two false `met`s without a note were left after P51g, and the user chose on 2026-12-26 to close them before P52. Both put code into a bucket from which compute takes it ([`codeFrom`](#where-the-code-of-a-component-is-named)).

### A bucket whose name somebody takes

`s3:DeleteBucket` and `storage.buckets.delete` are a `write` of a bucket that holds code. "After a bucket is deleted, the name becomes available for reuse", and "another AWS account in the same partition can use the same bucket name for a new bucket" ([General purpose bucket naming rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html)). Cloud Storage says the same of its names ([Delete buckets](https://docs.cloud.google.com/storage/docs/deleting-buckets)). The next owner puts code behind the name, so nobody of the state needs the permission to create it. The rows are in `iam_actions.rs` and `iam_gcp.rs`, and `bucket_names.rs` says on which buckets they act.

- **Only a bucket that holds code**: one that a component names, or that DataSync or Storage Transfer Service copies into such a one. P50's reading of every other bucket stays: `s3:DeleteBucket` gives nothing, since `delete` already says that its data is lost. A bucket that only its own replication rule copies is none, since the rule goes with it.
- **The same caller has to empty it.** "All objects (including all object versions and delete markers) in the bucket must be deleted before the bucket itself can be deleted" ([DeleteBucket](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucket.html)). On S3 that takes one of `s3:DeleteObject`, `s3:DeleteObjectVersion` and `s3:PutLifecycleConfiguration`, on Google `storage.objects.delete` or `storage.buckets.update`. A caller that lacks it has a note.
- **Versions.** Where the state proves that versioning is on, `s3:DeleteObject` is not enough: "a simple `DELETE` cannot permanently delete an object" ([Deleting object versions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeletingObjectVersions.html)). It is again where a lifecycle rule removes the noncurrent versions.
- **A lifecycle rule of the state that deletes objects empties the bucket by itself**, whatever its filter. Then the deletion of the bucket is enough, and the bucket has a note.
- **A name of an account regional namespace** (`PREFIX-ACCOUNT-REGION-an`, or `bucket_namespace`) is not free: such buckets "can never be re-created by another account" ([Namespaces for general purpose buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html)).
- **A bucket of Cloud Storage with a dot in its name** is a domain name, and only who has proved to Google that the domain is theirs makes one. The state does not say who that is, so it is read as not free, with a note.

The pages of Google could not be opened in the session that wrote this. What they say was read through a search and is not quoted, and the row is an inference.

### What a service copies into a bucket

A bucket has in its `codeFrom` each bucket that is copied into it (`copies.rs`). Beside the replication of S3 these are:

| Resource | Source and destination | When it copies |
|---|---|---|
| `aws_datasync_task` | Its two locations: `aws_datasync_location_s3`, by a bucket or an access point, and `aws_datasync_location_object_storage`, whose host may be S3 or Cloud Storage | Always. Somebody may start it whatever its schedule |
| `google_storage_transfer_job` | `transfer_spec` or `replication_spec`: from Cloud Storage, S3, a store with the interface of S3, or a list of URLs, into Cloud Storage | Unless its `status` is `DISABLED` or `DELETED` |

- **A location, a bucket or a status that the state does not give** is read as each bucket that it may be, with a note, and an override of `codeFrom` narrows it. So is one that never overwrites (`NEVER`), since no page says that it leaves out a new object.
- **A source that is no bucket of the state** (NFS, Azure, another account) has a note.
- **Whoever may change the task or the job, or make another one with the same access, writes the destination too.** That is not read, and each destination has a note that says so.
- `drift` compares `codeFrom` on a bucket of Cloud Storage too. A model that an older import generated fails it where a job copies into one.

### What P51h still gets wrong

A false `met` without a note:

- **A task or a job that somebody makes where the state holds none**: `storagetransfer.jobs.create` acts through the service agent of the project, and `datasync:CreateTask` through the role of a location.
- **S3 Batch Operations**, which has no resource in the provider, and what else writes a bucket from a place that is no bucket: Transfer Family, a file gateway, FSx, AppFlow, Firehose.

A false `met` with a note: **two sets that share the halves**, one that empties the bucket and one that deletes it.

An `unmet` that is too wide:

- **A Deny of `s3:PutObject` alone no longer closes `write` on a bucket of code**, also to a caller that cannot delete it (P44: a Deny has to cover each action that gives the deed). The note names `s3:DeleteBucket`. Adding that to the Deny closes it, and it closes a real way, too: whoever may give itself the deletion later gets round a Deny without it.
- **The deletion of some objects** counts as emptying the bucket, and so does a lifecycle rule with a filter, a retention lock notwithstanding.
- **A bucket behind an access point** counts, though the access point has to go first.
- **A bucket that holds code itself and is replicated into another one** counts for both, though its rule goes with it: the model has one `write` for the bucket.

### Checked for P51h

Nothing was run against a cloud. Every attribute is in the schemas of the providers.

| Check | What it shows |
|---|---|
| `code_from.py` | 54,000 random states (6,000 on each of the seeds 616, 4711, 90001, 1618, 8086, 271828, 1234567, 424242 and 5; 185,332 checks) with versions, lifecycle rules, names of an account and copies by tasks and jobs: no false `met` but for the readings of P51g that need their note. The seed 271828 showed the last of the wider readings above. On the binary of P51g, 2,000 states give 242 failures, false `met`s among them |
| `terraform_code.rs` | Each condition above, and copies from one cloud to the other |
| 25 states by hand | Wildcards, `NotAction`, halves by a bucket policy, another account, the older blocks of a bucket, chains of copies: each as expected |
| `mutants.py` | 55 conditions of this stage broken, one at a time: each is seen, three of them only since each has a test |
| The older checkers of P47 to P51g | No failure that was not there on the base |
| The tracked models | 1,357 models on `check`, `verify` and `cost`: no output changes. Of the 30 tracked states two differ, by one `not modeled:` line each that is gone |

## Left out

- Metadata restrictions, permissions boundaries of a pod, network policies, and admission control inside a cluster.
- Cloud Run SSH, in preview since 2026-10-07. It needs Service Account User on the account, so `pass` covers the role. Its `write` on the service is not read.
- Service-linked roles.
- Windows and external ECS hosts beyond the reading of [Decision 3](#decision-3-what-each-one-runs-as).
- The kinds listed as notes in [Decision 2](#decision-2-which-kinds-are-in-scope).

## Open questions

1. Does Compute Engine check `actAs` when a template is written or set on a group ([Decision 12](#decision-12-managed-instance-groups-without-actas))? Only a live test answers.
2. Does `ecs:RunTask` with a task definition that has no role succeed without `iam:PassRole`? The pages imply it.
3. Do `codebuild:UpdateProject`, `glue:UpdateJob` and `states:UpdateStateMachine` check `iam:PassRole` when the role does not change? All three are read as `write`.
4. Should a hand-written member of a target group take the `runsAs` of the generated service, by a rule and not by a note?
5. The gaps of [Decision 4](#decision-4-the-rows) on instances and functions are not compute of P51. Should they be a stage of their own?
