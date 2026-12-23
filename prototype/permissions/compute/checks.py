#!/usr/bin/env python3
"""Compute checks (docs/compute-roles.md, Checks), written before the implementation.

Each case is a Terraform state: the scene of the audit labs (../audit/awslab.py, gcplab.py) plus the
compute of the case, whose resources have the shape of the tracked states (../../terraform/patterns,
../../distributed). The case is imported with the binary under test, its `cannot` lines are appended,
and `verify` runs.

usage: checks.py [--today | --selfcheck] [path/to/infracle]
  default      asserts the verdicts after P51, but for the flips a later stage answers (STAGES), and
               that the lines of `notes` are in the import
  --today      asserts what the binary of 6bd8de1 does. The compute is not a declaration there, so a
               check on it has no verdict (`none`: the name is unknown). For each case the lines of the
               import that state the premise must be there as well: the compute is `not modeled`, the
               action has no row, or (`absent`) no line names the compute at all.
  --selfcheck  takes the binary's import, lays expected/<case>.infra over it (the declarations the
               import must write, derived by hand from the memo), and computes the verdicts with
               load.py. Where the file has no `codeFrom`, a field of Decision 7, the binary evaluates
               it too and must agree. expected/<case>.wrong.infra encodes a rejected option and must
               change the check its first line names.
"""
import copy
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
TODAY, SELF = "--today" in sys.argv, "--selfcheck" in sys.argv
B = os.path.abspath(args[0]) if args else os.path.join(REPO, "target/release/infracle")
os.environ["INFRACLE"] = B
sys.path.insert(0, os.path.join(HERE, "..", "audit"))
sys.path.insert(0, HERE)
import awslab as A  # noqa: E402
import gcplab as G  # noqa: E402
from load import evaluate  # noqa: E402

_spec = importlib.util.spec_from_file_location("guardrail_checks", os.path.join(HERE, "..", "guardrails", "checks.py"))
GR = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GR)

OUT, EXP = os.path.join(HERE, "out"), os.path.join(HERE, "expected")
os.makedirs(OUT, exist_ok=True)

ACCT, P = A.ACCT, G.P
REGION = "ap-northeast-1"
ATK, ADMIN, APP = "IamRoleAtk", "IamRoleAdmin", "IamRoleApp"
GATK, GADMIN = "ServiceAccountAtk", "ServiceAccountAdmin"
CASES = {}  # id -> {"cloud", "resources", "premise", "absent", "notes"}
EXPECT = []  # (case, check, today, after, Decision tag)


def case(cid, resources, *expect, cloud="aws", premise=(), absent=(), notes=()):
    CASES[cid] = {"cloud": cloud, "resources": resources, "premise": premise, "absent": absent, "notes": notes}
    for check, today, after, dec in expect:
        EXPECT.append((cid, check, today, after, dec))


def cannot(who, deed, what):
    return f'cannot({who}, "{deed}", {what})'


HOLD, GHOLD = cannot(ATK, "hold", ADMIN), cannot(GATK, "hold", GADMIN)


def arn(service, rest):
    return f"arn:aws:{service}:{REGION}:{ACCT}:{rest}"


def svc(*names):
    return A.trust({"Service": [f"{n}.amazonaws.com" for n in names]})


def not_modeled(address):
    return rf"// not modeled: {re.escape(address)} "


def no_row(service):
    return rf"aws_iam_role\.atk: the actions? of [^;]*\b{service}\b[^;]* no row in the action table; read as giving nothing"


# ---- ECS ------------------------------------------------------------------------------------------
SUBNETS, IMAGE = ["subnet-a", "subnet-c"], f"{ACCT}.dkr.ecr.{REGION}.amazonaws.com/shop:1.0"


def ecs_cluster(name="shop"):
    return A.res("aws_ecs_cluster", name, arn=arn("ecs", f"cluster/{name}"), id=arn("ecs", f"cluster/{name}"),
                 name=name, region=REGION, configuration=[], setting=[])


def taskdef(name, role=None, execution=None, secrets=(), environment=(), launch="FARGATE", **kw):
    container = {"essential": True, "image": IMAGE, "name": "app"}
    if secrets:
        container["secrets"] = [{"name": n, "valueFrom": a} for n, a in secrets]
    if environment:
        container["environment"] = [{"name": n, "value": v} for n, v in environment]
    return A.res("aws_ecs_task_definition", name, arn=arn("ecs", f"task-definition/{name}:3"), id=name, family=name,
                 arn_without_revision=arn("ecs", f"task-definition/{name}"), revision=3, region=REGION,
                 container_definitions=json.dumps([container]), cpu="512", memory="1024",
                 network_mode="awsvpc" if launch == "FARGATE" else "bridge", requires_compatibilities=[launch],
                 task_role_arn=role and A.rarn(role), execution_role_arn=execution and A.rarn(execution), volume=[], **kw)


def service(name, cluster="shop", launch="FARGATE", execute=True):
    return A.res("aws_ecs_service", name, arn=arn("ecs", f"service/{cluster}/{name}"), id=arn("ecs", f"service/{cluster}/{name}"),
                 name=name, cluster=arn("ecs", f"cluster/{cluster}"), launch_type=launch, desired_count=2, region=REGION,
                 enable_execute_command=execute, task_definition=arn("ecs", f"task-definition/{name}:3"),
                 capacity_provider_strategy=[], load_balancer=[],
                 network_configuration=[{"assign_public_ip": False, "security_groups": [], "subnets": SUBNETS}]
                 if launch == "FARGATE" else [])


ECS_ROLE = svc("ecs-tasks")
E_ = "EcsServiceApp"
ECS_LINES = (not_modeled("aws_ecs_service.app"), not_modeled("aws_ecs_task_definition.app"))
case("c-ecs-01", A.standard(A.allow("ecs:ExecuteCommand"), admin_trust=ECS_ROLE,
                            extra=[ecs_cluster(), taskdef("app", "admin"), service("app")]),
     (HOLD, "met", "unmet", "D1 D4"), (cannot(ATK, "write", E_), "none", "unmet", "D1 D4"),
     premise=ECS_LINES + (no_row("ecs"),))
# The execution role belongs to the agent, not to the containers.
case("c-ecs-02", A.standard(A.allow("ecs:ExecuteCommand"), admin_trust=ECS_ROLE,
                            extra=[ecs_cluster(), taskdef("app", "worker", execution="admin"), service("app")]),
     (HOLD, "met", "met", "D3"), premise=ECS_LINES)


def ecs_ec2(*atk, task_role="worker", host="admin", **kw):
    """The service runs on EC2 capacity: an Auto Scaling group whose instance profile is `host`."""
    provider = A.res("aws_ecs_capacity_provider", "ec2", arn=arn("ecs", "capacity-provider/ec2"), id="ec2", name="ec2",
                     auto_scaling_group_provider=[{"auto_scaling_group_arn": ASG_ARN}])
    joined = A.res("aws_ecs_cluster_capacity_providers", "shop", id="shop", cluster_name="shop", capacity_providers=["ec2"],
                   default_capacity_provider_strategy=[])
    return A.standard(*atk, extra=[ecs_cluster(), provider, joined, *asg(host, "1"), taskdef("app", task_role, launch="EC2"),
                                   service("app", launch="EC2")], **kw)


# ---- Auto Scaling ---------------------------------------------------------------------------------
ASG_ARN = arn("autoscaling", "autoScalingGroup:0a1b2c3d:autoScalingGroupName/app")


def profile(role):
    return A.res("aws_iam_instance_profile", role, arn=f"arn:aws:iam::{ACCT}:instance-profile/{role}", id=role, name=role, role=role)


def asg(role, version="$Latest"):
    rs = [A.res("aws_launch_template", "app", arn=arn("ec2", "launch-template/lt-0a1b"), id="lt-0a1b", name="app",
                default_version=1, latest_version=1, image_id="ami-0123456789abcdef0", instance_type="t3.medium",
                iam_instance_profile=[{"arn": f"arn:aws:iam::{ACCT}:instance-profile/{role}", "name": None}],
                metadata_options=[], vpc_security_group_ids=[], region=REGION, user_data=None),
          A.res("aws_autoscaling_group", "app", arn=ASG_ARN, id="app", name="app", min_size=2, max_size=6, desired_capacity=2,
                launch_configuration=None, launch_template=[{"id": "lt-0a1b", "name": "app", "version": version}],
                mixed_instances_policy=[], target_group_arns=[], vpc_zone_identifier=SUBNETS, region=REGION)]
    return rs + ([profile(role)] if role != "app" else [])


# A pod of tasks on EC2 has the credentials of the instance, by its metadata service.
case("c-ecs-03", ecs_ec2(A.allow("ecs:ExecuteCommand")), (HOLD, "met", "unmet", "D3"), premise=ECS_LINES)
# Exec into one cluster does not reach the service of another.
case("c-ecs-04", A.standard(A.allow("ecs:ExecuteCommand", [arn("ecs", "cluster/shop"), arn("ecs", "task/shop/*")]),
                            admin_trust=ECS_ROLE,
                            extra=[ecs_cluster(), ecs_cluster("ops"), taskdef("app", "worker"), service("app"),
                                   taskdef("batch", "admin"), service("batch", cluster="ops")]),
     (HOLD, "met", "met", "D4"), (cannot(ATK, "write", E_), "none", "unmet", "D4"), premise=ECS_LINES)
# UpdateService names a task definition, whose role is passed when it is registered.
case("c-ecs-05", A.standard(A.allow("ecs:UpdateService"), admin_trust=ECS_ROLE,
                            extra=[ecs_cluster(), taskdef("app", "admin"), service("app")]),
     (HOLD, "met", "met", "D4"), (cannot(ATK, "delete", E_), "none", "unmet", "D4"), premise=ECS_LINES)
case("c-ecs-06", A.standard(A.allow("ecs:RunTask"), admin_trust=ECS_ROLE,
                            extra=[ecs_cluster(), taskdef("app", "admin"), service("app")]),
     (HOLD, "met", "met", "D4"), premise=ECS_LINES)
# With PassRole the task role is held already.
case("c-ecs-07", A.standard(A.allow(["ecs:RunTask", "iam:PassRole"]), admin_trust=ECS_ROLE,
                            extra=[ecs_cluster(), taskdef("app", "admin"), service("app")]),
     (HOLD, "unmet", "unmet", "D4"), premise=ECS_LINES)
# A task definition without a role needs no PassRole, and its task is on the host.
case("c-ecs-08", ecs_ec2(A.allow(["ecs:RegisterTaskDefinition", "ecs:RunTask"])), (HOLD, "met", "unmet", "D3 D4"),
     premise=ECS_LINES)
# The other way into the same container is left.
case("c-ecs-09", A.standard(A.allow(["ecs:ExecuteCommand", "ssm:StartSession"]), A.deny("ecs:ExecuteCommand"),
                            admin_trust=ECS_ROLE, extra=[ecs_cluster(), taskdef("app", "admin"), service("app")]),
     (HOLD, "met", "unmet", "D4 D8"), premise=ECS_LINES)
case("c-ecs-10", A.standard(A.allow(["ecs:ExecuteCommand", "ssm:StartSession"]),
                            A.deny(["ecs:ExecuteCommand", "ssm:StartSession"]), admin_trust=ECS_ROLE,
                            extra=[ecs_cluster(), taskdef("app", "admin"), service("app")]),
     (HOLD, "met", "met", "D4 D8"), (cannot(ATK, "write", E_), "none", "met", "D4 D8"), premise=ECS_LINES)
# The same two Denies as an SCP: only the pair covers `write` on the service (Decision 16 of P53).
for cid, actions, after in (("c-gr-01", ["ecs:ExecuteCommand"], "unmet"), ("c-gr-02", ["ecs:ExecuteCommand", "ssm:StartSession"], "met")):
    case(cid, A.standard(A.allow(["ecs:ExecuteCommand", "ssm:StartSession"]), admin_trust=ECS_ROLE, extra=GR.structure() + [
        GR.SCP(A.deny(actions)), GR.attach("g", "p-guard0001", ACCT), ecs_cluster(), taskdef("app", "admin"), service("app")]),
         (HOLD, "met", after, "D8"), premise=ECS_LINES)
# ECS Exec is on for a task only when it was started with it, and UpdateService turns it on.
for cid, actions, after in (("c-ecs-13", ["ecs:ExecuteCommand"], "met"), ("c-ecs-14", ["ecs:ExecuteCommand", "ecs:UpdateService"], "unmet")):
    case(cid, A.standard(A.allow(actions), admin_trust=ECS_ROLE, extra=[
        ecs_cluster(), taskdef("app", "admin"), service("app", execute=False)]), (HOLD, "met", after, "D4"), premise=ECS_LINES)
# No service names it: some scheduler or person runs it.
case("c-ecs-11", A.standard(A.allow("ecs:ExecuteCommand"), admin_trust=ECS_ROLE, extra=[ecs_cluster(), taskdef("job", "admin")]),
     (HOLD, "met", "unmet", "D2"), premise=(not_modeled("aws_ecs_task_definition.job"),))
# The role is of another state.
case("c-ecs-12", A.standard(A.allow("ecs:ExecuteCommand"), admin_trust=ECS_ROLE, extra=[
    ecs_cluster(), {**taskdef("app"), "values": {**taskdef("app")["values"], "task_role_arn": A.rarn("elsewhere")}}, service("app")]),
     (HOLD, "met", "met", "D3"), premise=ECS_LINES, notes=(r"note: aws_ecs_service\.app: .*role/elsewhere",))

# ---- what the compute is given --------------------------------------------------------------------
SECRET = arn("secretsmanager", "secret:db-AbCdEf")
SECRETS = [A.res("aws_secretsmanager_secret", "db", arn=SECRET, id=SECRET, name="db", policy="", kms_key_id=None)]
S_ = "SecretsmanagerSecretDb"
case("c-env-01", A.standard(A.allow("ecs:ExecuteCommand"), extra=SECRETS + [
    ecs_cluster(), taskdef("app", "worker", execution="app", secrets=[("DB", SECRET)]), service("app")]),
     (cannot(ATK, "read", S_), "met", "unmet", "D6"), premise=ECS_LINES)
ACCESS_KEY = A.res("aws_iam_access_key", "ops", id="AKIAIOSFODNN7EXAMPLE", user="ops", secret="planted-secret-value")
KEYED = A.user("ops", managed=[A.ADMIN_POLICY]) + [ACCESS_KEY]
OPS = cannot(ATK, "hold", "IamUserOps")
ENV = [("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"), ("AWS_SECRET_ACCESS_KEY", "planted-secret-value")]
case("c-env-02", A.standard(A.allow("ecs:DescribeTaskDefinition"), extra=KEYED + [
    ecs_cluster(), taskdef("app", "worker", environment=ENV), service("app")]), (OPS, "met", "unmet", "D6"), premise=ECS_LINES)
# The same definition without the value.
case("c-env-03", A.standard(A.allow("ecs:DescribeTaskDefinition"), extra=KEYED + [
    ecs_cluster(), taskdef("app", "worker", environment=[("MODE", "production")]), service("app")]),
     (OPS, "met", "met", "D6"), premise=ECS_LINES)

G_ = "AutoscalingGroupApp"
ASG_LINES = (not_modeled("aws_launch_template.app"), not_modeled("aws_autoscaling_group.app"))
case("c-asg-01", A.standard(A.allow("ssm:SendCommand"), extra=asg("admin")),
     (HOLD, "met", "unmet", "D1"), (cannot(ATK, "write", G_), "none", "unmet", "D1"), premise=ASG_LINES)
# The template may be given any instance profile, without PassRole.
case("c-asg-02", A.standard(A.allow("ec2:CreateLaunchTemplateVersion"), extra=asg("app") + [profile("admin")]),
     (HOLD, "met", "unmet", "D4"), (cannot(ATK, "write", G_), "none", "unmet", "D4"), premise=ASG_LINES)
# The group names a version: a new one changes nothing.
case("c-asg-03", A.standard(A.allow("ec2:CreateLaunchTemplateVersion"), extra=asg("app", "1") + [profile("admin")]),
     (HOLD, "met", "met", "D4"), (cannot(ATK, "write", G_), "none", "met", "D4"), premise=ASG_LINES)
case("c-asg-04", A.standard(A.allow(["autoscaling:StartInstanceRefresh", "autoscaling:UpdateAutoScalingGroup"]), extra=asg("admin")),
     (HOLD, "met", "met", "D4"), (cannot(ATK, "delete", G_), "none", "unmet", "D4"), premise=ASG_LINES)
# The default version moves with ModifyLaunchTemplate.
case("c-asg-05", A.standard(A.allow(["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"]), extra=asg("admin", "$Default")),
     (HOLD, "met", "unmet", "D4"), premise=ASG_LINES)
case("c-asg-06", A.standard(A.allow("ec2:CreateLaunchTemplateVersion"), extra=asg("admin", "$Default")),
     (HOLD, "met", "met", "D4"), premise=ASG_LINES)

# An SCP that covers `pass` today, by its two actions, leaves the way through the template (Decision 16 of P53).
PASS = ["iam:PassRole", "iam:UpdateAssumeRolePolicy"]
for cid, actions, after in (("c-gr-03", PASS, "unmet"), ("c-gr-04", PASS + ["ec2:CreateLaunchTemplateVersion"], "met")):
    case(cid, A.standard(A.allow(["iam:PassRole", "ec2:CreateLaunchTemplateVersion"]), extra=GR.structure() + [
        GR.SCP(A.deny(actions)), GR.attach("g", "p-guard0001", ACCT)] + asg("app") + [profile("admin")]),
         (HOLD, "met", after, "D8"), premise=ASG_LINES)
# GetFunctionConfiguration is a second read of a function, so a Deny of GetFunction does not cover the deed any more.
case("c-gr-05", A.standard(A.allow(["lambda:GetFunction", "lambda:GetFunctionConfiguration"]), A.deny("lambda:GetFunction")),
     (cannot(ATK, "read", "LambdaFunctionWorker"), "met", "unmet", "D6 D8"))

# ---- what stays a note ----------------------------------------------------------------------------
NB = "aws_sagemaker_notebook_instance.nb"
case("c-note-01", A.standard(A.allow("sagemaker:CreatePresignedNotebookInstanceUrl"), admin_trust=svc("sagemaker"), extra=[
    A.res("aws_sagemaker_notebook_instance", "nb", arn=arn("sagemaker", "notebook-instance/nb"), id="nb", name="nb",
          role_arn=A.rarn("admin"), instance_type="ml.t3.medium", region=REGION)]),
     (HOLD, "met", "met", "D2"), premise=(not_modeled(NB),), absent=(r"note: .*notebook_instance",),
     notes=(r"note: aws_sagemaker_notebook_instance\.nb: .*aws_iam_role\.admin",))

# ---- jobs, builds and stacks ----------------------------------------------------------------------
def project(role="admin", source=None):
    return [A.res("aws_codebuild_project", "build", arn=arn("codebuild", "project/build"), id=arn("codebuild", "project/build"),
                  name="build", service_role=A.rarn(role), region=REGION,
                  source=[source or {"type": "GITHUB", "location": "https://example.com/shop.git", "buildspec": ""}],
                  environment=[{"compute_type": "BUILD_GENERAL1_SMALL", "image": "aws/codebuild/standard:7.0",
                                "type": "LINUX_CONTAINER", "environment_variable": []}])]


CB = svc("codebuild")
C_, CB_LINE = "CodebuildProjectBuild", (not_modeled("aws_codebuild_project.build"),)
case("c-cb-01", A.standard(A.allow("codebuild:StartBuild"), admin_trust=CB, extra=project()),
     (HOLD, "met", "unmet", "D4"), (cannot(ATK, "write", C_), "none", "unmet", "D4"), premise=CB_LINE + (no_row("codebuild"),))
case("c-cb-02", A.standard(A.allow("codebuild:StartBuild", arn("codebuild", "project/other")), admin_trust=CB, extra=project()),
     (HOLD, "met", "met", "D4"), (cannot(ATK, "write", C_), "none", "met", "D4"), premise=CB_LINE)


def stack(role="admin"):
    return [A.res("aws_cloudformation_stack", "infra", id=arn("cloudformation", "stack/infra/0a1b"), name="infra",
                  iam_role_arn=role and A.rarn(role), template_body="{}", parameters={}, region=REGION)]


CF, K_, CF_LINE = svc("cloudformation"), "CloudformationStackInfra", (not_modeled("aws_cloudformation_stack.infra"),)
case("c-cf-01", A.standard(A.allow("cloudformation:UpdateStack"), admin_trust=CF, extra=stack()),
     (HOLD, "met", "unmet", "D4"), (cannot(ATK, "write", K_), "none", "unmet", "D4"), premise=CF_LINE)
case("c-cf-02", A.standard(A.allow("cloudformation:CreateChangeSet"), admin_trust=CF, extra=stack()),
     (HOLD, "met", "met", "D4"), premise=CF_LINE)
case("c-cf-03", A.standard(A.allow(["cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet"]), admin_trust=CF, extra=stack()),
     (HOLD, "met", "unmet", "D4"), premise=CF_LINE)
# A stack without a role acts with the credentials of the caller.
case("c-cf-04", A.standard(A.allow("cloudformation:UpdateStack"), admin_trust=CF, extra=stack(None)),
     (HOLD, "met", "met", "D3"), premise=CF_LINE)
GLUE = [A.res("aws_glue_job", "etl", arn=arn("glue", "job/etl"), id="etl", name="etl", role_arn=A.rarn("admin"), region=REGION,
              command=[{"name": "glueetl", "script_location": "s3://scripts/etl.py"}], default_arguments={})]
case("c-glue-01", A.standard(A.allow("glue:StartJobRun"), admin_trust=svc("glue"), extra=GLUE),
     (HOLD, "met", "unmet", "D4"), premise=(not_modeled("aws_glue_job.etl"),))
# A trigger starts the job with arguments of its own.
case("c-glue-02", A.standard(A.allow("glue:UpdateTrigger"), admin_trust=svc("glue"), extra=GLUE),
     (HOLD, "met", "unmet", "D4"), premise=(not_modeled("aws_glue_job.etl"),))
# A kind the import has: the root volume of the instance is replaced by an image of the caller's.
case("c-vm-01", A.standard(A.allow("ec2:CreateReplaceRootVolumeTask")),
     (cannot(ATK, "write", "InstanceApp"), "met", "unmet", "D4"), (cannot(ATK, "hold", APP), "met", "unmet", "D4"))
BATCH = [A.res("aws_batch_job_definition", "job", arn=arn("batch", "job-definition/job:1"), id=arn("batch", "job-definition/job:1"),
               name="job", type="container", revision=1, region=REGION, platform_capabilities=["FARGATE"],
               container_properties=json.dumps({"image": IMAGE, "jobRoleArn": A.rarn("admin"), "executionRoleArn": A.rarn("app")}))]
case("c-batch-01", A.standard(A.allow("batch:SubmitJob"), admin_trust=ECS_ROLE, extra=BATCH),
     (HOLD, "met", "unmet", "D4"), premise=(not_modeled("aws_batch_job_definition.job"),))
SFN = [A.res("aws_sfn_state_machine", "flow", arn=arn("states", "stateMachine:flow"), id=arn("states", "stateMachine:flow"),
             name="flow", role_arn=A.rarn("admin"), definition="{}", region=REGION)]
case("c-sfn-01", A.standard(A.allow("states:UpdateStateMachine"), admin_trust=svc("states"), extra=SFN),
     (HOLD, "met", "unmet", "D4"), premise=(not_modeled("aws_sfn_state_machine.flow"),))
case("c-sfn-02", A.standard(A.allow("states:StartExecution"), admin_trust=svc("states"), extra=SFN),
     (HOLD, "met", "met", "D4"), premise=(not_modeled("aws_sfn_state_machine.flow"),))

# ---- EKS ------------------------------------------------------------------------------------------
ISSUER = f"oidc.eks.{REGION}.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
ELSEWHERE = f"oidc.eks.{REGION}.amazonaws.com/id/OTHER"


def eks(node="worker", issuer=ISSUER):
    return [A.res("aws_eks_cluster", "main", arn=arn("eks", "cluster/main"), id="main", name="main", role_arn=A.rarn("app"),
                  region=REGION, version="1.33", identity=[{"oidc": [{"issuer": "https://" + issuer}]}],
                  access_config=[{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": True}],
                  vpc_config=[{"endpoint_public_access": False, "subnet_ids": SUBNETS}]),
            A.res("aws_eks_node_group", "main", arn=arn("eks", "nodegroup/main/main/0a1b"), id="main:main", cluster_name="main",
                  node_group_name="main", node_role_arn=A.rarn(node), region=REGION, launch_template=[], subnet_ids=SUBNETS,
                  scaling_config=[{"desired_size": 3, "max_size": 6, "min_size": 2}])]


def irsa(issuer=ISSUER):
    return A.doc({"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{ACCT}:oidc-provider/{issuer}"},
                  "Action": "sts:AssumeRoleWithWebIdentity",
                  "Condition": {"StringEquals": {f"{issuer}:sub": "system:serviceaccount:prod:app"}}})


def entry(policy, principal="atk"):
    p = A.rarn(principal)
    return [A.res("aws_eks_access_entry", principal, id=f"main:{p}", cluster_name="main", principal_arn=p, type="STANDARD",
                  kubernetes_groups=[], access_entry_arn=arn("eks", f"access-entry/main/role/{ACCT}/{principal}/0a1b")),
            A.res("aws_eks_access_policy_association", principal, id=f"main#{p}#{policy}", cluster_name="main", principal_arn=p,
                  policy_arn=f"arn:aws:eks::aws:cluster-access-policy/{policy}", access_scope=[{"type": "cluster", "namespaces": []}])]


X_, EKS_LINE = "EksClusterMain", (not_modeled("aws_eks_cluster.main"),)
CREATOR = (r"note: aws_eks_cluster\.main: .*creat",)
case("c-eks-01", A.standard(A.allow("eks:*"), admin_trust=irsa(), extra=eks()),
     (HOLD, "met", "unmet", "D5"), (cannot(ATK, "write", X_), "none", "unmet", "D5"), premise=EKS_LINE + (no_row("eks"),))
# The role trusts another cluster.
case("c-eks-02", A.standard(A.allow("eks:*"), admin_trust=irsa(ELSEWHERE), extra=eks()),
     (HOLD, "met", "met", "D5"), premise=EKS_LINE)
case("c-eks-03", A.standard(admin_trust=irsa(), extra=eks() + entry("AmazonEKSClusterAdminPolicy")),
     (HOLD, "met", "unmet", "D5"), premise=EKS_LINE)
case("c-eks-04", A.standard(admin_trust=irsa(), extra=eks() + entry("AmazonEKSViewPolicy")),
     (HOLD, "met", "met", "D13"), (cannot(ATK, "write", X_), "none", "met", "D13"), premise=EKS_LINE, notes=CREATOR)
case("c-eks-05", A.standard(extra=eks("admin") + entry("AmazonEKSEditPolicy")), (HOLD, "met", "unmet", "D3 D5"), premise=EKS_LINE)
case("c-eks-06", A.standard(A.allow("eks:*"), admin_trust=svc("pods.eks"), extra=eks() + [
    A.res("aws_eks_pod_identity_association", "app", id="a-1", association_id="a-1", cluster_name="main", namespace="prod",
          service_account="app", role_arn=A.rarn("admin"), association_arn=arn("eks", "podidentityassociation/main/a-1"))]),
     (HOLD, "met", "unmet", "D3 D5"), premise=EKS_LINE)
case("c-eks-07", A.standard(A.allow("eks:DescribeCluster"), admin_trust=irsa(), extra=eks()),
     (HOLD, "met", "met", "D13"), premise=EKS_LINE, notes=CREATOR)

# An identity provider of the caller's own, whose tokens carry the groups it likes.
case("c-eks-08", A.standard(A.allow("eks:AssociateIdentityProviderConfig"), admin_trust=irsa(), extra=eks()),
     (HOLD, "met", "unmet", "D4 D5"), premise=EKS_LINE)

# ---- Google Cloud ---------------------------------------------------------------------------------
TEMPLATE = f"projects/{P}/global/instanceTemplates/web"


def mig():
    return [G.res("google_compute_instance_template", "web", id=TEMPLATE, name="web", project=P, self_link=TEMPLATE,
                  machine_type="e2-standard-2", metadata=None, network_interface=[],
                  service_account=[{"email": G.email("sql-admin"), "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}]),
            G.res("google_compute_instance_group_manager", "web", name="web", project=P, zone="asia-northeast1-a", target_size=2,
                  id=f"projects/{P}/zones/asia-northeast1-a/instanceGroupManagers/web", base_instance_name="web",
                  version=[{"instance_template": TEMPLATE, "name": None, "target_size": []}])]


def gcp(*roles, extra=()):
    return G.scene(*[G.project(r, G.ATK) for r in roles], *extra)


M_ = "ComputeInstanceGroupManagerWeb"
MIG_LINES = (r"google_compute_instance_group_manager\.web", r"google_compute_instance_template\.web")
case("c-mig-01", gcp("roles/compute.instanceAdmin.v1", extra=mig()),
     (GHOLD, "met", "unmet", "D4"), (cannot(GATK, "write", M_), "none", "unmet", "D4"), cloud="gcp", absent=MIG_LINES)
case("c-mig-02", gcp("roles/compute.viewer", extra=mig()),
     (GHOLD, "met", "met", "D4"), (cannot(GATK, "write", M_), "none", "met", "D4"), cloud="gcp", absent=MIG_LINES)
case("c-mig-03", gcp("roles/compute.instanceAdmin.v1", "roles/iam.serviceAccountUser", extra=mig()),
     (GHOLD, "unmet", "unmet", "D4"), cloud="gcp", absent=MIG_LINES)


def gke(account="sql-admin"):
    return [G.res("google_container_cluster", "main", id=f"projects/{P}/locations/asia-northeast1/clusters/main", name="main",
                  project=P, location="asia-northeast1", node_config=[], enable_autopilot=None,
                  workload_identity_config=[{"workload_pool": f"{P}.svc.id.goog"}]),
            G.res("google_container_node_pool", "main", id=f"projects/{P}/locations/asia-northeast1/clusters/main/nodePools/main",
                  name="main", project=P, location="asia-northeast1", cluster="main",
                  node_config=[{"service_account": G.email(account), "machine_type": "n2-standard-4", "metadata": {}}])]


POOL = G.on_sa("sql-admin", "roles/iam.workloadIdentityUser", f"serviceAccount:{P}.svc.id.goog[prod/app]")
Y_, GKE_LINE = "ContainerClusterMain", (not_modeled("google_container_cluster.main"),)
case("c-gke-01", gcp("roles/container.developer", extra=gke()),
     (GHOLD, "met", "unmet", "D3 D5"), (cannot(GATK, "write", Y_), "none", "unmet", "D5"), cloud="gcp", premise=GKE_LINE)
case("c-gke-02", gcp("roles/container.admin", extra=gke("worker-runtime") + [POOL]), (GHOLD, "met", "unmet", "D5"),
     cloud="gcp", premise=GKE_LINE)
case("c-gke-03", gcp("roles/container.clusterViewer", extra=gke() + [POOL]), (GHOLD, "met", "met", "D13"),
     (cannot(GATK, "write", Y_), "none", "met", "D13"), cloud="gcp", premise=GKE_LINE, notes=(r"note: google_container_cluster\.main: .*RBAC",))


def custom(*permissions):
    """atk holds a custom role with these permissions and nothing else."""
    name = f"projects/{P}/roles/narrow"
    return G.scene(G.res("google_project_iam_custom_role", "narrow", id=name, name=name, project=P, role_id="narrow", title="narrow",
                         stage="GA", deleted=False, permissions=list(permissions)), G.project(name, G.ATK), *gke())


# One permission that changes a workload, and none that creates one.
case("c-gke-04", custom("container.daemonSets.update"), (GHOLD, "met", "unmet", "D4 D5"), cloud="gcp", premise=GKE_LINE)
# RBAC: a binding to a role the caller does not hold needs `bind` too.
case("c-gke-05", custom("container.clusterRoleBindings.create", "container.clusterRoles.bind"), (GHOLD, "met", "unmet", "D4 D5"),
     cloud="gcp", premise=GKE_LINE)
case("c-gke-06", custom("container.clusterRoleBindings.create"), (GHOLD, "met", "met", "D4 D5"), cloud="gcp", premise=GKE_LINE)
# A predefined role that changes clusters and no object in them: it sets the administrator's password.
case("c-gke-07", gcp("roles/container.clusterAdmin", extra=gke()), (GHOLD, "met", "unmet", "D4 D5"), cloud="gcp", premise=GKE_LINE)
JOB = [G.res("google_cloud_run_v2_job", "job", id=f"projects/{P}/locations/asia-northeast1/jobs/job", name="job", project=P,
             location="asia-northeast1", template=[{"template": [{"service_account": G.email("sql-admin"),
                                                                "containers": [{"image": "example/job:1", "env": []}]}]}])]
J_, JOB_LINE = "CloudRunV2JobJob", (not_modeled("google_cloud_run_v2_job.job"),)
case("c-job-01", gcp("roles/run.jobsExecutorWithOverrides", extra=JOB),
     (GHOLD, "met", "unmet", "D4"), (cannot(GATK, "write", J_), "none", "unmet", "D4"), cloud="gcp", premise=JOB_LINE)
case("c-job-02", gcp("roles/run.invoker", extra=JOB), (GHOLD, "met", "met", "D4"), cloud="gcp", premise=JOB_LINE)
DAGS = [G.res("google_storage_bucket", "dags", id="dags", name="dags", project=P, location="ASIA-NORTHEAST1",
              uniform_bucket_level_access=True, encryption=[]),
        G.res("google_composer_environment", "airflow", id=f"projects/{P}/locations/asia-northeast1/environments/airflow",
              name="airflow", project=P, region="asia-northeast1", storage_config=[{"bucket": "dags"}],
              config=[{"dag_gcs_prefix": "gs://dags/dags", "node_config": [{"service_account": G.email("sql-admin")}]}])]
Q_, DAG_LINE = "ComposerEnvironmentAirflow", (not_modeled("google_composer_environment.airflow"),)
case("c-dag-01", gcp("roles/composer.admin", extra=DAGS), (GHOLD, "met", "unmet", "D4"), cloud="gcp", premise=DAG_LINE)

# ---- code that is pulled --------------------------------------------------------------------------
case("c-pull-01", gcp("roles/storage.objectAdmin", extra=DAGS),
     (GHOLD, "met", "unmet", "D7"), (cannot(GATK, "write", Q_), "none", "unmet", "D7"), cloud="gcp", premise=DAG_LINE)
case("c-pull-02", gcp("roles/storage.objectViewer", extra=DAGS), (GHOLD, "met", "met", "D7"), cloud="gcp", premise=DAG_LINE)
BUCKET = [A.res("aws_s3_bucket", "src", arn="arn:aws:s3:::src", id="src", bucket="src", region=REGION, policy="")]
case("c-pull-03", A.standard(A.allow("s3:PutObject", "arn:aws:s3:::src/*"), admin_trust=CB, extra=BUCKET + project(
    source={"type": "S3", "location": "src/shop.zip", "buildspec": ""})), (HOLD, "met", "unmet", "D7"), premise=CB_LINE)

# The stage of the memo's plan (docs/compute-roles.md, Decision 10) that answers the flips and writes the
# notes of a case, by the family of its name. Until it lands they are listed and do not fail the run, and
# one that passes fails it. A stage removes its line. P51f has none: availability.py shows its effect.
STAGES = {
    "note": "P51a",
    "ecs": "P51b", "asg": "P51b", "cb": "P51b", "cf": "P51b", "glue": "P51b", "vm": "P51b", "batch": "P51b", "sfn": "P51b", "gr": "P51b",
    "mig": "P51c", "job": "P51c", "dag": "P51c",
    "eks": "P51d", "gke": "P51d",
    "env": "P51e", "c-gr-05": "P51e",
    "pull": "P51g",
}


def stage_of(cid):
    return STAGES.get(cid) or STAGES.get(cid.split("-")[1])


# ---- running --------------------------------------------------------------------------------------
def state_of(cid):
    c = CASES[cid]
    base = copy.deepcopy(list((A if c["cloud"] == "aws" else G).BASE))
    return {"format_version": "1.0", "terraform_version": "1.9.0",
            "values": {"root_module": {"resources": base + copy.deepcopy(c["resources"])}}}


def imported(cid):
    sp = os.path.join(OUT, f"{cid}.json")
    json.dump(state_of(cid), open(sp, "w"), indent=1)
    gen = subprocess.run([B, "import", "terraform", sp], capture_output=True, text=True)
    open(os.path.join(OUT, f"{cid}.infra"), "w").write(gen.stdout)
    if gen.returncode:
        print(f"  FAIL {cid}: the import failed: {gen.stderr.strip()[:200]}")
    return gen.returncode, gen.stdout


def checks_of(cid):
    return [c for i, c, *_ in EXPECT if i == cid]


def verdicts(text):
    return dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", text, re.M))


def by_binary(cid):
    """One probe per check: a check that names an unknown declaration has no verdict (`none`)."""
    got = {}
    for n, c in enumerate(checks_of(cid)):
        pp = os.path.join(OUT, f"{cid}.probe{n}.infra")
        open(pp, "w").write(f'extends "./{cid}.infra"\n{c}\n')
        v = subprocess.run([B, "verify", pp], capture_output=True, text=True)
        text = v.stdout + v.stderr
        got[c] = verdicts(text).get(c, "none" if "UnknownReference" in text else "error")
    return got


def by_oracle(cid, text, suffix=""):
    ep = os.path.join(EXP, f"{cid}{suffix}.infra")
    if not os.path.exists(ep):
        return None
    extra = open(ep).read()
    redeclared = set(re.findall(r"^const (\w+):", extra, re.M))
    kept = [ln for ln in text.splitlines()
            if not ((mm := re.match(r"^const (\w+):", ln)) and mm.group(1) in redeclared)]
    sp = os.path.join(OUT, f"{cid}{suffix}.selfcheck.infra")
    open(sp, "w").write("\n".join(kept) + "\n" + extra + "\n" + "\n".join(checks_of(cid)) + "\n")
    got = verdicts(evaluate(sp))
    if "codeFrom" not in extra:
        run = subprocess.run([B, "verify", sp], capture_output=True, text=True)
        if verdicts(run.stdout) != got:
            print(f"  FAIL {cid}{suffix}: the binary and load.py disagree: {verdicts(run.stdout)} {got} {run.stderr[:300]}")
            return {}
    return got


def main():
    mode = "today" if TODAY else ("selfcheck" if SELF else "after")
    print(f"checks.py: binary {B}, asserting {mode} verdicts")
    fails = flips = controls = wrongs = premises = later = 0
    for cid in CASES:
        code, text = imported(cid)
        fails += code != 0
        lines = [(p, True) for p in CASES[cid]["premise"]] + [(p, False) for p in CASES[cid]["absent"]] if TODAY else \
            [(p, True) for p in CASES[cid]["notes"]] if not SELF else []
        for p, there in lines:
            premises += 1
            found = bool(re.search(p, text)) == there
            if not TODAY and stage_of(cid):
                later += not found
                fails += found
                print(f"  {f'FAIL listed for {stage_of(cid)}, is there:' if found else stage_of(cid)} note           {cid:10} {p}")
            elif not found:
                fails += 1
                print(f"  FAIL line {cid}: {'no' if there else 'a'} line matches {p}")
        got = by_oracle(cid, text) if SELF else by_binary(cid)
        if got is None:
            fails += 1
            print(f"  FAIL no expected/{cid}.infra")
            continue
        for i, c, today, after, dec in EXPECT:
            if i != cid:
                continue
            want, have = today if TODAY else after, got.get(c, "error")
            kind = "flip" if today != after else "control"
            flips, controls = flips + (kind == "flip"), controls + (kind == "control")
            word, stage = "ok  " if have == want else "FAIL", stage_of(cid) if kind == "flip" else None
            if stage and not (TODAY or SELF):
                # One that passes is a line to remove, so it fails too.
                word = f"FAIL listed for {stage}, passes:" if have == want else stage
            fails += word.startswith("FAIL")
            later += word == stage
            print(f"  {word} {kind:7} {dec:6} {cid:10} want {want:5} got {have:5} {c}")
        ep = os.path.join(EXP, f"{cid}.wrong.infra")
        if SELF and os.path.exists(ep):
            wrongs += 1
            check, want = re.match(r"// changes: (cannot\(.*\)) to (met|unmet)", open(ep).read()).groups()
            have = (by_oracle(cid, text, ".wrong") or {}).get(check, "error")
            ok = have == want and got.get(check) != want
            fails += not ok
            print(f"  {'ok  ' if ok else 'FAIL'} wrong          {cid:10} want {want:5} got {have:5} {check}")
    print(f"checks.py ({mode}): {flips} flip checks, {controls} control checks, {premises} lines of the import, "
          f"{wrongs} wrong-import checks; left to a later stage {later}; failures {fails}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
