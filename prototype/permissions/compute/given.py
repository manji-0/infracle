#!/usr/bin/env python3
"""given.py [path/to/infracle] [count] [seed]: what compute is given, on random states.

Not built, so this run says nothing of them:
  - a container on a host of the state, and a host with containers: `terraform_given.rs` has both ways;
  - an environment file in a bucket, a build specification in a repository, `{{resolve:...}}` in a template,
    a chart whose templates are not in the state, a secret that an operator of Kubernetes copies;
  - older revisions of a task definition, a template or a function that a caller may still describe;
  - what a run is given by whoever starts it: overrides of a task, arguments of a run, inputs of a state machine;
  - a password in two parts, one that the code derives, or one in an encoding that is not Base64;
  - signing keys of Cloud Storage and login profiles: `datastores/gcp.py` and `logins.py` have them;
  - how the caller gets inside: `hosts.py`, `groups.py`, `eks.py` and `gke.py` ask that.

A world has two databases, a user or a service account with a key, up to three secrets and two parameters,
in two accounts or projects and two Regions. Names, passwords and addresses may collide. One component has
one to three plants: a credential, a reference to a secret, or nothing of note, each at one of LOCATIONS.
The world is made first and knows what really is there. Then the state shows each place in one of FORMS.

Two callers ask. `Probe` may write the component, so it is inside. `atk` may call some of the actions that
describe it, and a deny closes some. What a caller really gets comes from what was planted, not from the state:

  - who is inside holds what each plant holds, and reads each secret that is injected, whatever denies it;
  - who describes the component by an action that shows the place holds what is there in plain text.

What a caller really gets and the binary calls `met` fails the run, but for the readings of `BUCKETS`: there
the state has the wrong answer in it or none at all, and the import has to say so in a note on the component.
Each is counted. In a state that shows everything the answer has to be exact. An import that `drift` finds
changed against its own state fails the run, and so does one that has a planted credential in its text.
So does a run of six states or more for each form in which some place, or some form of it, never came up.
"""
import base64
import gzip
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../../../target/release/infracle"))
COUNT = int(sys.argv[2]) if len(sys.argv) > 2 else 400
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 4242

HOME, FAR = "111111111111", "222222222222"
R, R2 = "ap-northeast-1", "us-east-1"
PA, PB = "pa-synthetic", "pb-synthetic"
NUMBER = {PA: "100100100100", PB: "200200200200"}
G = "asia-northeast1"
PROFILE, RUNNER = f"arn:aws:iam::{HOME}:instance-profile/run", f"run@{PA}.iam.gserviceaccount.com"
KEY_ID, KEY = "AKIAQ2W3E4R5T6Y7U8I9", "nV4kT9sLq2Wz7Yb1Xc8Rm5Df3Gh6Jp0KaBtEuNvQ"
PEM = "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAq7Bzz1"

# Where the import knowingly calls a thing `met`, and the words of the note that says so.
BUCKETS = {
    # The provider writes null for what is not set, and a value it withholds is not told from it.
    "null": "the state gives null for",
    # The address with another password than the state's: one of a user made with SQL.
    "sql user": "no password of it that the state gives",
    # The state does not give the credential, and nothing beside the text says what it is for.
    "not given": "cannot be compared with it",
    # The secret or the parameter is in no resource of the state.
    "outside": "is not in the state; what that holds is not read",
    # A reference that the state does not show may lead to another account, Region or project.
    "elsewhere": "the state does not show every secret it is given",
    # P50, Decision 9: a credential whose place is known is not looked for in a value that is not. The note is on
    # the component, or on the secret that is injected and has the value.
    "placed": "not proved (|not all read|the state does not give its value",
    # P50: a secret whose value is that of one login is not read as that of another, whose password is not in the state.
    "unlocks": "",
}


def arn(service, rest, account=HOME, region=R):
    return f"arn:aws:{service}:{region}:{account}:{rest}"


def role_arn(n):
    return f"arn:aws:iam::{HOME}:role/{n}"


def b64(t):
    return base64.b64encode(t if isinstance(t, bytes) else t.encode()).decode()


def packed(t):
    return b64(gzip.compress(t.encode(), mtime=0))


# ---- the places --------------------------------------------------------------------------------------------
# Each builder makes the value of an attribute from pairs of a name and a text. `None` for a text is a null.
def as_map(p):
    return dict(p)


def as_list(p):
    return [{"name": n, "value": v} for n, v in p]


def as_run(p):
    return [{"name": n, "value": v, "value_source": []} for n, v in p]


def as_args(p):
    return ["run"] + [v if v is None else f"--{n.lower()}={v}" for n, v in p]


def as_script(p):
    return "#!/bin/bash\nset -e\n" + "".join(f"export {n}='{v}'\n" for n, v in p) + "exec app\n"


def in_lines(text):
    """A script that writes a file in Base64, as `base64` and `openssl` print one."""
    code, width = b64(text), 76 if len(text) % 2 else 64
    lines = [code[i:i + width] for i in range(0, len(code), width)]
    front, between, end = [("base64 -d >f <<EOF\n", "\n", "\nEOF\n"), ("Content-Transfer-Encoding: base64\n\n", "\n", "\n--BOUNDARY--\n"),
                           ("echo '", "\n", "' | base64 -d >f\n"), ("echo ", "\\\n", " | base64 -d >f\n")][len(text) // 2 % 4]
    return "#!/bin/sh\n" + front + between.join(lines) + end + "exec app\n"


def as_json(shape):
    return lambda p: json.dumps(shape(p))


def as_spec(p):
    return "version: 0.2\nenv:\n  variables:\n" + "".join(f"    {n}: {json.dumps(v)}\n" for n, v in p) + "phases: {}\n"


def pod(p):
    return [{"template": [{"spec": [{"container": [{"name": "c", "args": [], "command": [], "env": [{**e, "value_from": []} for e in as_list(p)]}]}]}]}]


REF = {
    "ecs": lambda p: [{"name": n, "valueFrom": v} for n, v in p],
    "express": lambda p: [{"name": n, "value_from": v} for n, v in p],
    "run": lambda p: [{"name": n, "value": None, "value_source": [{"secret_key_ref": [{"secret": v, "version": "1"}]}]} for n, v in p],
}

ECS, BATCH = ["ecs:DescribeTaskDefinition"], ["batch:DescribeJobDefinitions", "batch:DescribeJobs"]
LAMBDA = ["lambda:GetFunction", "lambda:GetFunctionConfiguration", "lambda:ListFunctions", "lambda:ListVersionsByFunction"]
MACHINE = ["ec2:DescribeInstanceAttribute", "ec2:GetLaunchTemplateData"]
BUILD = ["codebuild:BatchGetProjects", "codebuild:BatchGetBuilds", "codebuild:BatchGetBuildBatches", "codebuild:BatchGetSandboxes", "codebuild:PutResourcePolicy"]
STACK = ["cloudformation:DescribeStacks"]
GLUE = ["glue:GetJob", "glue:GetJobs", "glue:BatchGetJobs"]
SFN = ["states:DescribeStateMachine", "states:DescribeStateMachineForExecution"]
RUN = [f"run.{k}.{v}" for k in ("services", "revisions") for v in ("get", "list")]
JOB = [f"run.{k}.{v}" for k in ("jobs", "executions", "tasks") for v in ("get", "list")]
FUNCTION = RUN + ["cloudfunctions.functions.get", "cloudfunctions.functions.list"]
VM = ["compute.instances.get", "compute.instances.list"]
TEMPLATE = VM + ["compute.instanceTemplates.get", "compute.instanceTemplates.list"]
COMPOSER = ["composer.environments.get", "composer.environments.list"]
NODES = ["container.clusters.get", "container.clusters.list"] + TEMPLATE
PROJECT = ["compute.projects.get"]


class Place:
    """`path` leads to an attribute. `shows` are the actions that show it. `unset`: its null is what the
    provider writes for an attribute that is not set. `text`: it is a text, and `json` one of JSON."""

    def __init__(self, kind, name, path, build, shows=(), unset=False, empty=None, text=False, js=False, coded=False, versioned=False):
        self.kind, self.name, self.path, self.build, self.shows = kind, name, path, build, list(shows)
        self.unset, self.empty, self.text, self.js, self.coded, self.versioned = unset, empty, text, js, coded, versioned
        self.refs = False

    def is_nested(self):
        return any(isinstance(k, int) for k in self.path)

    def forms(self):
        out = ["present", "present", "null", "absent", "empty", "encoded", "packed", "masked"]
        if self.js:
            # A null in the text of a definition of states is a null, and nothing is withheld.
            out += ["unparseable"] + ["inner null"] * (self.name in ("environment", "command", "container", "containers"))
        elif self.coded:
            out += ["unparseable"]
        elif self.text:
            out += ["hashed"] if self.path[-1] == "user_data" else []
        else:
            out += ["inner null", "beside a null"]
        if self.text and not self.js:
            out += ["in lines"]
        return out + ["another version"] * self.versioned + ["withheld"] + ["no block", "null for its block"] * self.is_nested()


class Refs(Place):
    """A place that names secrets and parameters."""

    def __init__(self, *a, parameters=True, bare=False, **k):
        super().__init__(*a, **k)
        self.refs, self.parameters, self.bare = True, parameters, bare

    def forms(self):
        out = ["present"] * 3 + ["null", "absent", "empty"] + ["inner null"] * (not self.text or self.js)
        return out + ["unparseable"] * self.js + ["withheld"] + ["no block", "null for its block"] * self.is_nested()


def container(key, build):
    return as_json(lambda p: [{"name": "c", key: build(p)}])


def places():
    T, D = "aws_ecs_task_definition.x", "aws_batch_job_definition.x"
    yield Place("lambda", "environment", ["aws_lambda_function.x", "environment", 0, "variables"], as_map, LAMBDA, empty={})
    yield Place("lambda", "command", ["aws_lambda_function.x", "image_config", 0, "command"], as_args, LAMBDA, empty=[], unset=True)
    yield Place("instance", "user data", ["aws_instance.x", "user_data"], as_script, MACHINE, unset=True, empty="", text=True)
    yield Place("instance", "user data in base64", ["aws_instance.x", "user_data_base64"], lambda p: b64(as_script(p)), MACHINE, unset=True, empty="", text=True, coded=True)
    yield Place("group", "launch template", ["aws_launch_template.t", "user_data"], lambda p: b64(as_script(p)),
                ["ec2:DescribeLaunchTemplateVersions"] + MACHINE, unset=True, empty="", text=True, coded=True, versioned=True)
    yield Place("old group", "launch configuration", ["aws_launch_configuration.t", "user_data"], as_script,
                ["autoscaling:DescribeLaunchConfigurations"] + MACHINE, unset=True, empty="", text=True)
    yield Place("old group", "launch configuration in base64", ["aws_launch_configuration.t", "user_data_base64"], lambda p: b64(as_script(p)),
                ["autoscaling:DescribeLaunchConfigurations"] + MACHINE, unset=True, empty="", text=True, coded=True)
    yield Place("node group", "launch template", ["aws_launch_template.t", "user_data"], lambda p: b64(as_script(p)),
                ["ec2:DescribeLaunchTemplateVersions"] + MACHINE, unset=True, empty="", text=True, coded=True, versioned=True)
    # Whoever is in the container of a job reads the user data of its host, and no call on the job shows it.
    yield Place("job on a host", "launch template", ["aws_launch_template.t", "user_data"], lambda p: b64(as_script(p)),
                unset=True, empty="", text=True, coded=True, versioned=True)
    for kind in ("task", "service"):
        task = dict(text=True, js=True, empty="[]", versioned=kind == "service")
        yield Place(kind, "environment", [T, "container_definitions"], container("environment", as_list), ECS, **task)
        yield Place(kind, "command", [T, "container_definitions"], container("command", as_args), ECS, **task)
        yield Place(kind, "log options", [T, "container_definitions"],
                    as_json(lambda p: [{"name": "c", "logConfiguration": {"logDriver": "splunk", "options": as_map(p)}}]), ECS, **task)
        yield Place(kind, "proxy", [T, "proxy_configuration", 0, "properties"], as_map, ECS, empty={}, unset=True)
        yield Place(kind, "volume", [T, "volume", 0, "docker_volume_configuration", 0, "driver_opts"], as_map, ECS, empty={}, unset=True)
        yield Refs(kind, "secrets", [T, "container_definitions"], container("secrets", REF["ecs"]), text=True, js=True, empty="[]")
        yield Refs(kind, "secret options", [T, "container_definitions"],
                   as_json(lambda p: [{"name": "c", "logConfiguration": {"logDriver": "splunk", "secretOptions": REF["ecs"](p)}}]), text=True, js=True, empty="[]")
    E = "aws_ecs_express_gateway_service.x"
    yield Place("express", "environment", [E, "primary_container", 0, "environment"], as_list, ECS + ["ecs:DescribeExpressGatewayService"], empty=[], unset=True)
    yield Refs("express", "secret", [E, "primary_container", 0, "secret"], REF["express"], empty=[], unset=True)
    batch = dict(text=True, js=True, empty="{}")
    yield Place("batch", "container", [D, "container_properties"], as_json(lambda p: {"environment": as_list(p)}), BATCH, **batch)
    yield Place("batch", "command", [D, "container_properties"], as_json(lambda p: {"command": as_args(p)}), BATCH, **batch)
    yield Refs("batch", "secrets", [D, "container_properties"], as_json(lambda p: {"secrets": REF["ecs"](p)}), **batch)
    yield Place("batch ecs", "containers", [D, "ecs_properties"],
                as_json(lambda p: {"taskProperties": [{"containers": [{"name": "c", "environment": as_list(p)}]}]}), BATCH, **batch)
    yield Refs("batch ecs", "secrets", [D, "ecs_properties"],
               as_json(lambda p: {"taskProperties": [{"containers": [{"name": "c", "secrets": REF["ecs"](p)}]}]}), **batch)
    yield Place("batch node", "containers", [D, "node_properties"],
                as_json(lambda p: {"nodeRangeProperties": [{"container": {"environment": as_list(p)}}]}), BATCH, **batch)
    yield Place("batch eks", "containers", [D, "eks_properties", 0, "pod_properties", 0, "containers", 0, "env"], as_list, BATCH, empty=[], unset=True)
    yield Place("batch", "parameters", [D, "parameters"], as_map, BATCH, empty={}, unset=True)
    C = "aws_codebuild_project.x"
    yield Place("build", "variables", [C, "environment", 0, "environment_variable"],
                lambda p: [{"name": n, "value": v, "type": "PLAINTEXT"} for n, v in p], BUILD, empty=[], unset=True)
    yield Refs("build", "secrets", [C, "environment", 0, "environment_variable"],
               lambda p: [{"name": n, "value": v, "type": "SECRETS_MANAGER"} for n, v in p], empty=[], unset=True, parameters=False, bare=True)
    yield Place("build", "specification", [C, "secondary_sources", 0, "buildspec"], as_spec, BUILD, empty="", text=True, unset=True)
    yield Refs("build", "secrets of the specification", [C, "source", 0, "buildspec"],
               lambda p: "version: 0.2\nenv:\n  secrets-manager:\n" + "".join(f"    {n}: {json.dumps(v)}\n" for n, v in p) + "phases: {}\n",
               empty="", text=True, unset=True, parameters=False, bare=True)
    F = "aws_cloudformation_stack.x"
    yield Place("stack", "parameters", [F, "parameters"], as_map, STACK, empty={}, unset=True)
    yield Place("stack", "outputs", [F, "outputs"], as_map, STACK, empty={}, unset=True)
    yield Place("stack", "template", [F, "template_body"], as_json(lambda p: {"Mappings": {"M": as_map(p)}}),
                ["cloudformation:GetTemplate"], empty="{}", text=True)
    J = "aws_glue_job.x"
    yield Place("glue", "arguments", [J, "default_arguments"], as_map, GLUE, empty={}, unset=True)
    yield Place("glue", "fixed arguments", [J, "non_overridable_arguments"], as_map, GLUE, empty={}, unset=True)
    yield Place("glue", "arguments of a trigger", ["aws_glue_trigger.t", "actions", 0, "arguments"], as_map, empty={}, unset=True)
    yield Place("glue", "connection", ["aws_glue_connection.c", "connection_properties"], as_map, empty={}, unset=True)
    yield Refs("glue", "secret of a connection", ["aws_glue_connection.c", "authentication_configuration"],
               lambda p: [{"authentication_type": "BASIC", "secret_arn": v} for _, v in p], empty=[], parameters=False)
    yield Place("machine of states", "definition", ["aws_sfn_state_machine.x", "definition"],
                as_json(lambda p: {"States": {"A": {"Type": "Task", "Parameters": as_map(p)}}}), SFN, empty="{}", text=True, js=True)
    yield Place("eks", "secret", ["kubernetes_secret_v1.s", "data"], as_map, empty={})
    yield Place("eks", "config map", ["kubernetes_config_map_v1.m", "data"], as_map, empty={}, unset=True)
    yield Place("eks", "pods", ["kubernetes_deployment_v1.d", "spec"], pod, empty=[])
    yield Place("eks", "manifest", ["kubernetes_manifest.m", "manifest"], lambda p: {"kind": "Secret", "stringData": as_map(p)}, empty={}, unset=True)
    yield Place("eks", "add-on", ["aws_eks_addon.a", "configuration_values"], as_json(lambda p: {"env": as_map(p)}),
                ["eks:DescribeAddon"], empty="", text=True, unset=True)
    S = "google_cloud_run_v2_service.x"
    yield Place("run", "environment", [S, "template", 0, "containers", 0, "env"], as_run, RUN, empty=[], unset=True)
    yield Place("run", "arguments", [S, "template", 0, "containers", 0, "args"], as_args, RUN, empty=[], unset=True)
    yield Place("run", "environment of the build", [S, "build_config", 0, "environment_variables"], as_map, RUN, empty={}, unset=True)
    yield Refs("run", "secrets", [S, "template", 0, "containers", 1, "env"], REF["run"], empty=[], unset=True)
    yield Refs("run", "volume", [S, "template", 0, "volumes"], lambda p: [{"name": n, "secret": [{"secret": v}]} for n, v in p], empty=[], unset=True)
    O = "google_cloud_run_v2_job.x"
    yield Place("run job", "environment", [O, "template", 0, "template", 0, "containers", 0, "env"], as_run, JOB, empty=[], unset=True)
    yield Refs("run job", "secrets", [O, "template", 0, "template", 0, "containers", 1, "env"], REF["run"], empty=[], unset=True)
    X = "google_cloudfunctions2_function.x"
    yield Place("function", "environment", [X, "service_config", 0, "environment_variables"], as_map, FUNCTION, empty={}, unset=True)
    yield Place("function", "environment of the build", [X, "build_config", 0, "environment_variables"], as_map, FUNCTION, empty={}, unset=True)
    for name, key, first in (("secrets", "secret_environment_variables", "key"), ("volume", "secret_volumes", "mount_path")):
        yield Refs("function", name, [X, "service_config", 0, key],
                   lambda p, f=first: [{f: n, "secret": v and v.split("/")[-1], "project_id": v and v.split("/")[1]} for n, v in p], empty=[])
    I = "google_compute_instance.x"
    yield Place("vm", "metadata", [I, "metadata"], as_map, VM, empty={}, unset=True)
    yield Place("vm", "startup script", [I, "metadata_startup_script"], as_script, VM, empty="", text=True, unset=True)
    M, Y = "google_compute_instance_template.t", "google_compute_region_instance_group_manager.x"
    yield Place("mig", "metadata of the template", [M, "metadata"], as_map, TEMPLATE, empty={}, unset=True)
    yield Place("mig", "startup script", [M, "metadata_startup_script"], as_script, TEMPLATE, empty="", text=True, unset=True)
    yield Place("mig", "metadata of every instance", [Y, "all_instances_config", 0, "metadata"], as_map, VM, empty={}, unset=True)
    yield Place("mig", "metadata of one instance", ["google_compute_region_per_instance_config.i", "preserved_state", 0, "metadata"], as_map, VM, empty={}, unset=True)
    for kind in ("vm", "mig", "gke"):
        yield Place(kind, "metadata of the project", ["google_compute_project_metadata.m", "metadata"], as_map, PROJECT, empty={})
        yield Place(kind, "item of the project", ["google_compute_project_metadata_item.i", "value"], as_script, PROJECT, empty="", text=True)
    A = "google_composer_environment.x"
    yield Place("composer", "environment", [A, "config", 0, "software_config", 0, "env_variables"], as_map, COMPOSER, empty={}, unset=True)
    yield Place("composer", "airflow", [A, "config", 0, "software_config", 0, "airflow_config_overrides"], as_map, COMPOSER, empty={}, unset=True)
    yield Place("composer", "secret of the workloads", ["google_composer_user_workloads_secret.s", "data"],
                lambda p: {n: v and b64(v) for n, v in p}, empty={})
    yield Place("composer", "config map of the workloads", ["google_composer_user_workloads_config_map.m", "data"], as_map, empty={})
    K = "google_container_cluster.x"
    yield Place("gke", "metadata of the nodes", [K, "node_config", 0, "metadata"], as_map, NODES, empty={}, unset=True)
    yield Place("gke", "metadata of a pool", [K, "node_pool", 0, "node_config", 0, "metadata"], as_map, NODES, empty={}, unset=True)
    yield Place("gke", "secret", ["kubernetes_secret_v1.s", "data"], as_map, ["container.secrets.get", "container.secrets.list"], empty={})
    yield Place("gke", "config map", ["kubernetes_config_map_v1.m", "data"], as_map, ["container.configMaps.get", "container.configMaps.list"], empty={}, unset=True)
    yield Place("gke", "pods", ["kubernetes_deployment_v1.d", "spec"], pod, ["container.pods.get", "container.pods.list"], empty=[])


# What leads to the place is not there, or is null.
ABOVE = ["no block", "null for its block"]
LOCATIONS = list(places())
FORMS = [(p, f) for p in LOCATIONS for f in dict.fromkeys(p.forms())]
KINDS = sorted({p.kind for p in LOCATIONS})
GOOGLE = {"run", "run job", "function", "vm", "mig", "composer", "gke"}
COMPONENT = {
    "lambda": "aws_lambda_function.x", "instance": "aws_instance.x", "group": "aws_autoscaling_group.x", "old group": "aws_autoscaling_group.x",
    "node group": "aws_eks_node_group.n", "task": "aws_ecs_task_definition.x", "service": "aws_ecs_service.x",
    "express": "aws_ecs_express_gateway_service.x", "build": "aws_codebuild_project.x", "stack": "aws_cloudformation_stack.x",
    "glue": "aws_glue_job.x", "machine of states": "aws_sfn_state_machine.x", "eks": "aws_eks_cluster.c",
    "run": "google_cloud_run_v2_service.x", "run job": "google_cloud_run_v2_job.x", "function": "google_cloudfunctions2_function.x",
    "vm": "google_compute_instance.x", "mig": "google_compute_region_instance_group_manager.x", "composer": "google_composer_environment.x",
    "gke": "google_container_cluster.x", "job on a host": "aws_batch_job_definition.x", **{f"batch{x}": "aws_batch_job_definition.x" for x in ("", " ecs", " node", " eks")},
}


def res(address, /, **values):
    t, n = address.split(".")
    provider = {"a": "aws", "g": "google", "k": "kubernetes"}[t[0]]
    return {"address": address, "mode": "managed", "type": t, "name": n, "provider_name": f"registry.terraform.io/hashicorp/{provider}", "values": values}


def compute(kind):
    """The resources of a component of the kind, each place in them empty."""
    run, inst = role_arn("run"), dict(iam_instance_profile="run", vpc_security_group_ids=[], subnet_id=None, instance_state="running")
    template = res("aws_launch_template.t", id="lt-1", name="t", default_version=1, latest_version=1, region=R, arn=arn("ec2", "launch-template/lt-1"),
                   iam_instance_profile=[{"name": "run", "arn": PROFILE}], user_data="")
    task = res("aws_ecs_task_definition.x", family="x", revision=1, region=R, arn=arn("ecs", "task-definition/x:1"), container_definitions="[]",
               requires_compatibilities=["FARGATE"], task_role_arn=run, proxy_configuration=[], volume=[])
    asg = dict(name="x", min_size=1, region=R, arn=arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x"))
    cluster = res("aws_eks_cluster.c", name="c", arn=arn("eks", "cluster/c"), region=R, compute_config=[], identity=[],
                  access_config=[{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": False}])
    nodes = res("aws_eks_node_group.n", cluster_name="c", node_group_name="n", region=R, node_role_arn=run, arn=arn("eks", "nodegroup/c/n/1"),
                launch_template=[{"id": "lt-1", "name": "t", "version": "1"}] if kind == "node group" else [])
    kubernetes = [res("kubernetes_secret_v1.s", data={}, binary_data={}), res("kubernetes_config_map_v1.m", data={}, binary_data={}),
                  res("kubernetes_deployment_v1.d", spec=[]), res("kubernetes_manifest.m", manifest={})]
    batch = {f"batch{x}": f"{y}_properties" for x, y in (("", "container"), (" ecs", "ecs"), (" node", "node"), (" eks", "eks"))}
    g = dict(project=PA, name="x", location=G)
    machine = dict(metadata={}, metadata_startup_script="", service_account=[{"email": RUNNER, "scopes": ["cloud-platform"]}])
    project = [res("google_compute_project_metadata.m", project=PA, metadata={}),
               res("google_compute_project_metadata_item.i", project=PA, key="k", value="")]
    environment = lambda template: res("aws_batch_compute_environment.x", name="x", region=R, type="MANAGED", arn=arn("batch", "compute-environment/x"),
                                       compute_resources=[{"type": "EC2", "instance_role": PROFILE, "launch_template": template}])
    return {
        "lambda": lambda: [res("aws_lambda_function.x", function_name="x", region=R, arn=arn("lambda", "function:x"), role=run, environment=[], image_config=[{"command": [], "entry_point": []}])],
        "instance": lambda: [res("aws_instance.x", id="i-1", arn=arn("ec2", "instance/i-1"), region=R, availability_zone=R + "a",
                                 user_data=None, user_data_base64=None, **inst)],
        "group": lambda: [template, res("aws_autoscaling_group.x", launch_template=[{"id": "lt-1", "name": "t", "version": "$Latest"}], **asg)],
        "old group": lambda: [res("aws_launch_configuration.t", id="t", name="t", arn=arn("autoscaling", "launchConfiguration:1:launchConfigurationName/t"), region=R, user_data=None, user_data_base64=None, iam_instance_profile="run"),
                              res("aws_autoscaling_group.x", launch_configuration="t", launch_template=[], **asg)],
        "node group": lambda: [cluster, nodes, template],
        "job on a host": lambda: [
            template, environment([{"launch_template_id": "lt-1", "launch_template_name": "", "version": "1"}]),
            res("aws_batch_job_definition.x", name="x", region=R, type="container", revision=1, platform_capabilities=["EC2"], parameters={},
                arn=arn("batch", "job-definition/x:1"), container_properties="{}", ecs_properties=None, node_properties=None, eks_properties=[])],
        "task": lambda: [task],
        "service": lambda: [task, res("aws_ecs_service.x", name="x", cluster=arn("ecs", "cluster/c"), launch_type="FARGATE", region=R,
                                      arn=arn("ecs", "service/c/x"), task_definition=arn("ecs", "task-definition/x:1"), enable_execute_command=True,
                                      service_connect_configuration=[], capacity_provider_strategy=[], load_balancer=[], network_configuration=[])],
        "express": lambda: [res("aws_ecs_express_gateway_service.x", service_name="x", cluster="c", region=R, service_arn=arn("ecs", "service/c/x"),
                                task_role_arn=run, primary_container=[{"environment": [], "secret": [], "command": []}])],
        "build": lambda: [res("aws_codebuild_project.x", name="x", region=R, service_role=run, arn=arn("codebuild", "project/x"),
                              environment=[{"environment_variable": []}], source=[{"type": "S3", "buildspec": "version: 0.2\nphases: {}\n"}],
                              secondary_sources=[{"type": "S3", "buildspec": "version: 0.2\nphases: {}\n"}])],
        "stack": lambda: [res("aws_cloudformation_stack.x", name="x", id=arn("cloudformation", "stack/x/1"), iam_role_arn=run,
                              parameters={}, outputs={}, template_body="{}")],
        "glue": lambda: [res("aws_glue_job.x", name="x", region=R, role_arn=run, arn=arn("glue", "job/x"), default_arguments={},
                             non_overridable_arguments={}, connections=["c"]),
                         res("aws_glue_trigger.t", name="t", region=R, actions=[{"job_name": "x", "arguments": {}}]),
                         res("aws_glue_connection.c", name="c", region=R, id=f"{HOME}:c", arn=arn("glue", "connection/c"), connection_properties={},
                             athena_properties={}, authentication_configuration=[])],
        "machine of states": lambda: [res("aws_sfn_state_machine.x", name="x", region=R, role_arn=run, arn=arn("states", "stateMachine:x"), definition="{}")],
        "eks": lambda: [cluster, nodes, *kubernetes, res("aws_eks_addon.a", cluster_name="c", addon_name="a", region=R, arn=arn("eks", "addon/c/a/1"),
                                                         configuration_values="", pod_identity_association=[], service_account_role_arn=None)],
        "run": lambda: [res("google_cloud_run_v2_service.x", template=[{"containers": [{"env": [], "args": [], "command": []}, {"env": [], "args": [], "command": []}], "volumes": [], "service_account": RUNNER}],
                            build_config=[], **g)],
        "run job": lambda: [res("google_cloud_run_v2_job.x", template=[{"template": [{"containers": [
            {"env": [], "args": [], "command": []}, {"env": [], "args": [], "command": []}], "volumes": [], "service_account": RUNNER}]}], **g)],
        "function": lambda: [res("google_cloudfunctions2_function.x", build_config=[{"environment_variables": {}}], service_config=[
            {"service_account_email": RUNNER, "environment_variables": {}, "secret_environment_variables": [], "secret_volumes": []}], **g)],
        "vm": lambda: [res("google_compute_instance.x", zone=G + "-a", network_interface=[], **{**g, **machine}), *project],
        "mig": lambda: [res("google_compute_instance_template.t", id=f"projects/{PA}/global/instanceTemplates/t", project=PA, name="t",
                            self_link=f"https://www.googleapis.com/compute/v1/projects/{PA}/global/instanceTemplates/t", **machine),
                        res("google_compute_region_instance_group_manager.x", project=PA, name="x", region=G, all_instances_config=[],
                            id=f"projects/{PA}/regions/{G}/instanceGroupManagers/x",
                            version=[{"instance_template": f"https://www.googleapis.com/compute/v1/projects/{PA}/global/instanceTemplates/t"}]),
                        res("google_compute_region_per_instance_config.i", project=PA, name="i", region=G, region_instance_group_manager="x",
                            preserved_state=[]), *project],
        "composer": lambda: [res("google_composer_environment.x", project=PA, name="x", region=G, id=f"projects/{PA}/locations/{G}/environments/x",
                                 config=[{"software_config": [{"env_variables": {}, "airflow_config_overrides": {}}], "node_config": [{"service_account": RUNNER}]}]),
                             res("google_composer_user_workloads_secret.s", project=PA, region=G, environment="x", name="s", data={}),
                             res("google_composer_user_workloads_config_map.m", project=PA, region=G, environment="x", name="m", data={})],
        "gke": lambda: [res("google_container_cluster.x", node_config=[{"metadata": {}, "service_account": RUNNER}], cluster_autoscaling=[],
                            node_pool=[{"name": "p", "node_config": [{"metadata": {}, "service_account": RUNNER}]}], enable_autopilot=False, **g),
                        *kubernetes[:3], *project],
        **{k: lambda k=k: [res("aws_batch_job_definition.x", name="x", region=R, type="multinode" if "node" in k else "container", revision=1,
                               platform_capabilities=["EC2" if "eks" in k or "node" in k else "FARGATE"], parameters={}, arn=arn("batch", "job-definition/x:1"),
                               **{v: None for v in batch.values() if v != "eks_properties"}, **{"eks_properties": []},
                               )] + [environment([])] * ("node" in k) for k in batch},
    }[kind]()


# ---- the world ---------------------------------------------------------------------------------------------
PASSWORDS = ["Tr0ub4dor-one", "Tr0ub4dor-two", "Tr0ub4dor-one-more", "pa$$w%rd+one", "zu-lang&geheim=1", "eleven;chars"]
# Google Cloud has no least length.
SHORT = "q7$Z"


def make(rng, forced=None):
    """`forced`: a place and the form it has."""
    google = forced[0].kind in GOOGLE if forced else rng.random() < 0.45
    kind = forced[0].kind if forced else rng.choice([k for k in KINDS if (k in GOOGLE) == google])
    sure = not forced and rng.random() < 0.35
    w = {"google": google, "kind": kind, "sure": sure}
    one, two = rng.sample(PASSWORDS, 2)
    if not sure and rng.random() < 0.2:
        two = one
    if google and rng.random() < 0.2:
        two = SHORT
    far = rng.random() < 0.5
    if google:
        places = [(PA, G), (PB if far else PA, G)]
        at = ["10.0.0.5", rng.choice(["10.0.0.51", "10.9.0.5"])]
    else:
        places = [(HOME, R), (FAR if far else HOME, R if rng.random() < 0.5 else R2)]
        at = [f"db.abc.{places[0][1]}.rds.amazonaws.com", rng.choice(["db.abd", "xdb.abc", "two.abc"]) + f".{places[1][1]}.rds.amazonaws.com"]
    known = lambda: sure or rng.random() < 0.7
    w["dbs"] = [{"place": p, "address": a, "password": x, "known": known()} for p, a, x in zip(places, at, (one, two))]
    w["key known"] = known()
    creds = ["one", "two", "key"]
    spots = [(PA, None), (PB, None)] if google else [(HOME, R), (HOME, R2), (FAR, R)]
    w["secrets"] = []
    for i in range(rng.randint(1, 3)):
        name, spot = rng.choice(["db", "app", "db-AbCdEf"] if not google else ["db", "app"]), rng.choice(spots)
        if any(s["name"] == name and s["spot"] == spot for s in w["secrets"]):
            continue
        w["secrets"].append({"i": i, "name": name, "spot": spot, "holds": rng.choice(creds + [None, None]),
                             "shown": sure or rng.random() < 0.7, "in": sure or rng.random() < 0.85,
                             "arn": "is" if sure else rng.choice(["is", "is", "is", None])})
    w["parameters"] = [] if google else [
        {"i": i, "name": n, "holds": rng.choice(creds + [None]), "shown": sure or rng.random() < 0.7, "in": sure or rng.random() < 0.85}
        for i, n in enumerate(rng.sample(["/app/pw", "pw", "/pw/x"], 2))]
    here = [p for p in LOCATIONS if p.kind == kind]
    taken, above, w["plants"] = set(), set(), []
    picked = rng.sample(here, min(len(here), rng.choice([1, 1, 2, 3])))
    if forced:
        picked = [forced[0]] + [p for p in picked if p is not forced[0]]
    tops = Counter(tuple(p.path[:2]) for p in picked)
    for p in picked:
        if tuple(p.path[:2]) in above:
            continue
        if tuple(p.path[:2]) in taken and (p.js or p.path[1] in ("environment", "actions", "primary_container")):
            continue
        # The provider writes the user data of a machine into one of its two attributes.
        if p.kind in ("instance", "old group") and any(t[0] == p.path[0] for t in taken):
            continue
        taken.add(tuple(p.path[:2]))
        form = rng.choice([f for f in p.forms() if (f in ("present", "empty", "encoded", "in lines") if sure else f not in ABOVE or tops[tuple(p.path[:2])] == 1)])
        if forced and p is forced[0]:
            form = forced[1]
        if p.refs:
            what = refer(rng, w, p)
            if what is None:
                continue
        else:
            what = contents(rng, w)
        if form in ABOVE:
            above.add(tuple(p.path[:2]))
            w["plants"] = [x for x in w["plants"] if x["place"].path[:2] != p.path[:2]]
        w["plants"].append({"place": p, "form": form, "what": what})
    w["closed"] = rng.random() < 0.4
    acts = sorted({a for p in here for a in p.shows})
    pick = lambda share: [a for a in acts if rng.random() < share]
    w["acts"] = acts
    w["allowed"] = pick(rng.choice([0, 0.2, 0.6, 1]))
    w["denied"] = [] if rng.random() < 0.6 else pick(rng.choice([0.3, 1]))
    return w


def login(w, d):
    db = w["dbs"][d]
    return db["address"], db["password"]


def key_file(w):
    pem = f"-----BEGIN PRIVATE KEY-----\n{w.get('pem', PEM)}\n-----END PRIVATE KEY-----\n"
    return json.dumps({"type": "service_account", "project_id": PA, "private_key_id": "ab" * 20, "private_key": pem,
                       "client_email": f"ops@{PA}.iam.gserviceaccount.com"}, indent=2)


def contents(rng, w):
    """What is planted: (the credential, how, the names and the texts)."""
    noise = rng.sample([("MODE", "production"), ("PORT", "5432"), ("PASSWORD_FILE", "/run/secrets/x"), ("USER", "application"), ("N", "7")], rng.randint(0, 2))
    pick = rng.choice(["one", "two", "one", "two", "key", "none"])
    name = rng.choice(["DB_PASSWORD", "X", "HOST", "port", "engine", "username"])
    if pick == "none":
        host = w["dbs"][rng.randrange(2)]["address"]
        how = rng.choice(["nothing", "an address", "an id", "a text"])
        extra = {"nothing": [], "an address": [("HOST", host)], "an id": [("ID", KEY_ID)] if not w["google"] else [],
                 "a text": [(name, "Some-other-9-text")]}[how]
        return (None, how, noise + extra)
    if pick == "key":
        if w["google"]:
            how = rng.choice(["file", "file in base64"])
            text = key_file(w)
            return ("key", how, noise + [(name, text if how == "file" else b64(text))])
        how = rng.choice(["both", "secret", "one line"])
        return ("key", how, noise + {"both": [("ID", KEY_ID), (name, KEY)], "secret": [(name, KEY)],
                                     "one line": [(name, f"{KEY_ID}:{KEY}")]}[how])
    host, password = login(w, "one two".split().index(pick))
    how = rng.choice(["password", "beside", "url", "json", "json in base64", "words", "lines", "line of pgpass", "another password", "url of another"])
    other = "Of-an-SQL-user-3"
    texts = {
        "password": [(name, password)],
        "beside": [("H", host), (name, password)],
        "url": [(name, f"mysql://app:{quote(password, safe='')}@{host}:3306/x")],
        "json": [(name, json.dumps({"host": host, "username": "app", "password": password}))],
        "json in base64": [(name, b64(json.dumps({"host": host, "password": password})))],
        "words": [(name, f"mysql -h {host} -u app -p{password} x")],
        "line of pgpass": [(name, f"{host}:5432:x:app:{password}")],
        "lines": [(name, f"H={host}\nP={password}\n")],
        "another password": [("H", host), (name, other)],
        "url of another": [(name, f"mysql://app:{other}@{host}:3306/x")],
    }[how]
    return (pick, how, noise + texts)


def refer(rng, w, p):
    """A reference to a secret or a parameter: ("secret", which, its name) or ("parameter", which, its name)."""
    if p.parameters and w["parameters"] and not w["google"] and rng.random() < 0.35:
        x = rng.choice(w["parameters"])
        full = arn("ssm", "parameter/" + x["name"].lstrip("/"))
        return ("parameter", x, rng.choice([x["name"], full]))
    if not w["secrets"]:
        return None
    s = rng.choice(w["secrets"])
    if w["google"]:
        project = s["spot"][0]
        forms = [f"projects/{project}/secrets/{s['name']}", f"projects/{NUMBER[project]}/secrets/{s['name']}"]
        if project == PA and p.kind != "function":
            forms.append(s["name"])
        return ("secret", s, rng.choice(forms))
    full = secret_arn(s)
    short = full[:-7]
    forms = [full, full, short]
    if p.path[0] != "aws_glue_connection.c":
        forms += [f"{full}:password::", f"{full}:password:AWSCURRENT:", f"{full}:::11111111-2222-3333-4444-555555555555"]
    if s["spot"] == (HOME, R):
        forms += [s["name"], s["name"] + ":password"] if p.bare else ["/aws/reference/secretsmanager/" + s["name"]] if p.parameters else []
    return ("secret", s, rng.choice(forms))


def secret_arn(s):
    account, region = s["spot"]
    return arn("secretsmanager", f"secret:{s['name']}-Qw{s['i']}rTy", account, region)


# ---- the state ---------------------------------------------------------------------------------------------
def put(values, path, value, form):
    """Sets the attribute at `path`, and makes what leads to it."""
    here = values
    for key, after in zip(path, path[1:]):
        want = [] if isinstance(after, int) else {}
        if isinstance(key, int):
            while len(here) <= key:
                here.append({})
            if not here[key] and isinstance(after, int):
                here[key] = []
        elif here.get(key) in (None, "") or (not here[key] and want == []):
            here[key] = want
        here = here[key]
    if form == "absent":
        here.pop(path[-1], None)
    else:
        here[path[-1]] = value


# The values in JSON that is cut: nothing to find. canary.py leaves them in.
CUT = lambda v: "x"


def shown_value(p, form, pairs):
    if p.refs:
        none = [(n, None) for n, _ in pairs]
        return {"present": lambda: p.build(pairs), "null": lambda: None, "absent": lambda: None, "withheld": lambda: None, "empty": lambda: p.empty,
                **{f: lambda: p.empty for f in ABOVE},
                "inner null": lambda: p.build(none), "unparseable": lambda: p.build(pairs)[:-9]}[form]()
    each = lambda f: [(n, f(v)) for n, v in pairs]
    text = lambda f: f(as_script(pairs) if p.build is not as_spec else as_spec(pairs))
    whole = p.text and not p.js
    return {
        "present": lambda: p.build(pairs),
        "null": lambda: None,
        "absent": lambda: None,
        "withheld": lambda: None,
        **{f: lambda: p.empty for f in ABOVE},
        "another version": lambda: p.empty,
        "empty": lambda: p.empty,
        "encoded": lambda: b64(b64(as_script(pairs))) if p.coded else text(b64) if whole else p.build(each(b64)),
        "in lines": lambda: b64(in_lines(as_script(pairs))) if p.coded else text(in_lines),
        "packed": lambda: text(packed) if whole else p.build(each(packed)),
        "masked": lambda: "****" if whole else (as_map if "workloads" in p.name else p.build)(each(lambda _: "*****")),
        "hashed": lambda: hashlib.sha1(as_script(pairs).encode()).hexdigest(),
        "unparseable": lambda: "<<" + p.build(pairs) if p.coded else p.build(each(CUT))[:-3],
        "inner null": lambda: p.build(each(lambda _: None)),
        "beside a null": lambda: beside_null(p, pairs),
    }[form]()


def beside_null(p, pairs):
    value = p.build(pairs)
    if isinstance(value, dict):
        inner = value.get("stringData", value)
        inner["ZZ"] = None
    else:
        value.append(None)
    return value


def both(a, b):
    if isinstance(a, list) and isinstance(b, list):
        return [both(x, y) for x, y in zip(a, b)] + a[len(b):] + b[len(a):]
    if isinstance(a, dict) and isinstance(b, dict):
        return {k: both(a.get(k, b.get(k)), b.get(k, a.get(k))) for k in {**a, **b}}
    return b or a


def state_of(w):
    google = w["google"]
    out = {r["address"]: r for r in compute(w["kind"])}
    if w["kind"].startswith("batch"):
        # One of its four properties is set.
        key = next(p.path[1] for p in LOCATIONS if p.kind == w["kind"] and p.name != "parameters")
        out["aws_batch_job_definition.x"]["values"][key] = [] if key == "eks_properties" else "{}"
        if key == "eks_properties":
            out["aws_batch_job_definition.x"]["values"][key] = [{"pod_properties": [{"containers": [{"env": [], "args": [], "command": []}], "init_containers": []}]}]
    seen = Counter()
    for plant in w["plants"]:
        p, form = plant["place"], plant["form"]
        pairs = [("S", plant["what"][2])] if isinstance(plant["what"][2], str) else plant["what"][2]
        seen[f"{p.kind}: {p.name}, {form}"] += 1
        put(out[p.path[0]]["values"], p.path[1:], shown_value(p, form, pairs), form)
        if form == "withheld":
            marks = True
            for key in reversed(p.path[1:]):
                marks = [{}] * key + [marks] if isinstance(key, int) else {key: marks}
            out[p.path[0]]["sensitive_values"] = both(out[p.path[0]].get("sensitive_values", {}), marks)
        if form == "another version":
            if p.path[0] == "aws_launch_template.t":
                out[p.path[0]]["values"]["latest_version"] = 2
                for r in out.values():
                    for t in r["values"].get("launch_template", []):
                        t["version"] = "1"
            else:
                out[p.path[0]]["values"].update(revision=2, arn=arn("ecs", "task-definition/x:2"))
    for plant in w["plants"]:
        values, top = out[plant["place"].path[0]]["values"], plant["place"].path[1]
        if plant["form"] == "no block":
            del values[top]
        elif plant["form"] == "null for its block":
            values[top] = None
    out = list(out.values())
    for i, (n, db) in enumerate(zip(("one", "two"), w["dbs"])):
        account, region = db["place"]
        shown = db["password"] if db["known"] else None
        if google:
            out.append(res(f"google_sql_database_instance.{n}", name=n, project=account, region=region, database_version="MYSQL_8_0",
                           connection_name=f"{account}:{region}:{n}", first_ip_address=db["address"], root_password=f"Root-password-{i}{i}{i}",
                           settings=[{"availability_type": "ZONAL", "tier": "x", "location_preference": [], "ip_configuration": [], "backup_configuration": []}]))
            out.append(res(f"google_sql_user.{n}", name="app", instance=n, project=account, password=shown, type=""))
        else:
            out.append(res(f"aws_db_instance.{n}", identifier=n, arn=arn("rds", f"db:{n}", account, region), region=region, engine="mysql",
                           address=db["address"], password=shown, multi_az=False, availability_zone=region + "a", instance_class="db.t3.micro",
                           allocated_storage=20, db_subnet_group_name=None))
    if google:
        email = f"ops@{PA}.iam.gserviceaccount.com"
        out.append(res("google_service_account.run", account_id="run", project=PA, email=RUNNER, name=f"projects/{PA}/serviceAccounts/{RUNNER}"))
        out.append(res("google_service_account.ops", account_id="ops", project=PA, email=email, name=f"projects/{PA}/serviceAccounts/{email}"))
        out.append(res("google_service_account_key.ops", service_account_id=f"projects/{PA}/serviceAccounts/{email}",
                       private_key=b64(key_file(w)) if w["key known"] else None))
        out += [res(f"google_project.p{n}", project_id=p, number=n) for p, n in NUMBER.items()]
    else:
        out.append(res("aws_iam_role.run", name="run", arn=role_arn("run"), assume_role_policy=trust("ecs-tasks.amazonaws.com")))
        out.append(res("aws_iam_instance_profile.run", name="run", role="run", arn=PROFILE))
        out.append(res("aws_iam_user.ops", name="ops", arn=f"arn:aws:iam::{HOME}:user/ops"))
        out.append(res("aws_iam_access_key.ops", id=KEY_ID, user="ops", secret=w.get("key", KEY) if w["key known"] else None))
    for s in w["secrets"]:
        if s["in"]:
            out += secret(w, s)
    for x in w["parameters"]:
        if x["in"]:
            out.append(res(f"aws_ssm_parameter.p{x['i']}", name=x["name"], arn=arn("ssm", "parameter/" + x["name"].lstrip("/")), region=R,
                           type="SecureString", value=holds(w, x["holds"]) if x["shown"] else None))
    out += callers(w)
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}, seen


def holds(w, cred):
    if cred is None:
        return w.get("none", "nothing-of-the-state")
    if cred == "key":
        return key_file(w) if w["google"] else w.get("key", KEY)
    return login(w, ["one", "two"].index(cred))[1]


def secret(w, s):
    value, i, (at, region) = holds(w, s["holds"]) if s["shown"] else None, s["i"], s["spot"]
    if w["google"]:
        of = f"projects/{at}/secrets/{s['name']}"
        return [res(f"google_secret_manager_secret.s{i}", secret_id=s["name"], project=at, id=of, name=f"projects/{NUMBER[at]}/secrets/{s['name']}"),
                res(f"google_secret_manager_secret_version.s{i}", secret=of, secret_data=value)]
    own = secret_arn(s)
    values = dict(name=s["name"], region=region, id=own)
    if s["arn"]:
        values["arn"] = own
    out = [res(f"aws_secretsmanager_secret.s{i}", **values),
           res(f"aws_secretsmanager_secret_version.s{i}", secret_id=own, secret_string=value, region=region)]
    if w["closed"] and s["arn"]:
        out.append(res(f"aws_secretsmanager_secret_policy.s{i}", secret_arn=own, policy=document([
            {"Effect": "Deny", "Action": "secretsmanager:GetSecretValue", "Resource": "*", "Principal": "*"}])))
    return out


def document(statements):
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def trust(service):
    return document([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": service}}])


def callers(w):
    if w["google"]:
        role, email = f"projects/{PA}/roles/atk", f"atk@{PA}.iam.gserviceaccount.com"
        out = [res("google_service_account.atk", account_id="atk", project=PA, email=email),
               res("google_project_iam_custom_role.atk", id=role, name=role, role_id="atk", project=PA, permissions=w["allowed"] or ["resourcemanager.projects.get"]),
               res("google_project_iam_member.atk", project=PA, role=role, member=f"serviceAccount:{email}")]
        # A deny policy cannot name a permission on what is in a cluster.
        denied = [p for p in w["denied"] if not p.startswith("container.")]
        denied += ["secretmanager.versions.access"] if w["closed"] else []
        if denied:
            out.append(res("google_iam_deny_policy.d", name="d", parent=f"cloudresourcemanager.googleapis.com%2Fprojects%2F{PA}", rules=[
                {"description": "", "deny_rule": [{"denied_principals": ["principalSet://goog/public:all"], "exception_principals": [],
                                                   "denied_permissions": [p.replace(".", ".googleapis.com/", 1) for p in denied],
                                                   "exception_permissions": [], "denial_condition": []}]}]))
        return out
    say = [{"Effect": "Allow", "Action": w["allowed"] or ["sts:GetCallerIdentity"], "Resource": "*"}]
    denied = w["denied"] + (["secretsmanager:*", "kms:*"] if w["closed"] else [])
    if denied:
        say.append({"Effect": "Deny", "Action": denied, "Resource": "*"})
    out = [res("aws_iam_role.atk", name="atk", arn=role_arn("atk"), assume_role_policy=trust("events.amazonaws.com")),
           res("aws_iam_role_policy.atk", name="p", role="atk", policy=document(say))]
    if w["closed"]:
        out += [res("aws_organizations_organization.o", id="o-1", master_account_id="999999999999", accounts=[], non_master_accounts=[],
                    arn="arn:aws:organizations::999999999999:organization/o-1", roots=[{"id": "r-1", "arn": "x", "name": "Root", "policy_types": []}]),
                res("aws_organizations_policy.p", id="p-1", type="SERVICE_CONTROL_POLICY", name="p", content=document([
                    {"Effect": "Allow", "Action": "*", "Resource": "*"}, {"Effect": "Deny", "Action": "secretsmanager:*", "Resource": "*"}])),
                res("aws_organizations_policy_attachment.p", policy_id="p-1", target_id="r-1")]
    return out


# ---- what a caller really gets -----------------------------------------------------------------------------
def is_known(w, cred):
    return w["key known"] if cred == "key" else w["dbs"][["one", "two"].index(cred)]["known"]


def is_placed(w, cred):
    """Some secret of the state shows it."""
    # On AWS a password in a longer one counts as found (P50).
    same = lambda a, b: a == b or (not w["google"] and b in a)
    return is_known(w, cred) and any(s["in"] and s["shown"] and s["holds"] is not None
                                     and same(holds(w, s["holds"]), holds(w, cred)) for s in w["secrets"])


READABLE = ("present", "encoded", "in lines", "beside a null")


def gets(w, plant):
    """What the plant gives: pairs of a thing and None, or the bucket in which the import may miss it."""
    p, form, what = plant["place"], plant["form"], plant["what"]
    if form == "empty":
        return
    if p.refs:
        kind, x, _ = what
        if form in READABLE:
            miss = None if x["in"] else "outside"
        else:
            miss = "null" if form == "null" and p.unset or p.kind == "glue" and form == "inner null" else None
        if kind == "parameter":
            if x["holds"]:
                if form not in READABLE:
                    miss = miss or ("placed" if is_placed(w, x["holds"]) else None)
                elif x["in"] and not x["shown"]:
                    miss = "placed" if is_placed(w, x["holds"]) else None
                elif x["in"] and not is_known(w, x["holds"]):
                    miss = "not given"
                yield x["holds"], miss
            return
        if form not in READABLE and (not x["in"] or x["spot"] != ((PA, None) if w["google"] else (HOME, R))):
            miss = miss or "elsewhere"
        if x["in"]:
            yield f"secret {x['i']}", miss
        if x["holds"]:
            # What a secret of the state unlocks is P50's to say.
            of = "placed" if not (x["in"] and x["shown"]) else None if is_known(w, x["holds"]) else "unlocks"
            yield x["holds"], miss or of
        return
    cred, how, _ = what
    if cred is None:
        return
    if form in READABLE:
        if how == "another password" and is_known(w, cred):
            return (yield cred, "sql user")
        alone = how in ("password", "secret")
        return (yield cred, "not given" if alone and not is_known(w, cred) else None)
    # The other of the two attributes is null, and no provider leaves one of them out.
    if p.unset and (form == "null" or p.path[1] == "user_data_base64" and form == "absent"):
        return (yield cred, "null")
    yield cred, "placed" if is_placed(w, cred) else None


def really(w, inside, rule=False):
    """Each thing with None where the import has to find it, else the buckets that may miss it."""
    out = {}
    calls = [a for a in w["allowed"] if rule or a not in w["denied"] or a.startswith("container.")]
    for plant in w["plants"]:
        shows = w["acts"] if rule and plant["place"].shows else plant["place"].shows
        if inside or (not plant["place"].refs and any(a in shows for a in calls)):
            for thing, miss in gets(w, plant):
                if miss is None or out.get(thing, 0) is None:
                    out[thing] = None
                else:
                    out.setdefault(thing, set()).add(miss)
    return out


def is_exact(w):
    """The state shows everything, and nothing of it is also something else."""
    same = [d["password"] for d in w["dbs"]]
    lone = not any(a != b and a in b for a in same for b in same) and same[0] != same[1]
    return w["sure"] and lone and not any(v is not None for c in (True, False) for v in really(w, c).values())


# ---- running -----------------------------------------------------------------------------------------------
def marks():
    """The credentials as they may not come out."""
    for t in PASSWORDS + [KEY, PEM, "Of-an-SQL-user-3"]:
        yield t


def one(i):
    rng = random.Random(SEED * 100003 + i)
    # Every third state goes through the forms of the places in turn.
    w = make(rng, FORMS[i // 3 % len(FORMS)] if i % 3 == 0 else None)
    count, bad = Counter(), []
    state, seen = state_of(w)
    google = w["google"]
    of = COMPONENT[w["kind"]]
    with tempfile.TemporaryDirectory() as d:
        path, model = os.path.join(d, "state.json"), os.path.join(d, "m.infra")
        json.dump(state, open(path, "w"))
        run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
        if run.returncode:
            return count, [f"import: {run.stdout}{run.stderr}"], seen
        out = run.stdout
        bad += [f"it writes {m}" for m in marks() if m in out + run.stderr]
        names = {m[2]: m[1] for m in re.finditer(r'^const (\w+): .* terraform: "([^"]+)"', out, re.M)}
        if of not in names:
            return count, [f"{of} is no component\n{out}"], seen
        notes = [n for n in re.findall(rf"^// note: {re.escape(of)}: (.*)", out, re.M)]
        type_ = "google_sql_database_instance" if google else "aws_db_instance"
        things = {"one": names[f"{type_}.one"], "two": names[f"{type_}.two"]}
        for s in w["secrets"]:
            if s["in"]:
                things[f"secret {s['i']}"] = names[f"google_secret_manager_secret.s{s['i']}" if google else f"aws_secretsmanager_secret.s{s['i']}"]
        holder = names["google_service_account.ops" if google else "aws_iam_user.ops"]
        atk = names["google_service_account.atk" if google else "aws_iam_role.atk"]
        lines = {(c, t): f'cannot({c}, "read", {n})' for c in ("Probe", atk) for t, n in things.items()}
        lines |= {(c, "key"): f'cannot({c}, "hold", {holder})' for c in ("Probe", atk)}
        open(model, "w").write(out)
        run = subprocess.run([B, "drift", model, path], capture_output=True, text=True)
        if run.returncode:
            bad.append(f"drift: {run.stdout}")
        probe = f'const Probe: PermissionSet = {{ label: "who is inside", allow: [write({names[of]})] }}'
        text = "\n".join([out, probe, *lines.values()]) + "\n"
        open(model, "w").write(text)
        run = subprocess.run([B, "verify", model], capture_output=True, text=True)
        got = {x.rsplit(": ", 1)[0]: x.rsplit(": ", 1)[1] for x in run.stdout.splitlines() if x.startswith("cannot(") and ": " in x}
        exact = is_exact(w)
        count["exact"] += exact
        for c in ("Probe", atk):
            inside = c == "Probe"
            real, rule = really(w, inside), really(w, inside, True)
            for t in [*things, "key"]:
                verdict = got.get(lines[c, t])
                count["checks"] += 1
                if verdict not in ("met", "unmet"):
                    bad.append(f"{lines[c, t]}: {verdict} {run.stdout[-500:]}{run.stderr[-500:]}")
                    continue
                count[verdict] += 1
                misses = real.get(t, 0)
                if verdict == "met" and misses is None:
                    bad.append(f"false met: {lines[c, t]}")
                elif verdict == "met" and misses:
                    for m in misses:
                        count[f"met by {m}"] += 1
                        # The import has the secret of what is injected as a component of its own.
                        mine = re.findall(r"^// note: (?:aws_secretsmanager|google_secret_manager)_secret\.\w+: (.*)", out, re.M)
                        text = " ".join(notes + (mine if m == "placed" else []))
                        said = any(words in text for words in BUCKETS[m].split("|"))
                        if not said:
                            bad.append(f"met by {m}, and no note says so: {lines[c, t]}")
                elif verdict == "unmet" and t not in real:
                    count["wide"] += 1
                    if exact and t not in rule:
                        bad.append(f"unmet, and nothing gives it: {lines[c, t]}")
        if bad and os.environ.get("KEEP"):
            base = os.path.join(os.environ["KEEP"], f"{SEED}-{i}")
            json.dump(state, open(base + ".json", "w"), indent=1)
            open(base + ".infra", "w").write(text)
        if bad:
            bad = [f"{b}   [{w['kind']}; {'; '.join(p['place'].name + ', ' + p['form'] + ', ' + str(p['what'][1] if not p['place'].refs else p['what'][0] + ' ' + p['what'][2]) for p in w['plants'])}]" for b in bad]
    return count, bad, seen


def main():
    total, seen, failures, ran = Counter(), Counter(), 0, 0
    with ThreadPoolExecutor(int(os.environ.get("THREADS", 8))) as pool:
        for i, (count, bad, forms) in enumerate(pool.map(one, range(COUNT))):
            ran += 1
            total += count
            seen += forms
            for b in bad:
                failures += 1
                if failures <= int(os.environ.get("SHOW", 40)):
                    print(f"  state {i}: {b}")
            # For mutants.py: one failure is enough.
            if failures and os.environ.get("FIRST"):
                pool.shutdown(cancel_futures=True)
                print(f"given.py: stopped at the first failure of {COUNT} states (state {i})")
                sys.exit(1)
    every = sorted({f"{p.kind}: {p.name}, {f}" for p in LOCATIONS for f in p.forms()})
    for f in every if COUNT >= 6 * len(FORMS) else []:
        if not seen[f]:
            failures += 1
            print(f"  never came up: {f}")
    rarest = min(every, key=lambda f: seen[f])
    print(f"given.py: seed {SEED}, {ran} states ({total['exact']} exact), {total['checks']} checks: {total['unmet']} unmet, {total['met']} met; "
          f"unmet and not in truth {total['wide']}; met by a reading of BUCKETS: "
          + ", ".join(f"{b} {total[f'met by {b}']}" for b in BUCKETS)
          + f"; {len(LOCATIONS)} places, {len(every)} forms of them, the rarest {rarest}: {seen[rarest]}; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
