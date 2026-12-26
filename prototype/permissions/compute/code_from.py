#!/usr/bin/env python3
"""A check of what the import reads as the code of compute (docs/compute-roles.md, Decision 7, Implemented (P51g)), with
an oracle of its own.

It does not build: machine images (`image_id`, `source_image`), file systems, Git hosts (only that a bucket is not
named there), Bitbucket and GitHub as providers of a pipeline, CodeDeploy, Cloud Build, Cloud Functions, encryption
keys of a bucket, public access blocks, S3 Object Lambda, multi-Region access points, delete replication, a copy from one
cloud to the other, a chain of two replications of images or of buckets, conditions, permission boundaries and guardrails (logins.py and guardrails do), workloads of a
cluster beyond one Deployment, an immutable tag that one holder frees and another pushes (each half has a note), signed
URLs, projects with a domain in their name, copies of an image under a second tag.

It plants a world first: two accounts, two Regions, two projects; buckets; repositories with colliding names, mutable,
immutable or with exclusions, some with a lifecycle policy; replication of images and of a bucket, a task of DataSync or a job of Storage
Transfer Service that copies one, versions and lifecycle rules of buckets, a pull-through cache, virtual and remote repositories; compute that runs an
object or an image named in some form, each under a role of its own, some of which may push; and an attacker who may do
some of what writes. Who gets into what is a search over those facts alone. Then it writes a state, in which an
attribute may be null, absent, empty, withheld, cut or filled in by a run, and a bucket or a repository may be missing.

A `met` that the world refutes fails, unless what the state hides is one of MISSES, whose note has to be there. Where
the state shows everything, an `unmet` that the world does not have fails unless the rule of the memo is wider there
(WIDER). Each is counted. A place, a form or a way to name something that never comes up fails a run of enough states.

Usage: code_from.py [INFRACLE [COUNT [SEED]]]
"""
import collections
import fnmatch
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

import given
from given import FAR, G, HOME, PA, PB, R, R2, arn, b64, document, res

B, COUNT, SEED = given.B, given.COUNT, given.SEED
G2 = "us-central1"
Counter = collections.Counter
CLEAN = "public.ecr.aws/kept/clean@sha256:" + "ab" * 32
GIT = "https://git.example.com/o/r.git"
SPEC = "version: 0.2\nphases: {}\n"
SERVICES = ["ecs-tasks", "ec2", "codebuild", "cloudformation", "glue", "batch", "eks", "pods.eks", "states", "lambda"]

# Where the import knowingly calls a thing `met`, and the words of the note that says so.
MISSES = {
    # The bucket or the repository is in no resource of the state.
    "outside": r"outside the state|which is not in the state|which may be one that the state does not hold",
    # The provider writes null for what is not set, and an attribute it withholds is not told from it.
    "null": r"the state gives null for",
    # A bucket that the state gives neither a name nor an ARN: no grant is matched with it (P50).
    # The policy of a repository or of its registry (P50, whose note is on the repository).
    "policy": r"its resource policy is not in the state",
    "unnamed": r"the state has no `arn`|is not in the state; the grant is not read",
}
# Where the rule of the memo is wider than the world.
WIDER = [
    "a cluster runs any image of the state, since its workloads are not in it",
    "a grant on a prefix counts for the bucket",
    "a Deny of some of the actions that write denies nothing (P44)",
    "no attribute gives the account of a bucket: a caller of another account needs no policy of the bucket",
    "one tag that is mutable, or one that the state does not give, makes the repository mutable",
    "a replica with immutable tags",
    "the prefix of a rule that replicates a bucket, or the folder of what copies it, is the bucket",
    "whoever may delete some objects of a bucket empties it",
    "a bucket that holds code for one and is replicated into that of another is taken for both",
    "a bucket behind an access point, which goes before the bucket does, is taken by its name",
    "a cache with immutable tags",
    "a rule of a cache that is made or changed",
    "an object that exists is replaced without the permission to delete it",
    "a repository of Google that is deleted and not made again",
    "a tag that is made, and not moved, after the setting of the repository is off",
    "the policy of a registry that gives another account what acts on a whole registry",
]


# ---- the places ----------------------------------------------------------------------------------------------
class Place:
    """`path` leads to the attribute from the resource; `make` builds its value from the text of a reference.
    `named`: how the text may name an object, "image", or both. `unset`: its null is what the provider writes for an
    attribute that is not set. `js`: a JSON text. `beside`: resources and settings that go with it."""

    def __init__(self, kind, name, named, path, make=lambda t: t, unset=False, js=False, empty="", beside=None, own=None):
        self.kind, self.name, self.named, self.path, self.make = kind, name, named, path, make
        self.unset, self.js, self.empty, self.beside, self.own = unset, js, empty, beside, own

    def forms(self):
        if self.path is None:
            return ["present"]
        out = ["present", "null", "absent", "withheld", "filled in"]
        out += ["cut", "inner null"] if self.js else []
        out += ["masked"] if not self.js and self.make("x") == "x" else []
        return out + ["empty"] + ["no block", "null for its block"] * any(isinstance(k, int) for k in self.path[1:])


js = lambda shape: lambda t: json.dumps(shape(t))


def script_of(command):
    """A script that runs `command` on a name. What stands before a `|` in the name are lines that come first."""
    def make(t):
        front, _, name = t.rpartition("|")
        return f"#!/bin/bash\nset -e\n{front}{chr(10) * bool(front)}{command.format(name)}\n"
    return make


SCRIPT = script_of("aws s3 cp {} /opt/app\n/opt/app")
GSCRIPT = script_of("gcloud storage cp {} /opt/app\n/opt/app")
PULL = script_of("docker run -d --name web {}")
DIRECT = ["s3", "arn", "bare"]
ANY = ["s3", "arn", "https", "path", "alias", "version"]
OF_GOOGLE = ["gs", "https", "generation"]


def pipeline(source):
    """A pipeline that hands the build something: by its store of artifacts, or by a source action."""
    def make(t):
        bucket, key = (t.split("/", 1) + ["k"])[:2] if source != "image" else ("kept-artifacts", "k")
        first = {"image": {"category": "Source", "provider": "ECR", "configuration": {}},
                 "s3": {"category": "Source", "provider": "S3", "configuration": {"S3Bucket": bucket, "S3ObjectKey": key}},
                 "store": {"category": "Source", "provider": "GitHub", "configuration": {"Owner": "o", "Repo": "r"}}}[source]
        if source == "image":
            name = t.split("/", 1)[1]
            name, _, tag = name.partition(":")
            first["configuration"] = {"RepositoryName": name, "ImageTag": tag or "latest"}
        store = bucket if source == "store" else "kept-artifacts"
        return [res("aws_codepipeline.p", name="p", arn=arn("codepipeline", "p"), region=R, role_arn=given.role_arn("pipe"),
                    artifact_store=[{"type": "S3", "location": store, "encryption_key": [], "region": ""}],
                    stage=[{"name": "s", "action": [{"name": "a", "owner": "AWS", "version": "1", **first}]},
                           {"name": "b", "action": [{"name": "b", "category": "Build", "provider": "CodeBuild", "owner": "AWS", "version": "1",
                                                     "configuration": {"ProjectName": "x"}}]}])]
    return make


def starts(key, member, by):
    """A state machine, a rule or a schedule that starts `key` and puts `member` in place of its own."""
    def make(t):
        call = {key: "x", member: t}
        if by == "states":
            text = json.dumps({"States": {"A": {"Type": "Task", "Parameters": call}}})
            return [res(f"aws_sfn_state_machine.go{key}", name="go", region=R, role_arn=given.role_arn("pipe"), arn=arn("states", "stateMachine:go"), definition=text)]
        text = json.dumps({member[0].lower() + member[1:]: t})
        target = arn("codebuild", "project/x")
        if by == "rule":
            return [res("aws_cloudwatch_event_target.go", rule="r", region=R, arn=target, input=text, role_arn=given.role_arn("pipe"))]
        return [res("aws_scheduler_schedule.go", name="go", region=R, arn=arn("scheduler", "schedule/default/go"),
                    target=[{"arn": target, "input": text, "role_arn": given.role_arn("pipe")}])]
    return make


def places():
    T, D, C = "aws_ecs_task_definition.x", "aws_batch_job_definition.x", "aws_codebuild_project.x"
    for kind in ("task", "service"):
        files = lambda t: [{"name": "c", "image": CLEAN, "environmentFiles": [{"type": "s3", "value": t}]}]
        fire = lambda t: [{"name": "c", "image": CLEAN, "firelensConfiguration": {
            "type": "fluentbit", "options": {"config-file-type": "s3", "config-file-value": t}}}]
        yield Place(kind, "environment file", ["arn"], [T, "container_definitions"], js(files), js=True, empty="[]")
        yield Place(kind, "settings of the log router", ["arn"], [T, "container_definitions"], js(fire), js=True, empty="[]")
        yield Place(kind, "image", "image", [T, "container_definitions"], js(lambda t: [{"name": "c", "image": t}]), js=True, empty="[]")
        yield Place(kind, "image of a sidecar", "image", [T, "container_definitions"],
                    js(lambda t: [{"name": "c", "image": CLEAN}, {"name": "d", "image": t, "essential": False}]), js=True, empty="[]")
    yield Place("express", "image", "image", ["aws_ecs_express_gateway_service.x", "primary_container", 0, "image"])
    job = {"jobRoleArn": given.role_arn("run")}
    yield Place("batch", "image", "image", [D, "container_properties"], js(lambda t: {"image": t, **job}), js=True, empty="{}")
    yield Place("batch ecs", "image", "image", [D, "ecs_properties"], js(lambda t: {"taskProperties": [
        {"taskRoleArn": job["jobRoleArn"], "containers": [{"name": "c", "image": CLEAN}, {"name": "d", "image": t}]}]}), js=True, empty="{}")
    yield Place("batch node", "image", "image", [D, "node_properties"], js(lambda t: {"nodeRangeProperties": [
        {"targetNodes": "0:", "container": {"image": t, **job}}]}), js=True, empty="{}")
    for key in ("containers", "init_containers"):
        yield Place("batch eks", "image in " + key, "image", [D, "eks_properties", 0, "pod_properties", 0, key, 0, "image"])
    script = lambda make=SCRIPT: lambda t: b64(make(t))
    for name, named, make in (("object in the user data", ["s3"], SCRIPT), ("image in the user data", "image", PULL)):
        yield Place("instance", name, named, ["aws_instance.x", "user_data"], make, unset=True)
        yield Place("group", name, named, ["aws_launch_template.t", "user_data"], script(make), unset=True)
        yield Place("old group", name, named, ["aws_launch_configuration.t", "user_data"], make, unset=True)
        yield Place("job on a host", name, named, ["aws_launch_template.t", "user_data"], script(make), unset=True)
    source = lambda t: [{"type": "S3", "location": t, "buildspec": SPEC}]
    yield Place("build", "source", DIRECT, [C, "source", 0, "location"])
    yield Place("build", "sources", DIRECT, [C, "source"], source, empty=[])
    yield Place("build", "secondary source", DIRECT, [C, "secondary_sources", 0, "location"], own={"type": "S3", "source_identifier": "b"})
    yield Place("build", "build specification", ["arn"], [C, "source", 0, "buildspec"], unset=True)
    yield Place("build", "command of the build specification", ["s3"], [C, "source", 0, "buildspec"],
                lambda t: f"version: 0.2\nphases:\n  build:\n    commands:\n      - aws s3 cp {t} . && sh app\n", unset=True)
    yield Place("build", "cache", ["bare"], [C, "cache"], lambda t: [{"type": "S3", "location": t, "modes": []}], unset=True, empty=[])
    yield Place("build", "image", "image", [C, "environment", 0, "image"])
    yield Place("build", "image of the build specification", "image", [C, "source", 0, "buildspec"],
                lambda t: f"version: 0.2\nphases:\n  build:\n    commands:\n      - docker run {t}\n", unset=True)
    for source in ("store", "s3", "image"):
        yield Place("build", f"pipeline, {source}", "image" if source == "image" else ["bare"], None, beside=pipeline(source))
    for by in ("states", "rule", "schedule"):
        yield Place("build", f"another source by {by}", ["bare"], None, beside=starts("ProjectName", "SourceLocationOverride", by))
        yield Place("build", f"another image by {by}", "image", None, beside=starts("ProjectName", "ImageOverride", by))
    J = "aws_glue_job.x"
    yield Place("glue", "script", ["s3"], [J, "command", 0, "script_location"])
    yield Place("glue", "files", ["s3"], [J, "default_arguments"], lambda t: {"--extra-py-files": "s3://kept-artifacts/a.py," + t}, unset=True, empty={})
    yield Place("glue", "fixed jars", ["s3"], [J, "non_overridable_arguments"], lambda t: {"--extra-jars": t}, unset=True, empty={})
    yield Place("glue", "files of a trigger", ["s3"], ["aws_glue_trigger.t", "actions", 0, "arguments"], lambda t: {"--extra-files": t}, unset=True, empty={})
    yield Place("glue", "files of a start", ["s3"], None, beside=lambda t: starts("JobName", "Arguments", "states")({"--scriptLocation": t}))
    yield Place("glue", "driver of a connection", ["s3"], ["aws_glue_connection.c", "connection_properties"], lambda t: {"JDBC_DRIVER_JAR_URI": t}, unset=True, empty={})
    yield Place("stack", "template", ["https", "path", "version"], ["aws_cloudformation_stack.x", "template_url"], unset=True)
    pods = lambda t: [{"template": [{"spec": [{"container": [{"name": "c", "image": t, "args": [], "command": [], "env": []}], "init_container": []}]}]}]
    for kind in ("eks", "gke"):
        yield Place(kind, "image of a workload", "image", ["kubernetes_deployment_v1.d", "spec"], pods, empty=[])
    S, O = "google_cloud_run_v2_service.x", "google_cloud_run_v2_job.x"
    mount = lambda t: [{"name": "v", "secret": [], "gcs": [{"bucket": t, "read_only": True}]}]
    yield Place("run", "image", "image", [S, "template", 0, "containers", 0, "image"])
    yield Place("run", "image of a sidecar", "image", [S, "template", 0, "containers", 1, "image"])
    yield Place("run", "source", OF_GOOGLE, [S, "build_config", 0, "source_location"], unset=True)
    yield Place("run", "volume", ["name"], [S, "template", 0, "volumes"], mount, unset=True, empty=[])
    yield Place("run job", "image", "image", [O, "template", 0, "template", 0, "containers", 0, "image"])
    yield Place("run job", "volume", ["name"], [O, "template", 0, "template", 0, "volumes"], mount, unset=True, empty=[])
    I, M, Y = "google_compute_instance.x", "google_compute_instance_template.t", "google_compute_region_instance_group_manager.x"
    url = lambda t: {"startup-script-url": t}
    for kind, at in (("vm", I), ("mig", M)):
        yield Place(kind, "URL of the script", OF_GOOGLE, [at, "metadata"], url, unset=True, empty={})
        yield Place(kind, "object in the script", ["gs"], [at, "metadata_startup_script"], GSCRIPT, unset=True)
        yield Place(kind, "image in the script", "image", [at, "metadata_startup_script"], PULL, unset=True)
        yield Place(kind, "container of the metadata", "image", [at, "metadata"], lambda t: {"gce-container-declaration": f"spec:\n  containers:\n  - image: {t}\n"}, unset=True, empty={})
        yield Place(kind, "script of the project", OF_GOOGLE, ["google_compute_project_metadata.m", "metadata"], url, empty={})
        yield Place(kind, "item of the project", ["gs"], ["google_compute_project_metadata_item.i", "value"], own={"key": "startup-script-url"})
    yield Place("mig", "script of every instance", OF_GOOGLE, [Y, "all_instances_config", 0, "metadata"], url, unset=True, empty={})
    yield Place("mig", "script of one instance", OF_GOOGLE, ["google_compute_region_per_instance_config.i", "preserved_state", 0, "metadata"], url, unset=True, empty={})
    A, K = "google_composer_environment.x", "google_container_cluster.x"
    yield Place("composer", "folder", ["gs"], [A, "config", 0, "dag_gcs_prefix"])
    yield Place("composer", "bucket", ["name"], [A, "storage_config", 0, "bucket"])
    yield Place("gke", "script of the nodes", OF_GOOGLE, [K, "node_config", 0, "metadata"], url, unset=True, empty={})


PLACES = list(places())
FORMS = [(p, f) for p in PLACES for f in p.forms()]
GOOGLE = {"run", "run job", "vm", "mig", "composer", "gke"}
KINDS = sorted({p.kind for p in PLACES})
# Kinds that share a resource are not in one state.
FAMILY = {"task": "ecs", "service": "ecs", "group": "template", "job on a host": "batch", "old group": "template", "batch": "batch", "batch ecs": "batch",
          "batch node": "batch", "batch eks": "batch", "vm": "vm", "mig": "vm", "gke": "vm"}
# What runs in them has a role of its own, or none; the check asks for the cluster alone. A task that starts by itself
# has the role of its definition.
NO_ROLE = {"eks", "gke", "batch eks", "job on a host"}
FORBIDDEN = {("template", "batch")}

TAGS = ["v1", "dev-2", None]
FILTERS = ["v*", "dev-*"]
# What a lifecycle policy deletes, or moves to the archive.
LIVES = ["any", "tagged", "untagged", "archive"]
STYLES = ["a variable", "variables"]
# What a bucket keeps, and what the rules of its lifecycle remove.
KEEPS = [None, "Suspended", "Enabled"]
RULES = {False: [None, "expires", "old", "marks", "off"], True: [None, "expires", "archive"]}
# What copies one bucket into another, and how it names them.
COPIERS = {False: ["rule", "rule", "task", "task by a point", "task by a host"], True: ["job", "job that goes on"]}
REGIONAL = f"code-{HOME}-{R}-an"


# ---- the world -----------------------------------------------------------------------------------------------
def make(rng, forced):
    may, pick = lambda p: rng.random() < p, rng.choice
    google = forced[0].kind in GOOGLE if forced else may(0.45)
    sure = not forced and may(0.4)
    w = {"google": google, "sure": sure, "wider": set()}
    homes = [(PA, G), (PA, G2), (PB, G)] if google else [(HOME, R), (HOME, R2), (FAR, R)]
    shown = lambda p=0.8: sure or may(p)
    w["buckets"] = [{"name": n, "at": homes[0] if sure and not google else pick(homes[::2]), "in": shown(), "hidden": not sure and may(0.1), "grants": [],
                     "keeps": None if google else pick(KEEPS), "rules": pick(RULES[google] + [None] * 3)}
                    for n in rng.sample(["code-a", "code-a-old", "kept-artifacts-2", "assets.example.com"] + ([] if google else [REGIONAL]), pick([1, 2, 2]))]
    w["repos"] = []
    for spot in rng.sample(homes, pick([1, 2, 2, 3])):
        for name in rng.sample(["web", "team/web", "api"] if not google else ["web", "api", "gcr.io"], pick([1, 1, 2])):
            if name == "gcr.io":
                spot = (spot[0], "us")
            if any(r["at"] == spot and r["name"] == name for r in w["repos"]):
                continue
            repo = {"name": name, "at": spot, "public": False, "in": shown(), "grants": [], "up": [],
                    "setting": pick(["MUTABLE", "MUTABLE", "IMMUTABLE", "IMMUTABLE", "MUTABLE_WITH_EXCLUSION", "IMMUTABLE_WITH_EXCLUSION"][: 4 if google else 6]),
                    "filters": [], "hidden": None if sure else pick([None, None, None, "setting null", "setting absent", "place null", "arn null"])}
            if repo["setting"].endswith("EXCLUSION"):
                repo["filters"] = [pick(FILTERS)]
            w["repos"].append(repo)
    if not google and may(0.25):
        w["repos"].append({"name": "pub", "at": (HOME, "us-east-1"), "public": True, "in": shown(), "grants": [], "setting": "MUTABLE", "filters": [], "hidden": None, "up": []})
    w["replication"] = w["cache"] = None
    if not google and may(0.4):
        src, dst = rng.sample([R, R2], 2)
        w["replication"] = {"from": (HOME, src), "to": (HOME, dst), "prefix": pick([None, "we", "x"])}
    if not google and may(0.3) and any(not r["public"] for r in w["repos"]):
        up = pick([r for r in w["repos"] if not r["public"] and r["name"] != "api"] or [None])
        if up:
            w["cache"] = {"at": (HOME, R), "prefix": "mirror", "of": up["at"]}
    if google and may(0.4) and len(w["repos"]) > 1:
        a, b = rng.sample(w["repos"], 2)
        if a["name"] != "gcr.io":
            a.update(mode=pick(["virtual", "remote"]), up=[b], setting="MUTABLE")
    for repo in w["repos"]:
        if not google and not repo["public"] and may(0.35):
            repo["life"] = pick(LIVES)
    w["copy"] = None
    if len(w["buckets"]) == 2 and may(0.6):
        a, b = rng.sample(w["buckets"], 2)
        by = pick(COPIERS[google])
        # A task has no setting that stops it.
        w["copy"] = {"from": a, "to": b, "on": may(0.8) or by.startswith("task"), "prefix": pick([None, None, "lib/"]), "inline": may(0.3), "by": by}
    computes, families = [], set()
    kinds = [k for k in KINDS if (k in GOOGLE) == google]
    if forced:
        computes, families = [forced[0].kind], {FAMILY.get(forced[0].kind, forced[0].kind)}
    for _ in range(pick([1, 2, 2, 3])):
        kind = pick(kinds)
        family = FAMILY.get(kind, kind)
        if family in families or any({family, f} == set(x) for f in families for x in FORBIDDEN):
            continue
        computes.append(kind)
        families.add(family)
    w["compute"] = []
    for i, kind in enumerate(computes):
        own, used = [], set()
        mine = [p for p in PLACES if p.kind == kind]
        first = [forced[0]] if forced and i == 0 else []
        for p in first + rng.sample(mine, min(len(mine), pick([1, 1, 2]))):
            tops = {tuple(p.path[:2])} if p.path else {("beside", p.name.split(",")[0] if "pipeline" in p.name else "start")}
            tops |= {("codebuild source",)} if p.kind == "build" and (p.path[1] == "source" if p.path else "pipeline" in p.name) else set()
            tops |= {("start of the script",)} if p.kind in ("vm", "mig") and p.path[0] in ("google_compute_instance.x", "google_compute_instance_template.t") else set()
            tops |= {("folder of the DAGs",)} if p.kind == "composer" else set()
            if tops & used:
                continue
            ref = refer(rng, w, p)
            if ref is None:
                continue
            used |= tops
            form = forced[1] if first and p is first[0] and not own else "present" if sure else pick(p.forms() + ["present"] * 6)
            own.append({"place": p, "form": form, "style": pick([None, *STYLES]) if in_shell(p) else None, **ref})
        w["compute"].append({"kind": kind, "name": f"r{i}", "plants": own, "grants": []})
    grant(rng, w)
    w["blind"] = set()
    w["veils"] = random.Random(rng.random())
    return w


def refer(rng, w, p):
    """What the place names: {"of": the bucket or the repository, "how", "text", "tag"}; `of` None is nothing that the
    attacker writes."""
    pick = rng.choice
    if p.named != "image":
        b, how, key = pick(w["buckets"]), pick(p.named), pick(["app", "lib/app"])
        n, at = b["name"], b["at"][1] if not w["google"] else ""
        text = {"s3": f"s3://{n}/{key}", "arn": f"arn:aws:s3:::{n}/{key}", "bare": f"{n}/{key}", "name": n, "gs": f"gs://{n}/{key}",
                "https": f"https://storage.googleapis.com/{n}/{key}" if w["google"] else f"https://{n}.s3.{at}.amazonaws.com/{key}",
                "path": f"https://s3.{at}.amazonaws.com/{n}/{key}", "alias": f"s3://{n[:6]}-xyz-s3alias/{key}",
                "generation": f"gs://{n}/{key}#1712345678901234", "version": f"https://{n}.s3.{at}.amazonaws.com/{key}?versionId=abc123"}[how]
        if p.name == "source" and how == "generation" and p.kind == "run":
            how, text = "gs", f"gs://{n}/{key}"
        return {"of": b, "how": how, "text": text, "key": key, "fixed": how in ("generation", "version")}
    how, tag = pick(["tag", "tag", "tag", "no tag", "digest", "tag and digest", "hub"]), pick(TAGS[:2])
    if how == "hub" or not w["repos"]:
        return {"of": None, "how": "hub", "text": pick(["nginx:1.27", "docker.io/library/nginx", "ghcr.io/o/r:1"]), "fixed": False} if "pipeline" not in p.name else None
    repos = [r for r in w["repos"] if "pipeline" not in p.name or r["at"] == (HOME, R) and not r["public"]]
    if not repos:
        return None
    r = pick(repos)
    base, cached = address(r), None
    if w["cache"] and r["at"] == w["cache"]["of"] and not r["public"] and rng.random() < 0.5 and "pipeline" not in p.name:
        base, cached, how = f"{HOME}.dkr.ecr.{R}.amazonaws.com/mirror/{r['name']}", True, how + " through a cache"
    elif not w["google"] and not r["public"] and rng.random() < 0.15 and "pipeline" not in p.name and "the" not in p.name.split():
        base = f"{r['at'][0]}.dkr-ecr.{r['at'][1]}.on.aws/{r['name']}"
    digest = "@sha256:" + "0f" * 32
    text = base + ({"tag": f":{tag}", "no tag": "", "digest": digest, "tag and digest": f":{tag}{digest}"}[how.split(" through")[0]])
    if "pipeline" in p.name and "digest" in how:
        return None
    return {"of": r, "how": how, "text": text, "tag": "latest" if how.startswith("no tag") else tag, "fixed": "digest" in how, "cached": cached}


def address(r):
    if r["public"]:
        return "public.ecr.aws/x1y2/pub"
    if r["name"] == "gcr.io":
        return f"gcr.io/{r['at'][0]}/app"
    if r["at"][0] in (PA, PB):
        return f"{r['at'][1]}-docker.pkg.dev/{r['at'][0]}/{r['name']}/app"
    return f"{r['at'][0]}.dkr.ecr.{r['at'][1]}.amazonaws.com/{r['name']}"


PUSH = "ecr:PutImage"
DROP = "s3:DeleteBucket"
REGISTRY = ["ecr:PutRegistryPolicy", "ecr:CreatePullThroughCacheRule"]
AWS_ACTS = {
    "bucket": ["s3:PutObject", "s3:PutObject", "s3:GetObject", "s3:PutBucketPolicy", "s3:ListBucket", DROP, DROP, DROP, "s3:DeleteObject", "s3:DeleteObject",
               "s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration"],
    "repo": [PUSH, PUSH, PUSH, "ecr:BatchDeleteImage", "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:DeleteRepository", "ecr:CreateRepository",
             "ecr:SetRepositoryPolicy", "ecr:BatchGetImage", "ecr:UploadLayerPart", "ecr:PutRegistryPolicy", "ecr:CreatePullThroughCacheRule"],
    "public": ["ecr-public:PutImage", "ecr-public:PutImage", "ecr-public:SetRepositoryPolicy", "ecr-public:BatchDeleteImage", PUSH],
}
AR = "artifactregistry."
UPLOAD = AR + "repositories.uploadArtifacts"
GOOGLE_ACTS = {
    "bucket": ["storage.objects.create", "storage.objects.create", "storage.objects.delete", "storage.objects.get", "storage.buckets.setIamPolicy", "storage.buckets.delete", "storage.buckets.delete",
               "storage.buckets.update"],
    "repo": [UPLOAD, UPLOAD, AR + "tags.create", AR + "tags.update", AR + "tags.delete", AR + "repositories.update", AR + "repositories.delete",
             AR + "repositories.setIamPolicy", AR + "repositories.downloadArtifacts", AR + "versions.delete"],
}


def grant(rng, w):
    """What the attacker and the role of each compute may do. A grant: (effect, actions, on)."""
    may, pick = lambda p: rng.random() < p, rng.choice
    acts = GOOGLE_ACTS if w["google"] else AWS_ACTS
    atk = {"name": "atk", "grants": [], "at": pick([PA, PA, PB]) if w["google"] else pick([HOME, HOME, FAR])}
    w["atk"] = atk
    for c in w["compute"]:
        c["at"] = PA if w["google"] else HOME
    targets = [("bucket", b) for b in w["buckets"]] + [("public" if r["public"] else "repo", r) for r in w["repos"]]
    named = [(("bucket" if x["place"].named != "image" else "public" if x["of"]["public"] else "repo"), x["of"]) for c in w["compute"] for x in c["plants"] if x["of"]]
    for who, count in [(atk, pick([1, 2, 3]))] + [(c, pick([0, 1, 1, 2])) for c in w["compute"]]:
        for _ in range(count):
            kind, on = pick(named if named and may(0.7) else targets)
            some = rng.sample(acts[kind], pick([1, 2, 3]))
            wide = pick(["it", "it", "it", "all", "prefix"])
            if w["google"]:
                who["grants"].append((some, on if wide == "it" else ("project", on["at"][0])))
                continue
            by = pick(["own", "own", "own", "theirs", "both", "registry"])
            by = "both" if by in ("own", "theirs") and who["at"] != on["at"][0] and may(0.6) else by
            if by == "registry" and kind != "repo":
                by = "both"
            if by in ("own", "both", "registry") and not (by == "registry" and may(0.5)):
                who["grants"].append(("Allow", some, "*" if wide == "all" else resource(kind, on, wide)))
            if by in ("theirs", "both"):
                # What acts on the whole registry no policy of a repository gives.
                on["grants"].append((who["name"], [a for a in some if a not in REGISTRY] or ["ecr:DescribeImages"]))
            if by == "registry":
                w.setdefault("registries", []).append({"at": on["at"], "who": who["name"], "acts": some, "on": resource("repo", on, wide if wide != "all" else "it")})
        if not w["google"] and may(0.15):
            who["grants"].append(("Deny", [pick(acts["repo"] + acts["bucket"])], "*"))


def resource(kind, on, wide="it"):
    if kind == "bucket":
        return [f"arn:aws:s3:::{on['name']}", f"arn:aws:s3:::{on['name']}/" + ("*" if wide != "prefix" else "lib/*")]
    account, region = on["at"]
    service, region = ("ecr-public", "") if kind == "public" else ("ecr", region)
    name = on["name"] if wide != "prefix" else on["name"][:2] + "*"
    return [f"arn:aws:{service}:{region}:{account}:repository/{name}"]


# ---- who gets into what ---------------------------------------------------------------------------------------
class Aws:
    def __init__(self, w, rule, missed=True):
        self.w, self.rule, self.missed = w, rule, missed

    def may(self, who, action, on, at, policy, registry=None):
        """`on`: the ARN, `at`: its account, `policy`: the grants beside it."""
        if not self.missed and on in self.w["blind"]:
            policy, registry = [], None
        hits = lambda acts, res: action in acts and (res == "*" or any(fnmatch.fnmatchcase(on, x) or (self.rule and x.startswith(on)) for x in res))
        if not self.rule and any(e == "Deny" and hits(a, r) for e, a, r in who["grants"]):
            return False
        own = any(e == "Allow" and hits(a, r) for e, a, r in who["grants"])
        theirs = any(n == who["name"] and action in a for n, a in policy)
        theirs = theirs or any(x["at"] == registry and x["who"] == who["name"] and hits(x["acts"], x["on"]) for x in self.w.get("registries", []))
        if self.rule and on.startswith("arn:aws:s3:"):
            return own or theirs
        return own and theirs if who["at"] != at else own or theirs

    def writes(self, who, b, key):
        arn_of = f"arn:aws:s3:::{b['name']}"
        # The one policy beside a bucket names the bucket and all its objects.
        put = any(self.may(who, "s3:PutObject", f"{arn_of}/{k}", b["at"][0], b["grants"]) for k in ((key, "lib/app") if self.rule else (key,)))
        return put or self.may(who, "s3:PutBucketPolicy", arn_of, b["at"][0], b["grants"])

    def takes(self, who, b, how):
        """Whether `who` empties and deletes the bucket, whose name then anyone may take."""
        arn_of, may = f"arn:aws:s3:::{b['name']}", lambda a, on: self.may(who, a, on, b["at"][0], b["grants"])
        if b["name"] == REGIONAL or (how == "alias" and not self.rule) or not may(DROP, arn_of):
            return False
        stays = b["keeps"] == "Enabled" and b["rules"] != "old"
        each = lambda a: (any if self.rule else all)(may(a, f"{arn_of}/{k}") for k in ("app", "lib/app"))
        return ((b["rules"] == "expires" or each("s3:DeleteObject")) and not stays) or each("s3:DeleteObjectVersion") or may("s3:PutLifecycleConfiguration", arn_of)

    def moves(self, who, r, tag):
        """Whether `who` puts another image behind the tag."""
        name = resource("public" if r["public"] else "repo", r)[0]
        may = lambda a: self.may(who, a, name, r["at"][0], r["grants"], None if r["public"] else r["at"])
        front = "ecr-public:" if r["public"] else "ecr:"
        # An action on the registry of the caller. The wider reading lets the policy of another registry give it there.
        registry = lambda a: not r["public"] and (who["at"] == r["at"][0] and self.may(who, a, "*registry*", r["at"][0], []) or self.rule and any(
            x["at"] == r["at"] and x["who"] == who["name"] and a in x["acts"] for x in self.w.get("registries", [])))
        if may(front + "SetRepositoryPolicy") or registry("ecr:PutRegistryPolicy"):
            return True
        if may(front + "PutImage"):
            if self.is_mutable(r, tag):
                return True
            if any(may("ecr:" + a) for a in ("BatchDeleteImage", "PutImageTagMutability", "PutLifecyclePolicy")) or (may("ecr:DeleteRepository") and may("ecr:CreateRepository")):
                return True
        return self.rule and registry("ecr:CreatePullThroughCacheRule") and self.is_mutable(r, tag)

    def is_mutable(self, r, tag):
        if self.rule and any(mutable(r, t) for t in self.used(r)):
            return True
        # What a cluster runs of it has any tag, and a name in a script may have one beside it.
        bare = any(x["of"] is r and x["how"].startswith("no tag") and is_script(x["place"]) for _, x in plants_of(self.w))
        if self.rule and (bare or any(c["kind"] == "eks" for c in self.w["compute"])) and r["setting"] != "IMMUTABLE":
            return True
        return mutable(r, tag)

    def used(self, r):
        """The tags by which something runs what `r` holds, also as it is in a replica of it."""
        copies = [d for d in self.w["repos"] if d is not r and any(s is r for s, _ in self.feeds(d, "x"))]
        return [t for d in [r, *copies] for t in used_tags(self.w, d)]

    def feeds(self, r, tag):
        """The repositories from which the tag of `r` is filled: (repository, tag)."""
        x = self.w["replication"]
        if x and x["to"] == r["at"] and r["name"].startswith(x["prefix"] or "") and (self.rule or mutable(r, tag)):
            yield from ((s, tag) for s in self.w["repos"] if s["at"] == x["from"] and s["name"] == r["name"] and not s["public"])


class Google:
    def __init__(self, w, rule, missed=True):
        self.w, self.rule = w, rule

    def may(self, who, permission, on):
        return any(permission in acts and (at is on or at == ("project", on["at"][0])) for acts, at in who["grants"])

    def writes(self, who, b, key):
        may = lambda p: self.may(who, "storage." + p, b)
        return may("buckets.setIamPolicy") or (may("objects.create") and (self.rule or may("objects.delete")))

    def takes(self, who, b, how):
        may = lambda p: self.may(who, "storage." + p, b)
        # Nobody here has proved that a domain is theirs.
        return "." not in b["name"] and may("buckets.delete") and (b["rules"] == "expires" or may("objects.delete") or may("buckets.update"))

    def moves(self, who, r, tag):
        may = lambda p: self.may(who, AR + p, r)
        if may("repositories.setIamPolicy"):
            return True
        if r.get("mode"):
            # Its own upstreams are what fills it.
            return may("repositories.update")
        # Whoever uploads names the tag of the image; a tag alone goes to another image of the repository.
        freed = any(may(p) for p in ("tags.delete", "versions.delete", "repositories.delete"))
        moved = may("repositories.uploadArtifacts") or may("tags.update") or (may("tags.create") and (freed or self.rule and not mutable(r, tag)))
        return moved and (mutable(r, tag) or may("repositories.update") or (may("repositories.delete") and self.rule))

    def feeds(self, r, tag):
        yield from ((u, tag) for u in r["up"])


def in_shell(p):
    return "in the user data" in p.name or "in the script" in p.name


def styled(x):
    """The name as a script gives it by variables, whose lines come first."""
    text = x["text"]
    if not x["style"] or "/" not in text:
        return text
    scheme, _, rest = text.rpartition("://")
    scheme += "://" * bool(scheme)
    host, rest = rest.split("/", 1)
    if x["style"] == "a variable":
        return f"SRC={host}|{scheme}$SRC/{rest}"
    return f'A="{host}"\nexport ALL={scheme}$A/{rest}|"${{ALL}}"'


def is_script(p):
    return p.make("x") != "x" and any(x in p.name for x in ("script", "user data", "command", "build spec"))


def mutable(r, tag):
    # Whoever pushes may also give the image a tag that the rule names.
    if r.get("life") in ("any", "tagged"):
        return True
    excluded = any(fnmatch.fnmatchcase(tag, f) for f in r["filters"])
    return r["setting"].startswith("MUTABLE") != excluded


def plants_of(w):
    return [(c, x) for c in w["compute"] for x in c["plants"]]


def used_tags(w, r):
    return [x["tag"] for _, x in plants_of(w) if x["of"] is r and "tag" in x and not x["fixed"]]


def reached(w, rule=False, missed=False):
    """The computes that the attacker writes. `missed`: with what the import may miss. `rule`: as wide as the memo."""
    see = (Google if w["google"] else Aws)(w, rule, missed)
    holders, taken = [w["atk"]], []

    def tagged(r, tag, seen=()):
        if id(r) in seen or (not missed and is_out(r)):
            return False
        return any(see.moves(h, r, tag) for h in holders) or any(tagged(s, t, (*seen, id(r))) for s, t in see.feeds(r, tag))

    def copied(b, key):
        """The bucket whose objects are copied into `b`."""
        c = w["copy"]
        if c and c["on"] and c["to"] is b and (rule or key.startswith(c["prefix"] or "")) and (missed or c["from"]["in"] and c["from"]["hidden"] is not True):
            yield c["from"]

    def written(x):
        if x["of"] is None or x["fixed"] or (not missed and miss(w, x)):
            return False
        if x["place"].named != "image":
            sources = list(copied(x["of"], x["key"]))
            # The rule of a bucket goes with it, and a task or a job copies the next one of that name.
            by_rule = lambda b: w["copy"]["by"] == "rule" and not (rule and any(y["of"] is b for _, y in plants_of(w)))
            named = [(x["of"], x["how"])] + [(b, "copy") for b in sources if not by_rule(b)]
            return any(see.writes(h, b, x["key"]) for h in holders for b in [x["of"], *sources]) or any(see.takes(h, b, how) for h in holders for b, how in named)
        if x.get("cached"):
            local = next((r for r in w["repos"] if r["at"] == (HOME, R) and r["name"] == "mirror/" + x["of"]["name"]), None)
            return tagged(x["of"], x["tag"]) or bool(local and tagged(local, x["tag"]))
        return tagged(x["of"], x["tag"])

    # What a cluster runs, by the wider reading: each image of the state.
    anything = lambda c: rule and c["kind"] in ("eks", "gke") and any(see.moves(h, r, t) for h in holders for r in w["repos"] for t in ("v1", "dev-2", "latest"))
    while True:
        new = [c for c in w["compute"] if c not in taken and (anything(c) or any(written(x) for x in c["plants"]))]
        if not new:
            return taken
        taken += new
        holders += [c for c in new if rule or c["kind"] not in NO_ROLE]


def is_out(r):
    return not r["in"]


def miss(w, x):
    """The entry of MISSES by which the import may not see what `x` names, or None."""
    p, form = x["place"], x["form"]
    if form == "empty":
        return "empty"
    # A block that everything of its kind has is not one that is not set.
    if p.unset and (form == "null" or form == "null for its block" and p.path[1] not in ("source", "template")):
        return "hidden and outside" if x["of"] and is_out(x["of"]) else "null"
    if x["of"] and x["of"]["in"] and x["of"].get("hidden") is True:
        return "unnamed"
    if form == "present" and x["of"] and is_out(x["of"]):
        return "outside"
    # A run may name what the state does not hold, and the state that hides the name does not say so.
    if x["of"] and is_out(x["of"]):
        return "hidden and outside"
    return None


# ---- the state -------------------------------------------------------------------------------------------------
def clean(state):
    """Gives each container of the empty compute an image that nobody replaces, and each build a source."""
    for r in state:
        v, t = r["values"], r["type"]
        if t == "aws_ecs_express_gateway_service":
            v["primary_container"][0]["image"] = CLEAN
        if t == "aws_codebuild_project":
            v["environment"][0].update(image=CLEAN, type="LINUX_CONTAINER")
            v.update(cache=[], source=[{"type": "GITHUB", "location": GIT, "buildspec": SPEC}], secondary_sources=[], source_version="", file_system_locations=[])
        if t == "aws_glue_job":
            v["command"] = [{"name": "glueetl", "script_location": "s3://kept-artifacts/job.py"}]
        if t == "aws_cloudformation_stack":
            v["template_url"] = None
        if t in ("google_cloud_run_v2_service", "google_cloud_run_v2_job"):
            inner = v["template"][0] if "service" in t else v["template"][0]["template"][0]
            for c in inner["containers"]:
                c["image"] = CLEAN
            if "service" in t:
                v["build_config"] = [{"environment_variables": {}, "source_location": None}]
        if t == "google_composer_environment":
            v["config"][0]["dag_gcs_prefix"] = "gs://kept-artifacts/dags"
            v["storage_config"] = []
        if t == "aws_ecs_task_definition":
            v["container_definitions"] = json.dumps([{"name": "c", "image": CLEAN}])
        if t == "aws_batch_job_definition":
            v["parameters"] = {}
    return state


def filled(w, p, style=None):
    """A name that a run fills in. In a script it stands in the form of what it names."""
    if style:
        # Another bucket that the script does name says nothing of this one.
        return "|$IMAGE" if p.named == "image" else f"LOG={w['buckets'][0]['name']}|{'gs' if w['google'] else 's3'}://${{WHICH}}/app"
    if not is_script(p):
        return "${WHICH}"
    if p.named != "image":
        return "gs://${WHICH}/app" if w["google"] else "s3://${WHICH}/app"
    return "asia-northeast1-docker.pkg.dev/${PROJECT}/web/app:v1" if w["google"] else "${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${NAME}:v1"


def resources(w, c):
    kind = c["kind"]
    out = {r["address"]: r for r in clean(given.compute(kind))}
    D = "aws_batch_job_definition.x"
    if kind.startswith("batch") or kind == "job on a host":
        run = given.role_arn("run")
        plain = {"image": CLEAN, "jobRoleArn": run}
        base = {"batch": ("container_properties", plain), "job on a host": ("container_properties", plain),
                "batch ecs": ("ecs_properties", {"taskProperties": [{"taskRoleArn": run, "containers": [{"name": "c", "image": CLEAN}]}]}),
                "batch node": ("node_properties", {"nodeRangeProperties": [{"targetNodes": "0:", "container": plain}]})}.get(kind)
        empty = {"env": [], "args": [], "command": [], "image": CLEAN, "name": "c"}
        out[D]["values"].update({base[0]: json.dumps(base[1])} if base else {"eks_properties": [{"pod_properties": [{"containers": [empty], "init_containers": [dict(empty)]}]}]})
    for x in c["plants"]:
        p, form = x["place"], x["form"]
        if p.path is None:
            for r in p.beside(x["text"]):
                out[r["address"]] = r
            if "pipeline" in p.name:
                out["aws_codebuild_project.x"]["values"]["source"][0].update(type="CODEPIPELINE", location=None)
            continue
        values = out[p.path[0]]["values"]
        if p.kind == "build" and p.path[1] == "source" and p.name == "source":
            values["source"][0].update(type="S3")
        if p.kind == "composer" and p.name == "bucket":
            values["config"][0].pop("dag_gcs_prefix", None)
            values["storage_config"] = [{"bucket": ""}]
        value = {"present": lambda: p.make(styled(x)), "empty": lambda: p.empty, "cut": lambda: p.make(x["text"])[:-9], "masked": lambda: "*****",
                 "inner null": lambda: p.make(None), "filled in": lambda: p.make(filled(w, p, x["style"]))}.get(form, lambda: None)()
        if p.kind == "composer" and p.name == "folder" and form != "present":
            values["storage_config"] = []
        given.put(values, p.path[1:], value, form)
        if p.own:
            at = values
            for k in p.path[1:-1]:
                at = at[k]
            at.update(p.own)
            at.setdefault("buildspec", SPEC) if p.kind == "build" else None
        if form == "withheld":
            marks = True
            for key in reversed(p.path[1:]):
                marks = [{}] * key + [marks] if isinstance(key, int) else {key: marks}
            out[p.path[0]]["sensitive_values"] = given.both(out[p.path[0]].get("sensitive_values", {}), marks)
        if form == "no block":
            del values[p.path[1]]
        if form == "null for its block":
            values[p.path[1]] = None
    text = json.dumps(list(out.values()))
    mine = c["name"]
    for old, new in (("role/run", f"role/{mine}"), ("instance-profile/run", f"instance-profile/{mine}"), ("run@", f"{mine}@"),
                     ('"iam_instance_profile": "run"', f'"iam_instance_profile": "{mine}"')):
        text = text.replace(old, new)
    # One service of ECS and one job of Google are alike in name only.
    return json.loads(text)


def state_of(w):
    out, seen = {}, Counter()
    for c in w["compute"]:
        for r in resources(w, c):
            out.setdefault(r["address"], r)
        for x in c["plants"]:
            p = x["place"]
            seen[f"{p.kind}: {p.name}, {x['form']}"] += 1
            seen["way " + x["how"]] += 1
            seen[f"script with {x['style']}"] += x["style"] is not None and x["form"] in ("present", "filled in")
    for r in w["repos"]:
        seen[f"lifecycle {r.get('life')}"] += r["in"]
    if w["copy"]:
        by, on = w["copy"]["by"], "on" if w["copy"]["on"] else "off"
        seen[f"bucket that is replicated, {on}, {'inline' if w['copy']['inline'] else 'apart'}" if by == "rule" else f"bucket that a {by} copies, {on}"] += 1
    for b in w["buckets"]:
        seen[f"bucket that keeps {b['keeps']}, with the rule {b['rules']}"] += b["in"]
    out = list(out.values())
    out += (google_side if w["google"] else aws_side)(w)
    seen += veil(w, out)
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}, seen


# What else tells where an image comes from or who may push it, and is hidden now and then: null or left out.
VEILS = [("aws_ecr_replication_configuration", ["replication_configuration"]), ("aws_ecr_replication_configuration", ["replication_configuration", 0, "rule"]),
         ("aws_ecr_replication_configuration", ["replication_configuration", 0, "rule", 0, "destination"]),
         ("aws_ecr_replication_configuration", ["replication_configuration", 0, "rule", 0, "repository_filter"]),
         ("aws_ecr_replication_configuration", ["replication_configuration", 0, "rule", 0, "destination", 0, "region"]),
         ("aws_ecr_replication_configuration", ["replication_configuration", 0, "rule", 0, "destination", 0, "registry_id"]),
         ("aws_ecr_pull_through_cache_rule", ["upstream_registry_url"]), ("aws_ecr_pull_through_cache_rule", ["ecr_repository_prefix"]),
         ("aws_ecr_pull_through_cache_rule", ["upstream_repository_prefix"]), ("aws_ecr_repository", ["image_tag_mutability_exclusion_filter"]),
         ("aws_ecr_lifecycle_policy", ["policy"]), ("aws_ecr_lifecycle_policy", ["repository"]),
         *[("aws_s3_bucket_replication_configuration", p) for p in (["rule"], ["rule", 0, "status"], ["rule", 0, "destination"], ["rule", 0, "destination", 0, "bucket"])],
         ("aws_datasync_task", ["source_location_arn"]), ("aws_datasync_task", ["destination_location_arn"]), ("aws_datasync_location_s3", ["s3_bucket_arn"]),
         ("aws_datasync_location_s3", ["arn"]), ("aws_datasync_location_object_storage", ["bucket_name"]), ("aws_datasync_location_object_storage", ["server_hostname"]),
         ("google_storage_transfer_job", ["status"]), ("google_storage_transfer_job", ["transfer_spec"]), ("google_storage_transfer_job", ["replication_spec"]),
         *[("google_storage_transfer_job", ["transfer_spec", 0, *p]) for p in (["gcs_data_source"], ["gcs_data_sink"], ["gcs_data_source", 0, "bucket_name"], ["gcs_data_sink", 0, "bucket_name"])],
         ("aws_s3_bucket_versioning", ["versioning_configuration"]), ("aws_s3_bucket_versioning", ["versioning_configuration", 0, "status"]),
         ("aws_s3_bucket_lifecycle_configuration", ["rule"]), ("aws_s3_bucket_lifecycle_configuration", ["rule", 0, "status"]),
         ("aws_ecr_repository_policy", ["repository"]), ("aws_ecr_repository_policy", ["policy"]), ("aws_ecr_registry_policy", ["policy"]),
         ("aws_codepipeline", ["artifact_store"]), ("aws_codepipeline", ["artifact_store", 0, "location"]), ("aws_codepipeline", ["stage", 0, "action", 0, "configuration"]),
         ("google_artifact_registry_repository", ["mode"]), ("google_artifact_registry_repository", ["format"]),
         ("google_artifact_registry_repository", ["virtual_repository_config"]), ("google_artifact_registry_repository", ["remote_repository_config"]),
         ("google_artifact_registry_repository", ["virtual_repository_config", 0, "upstream_policies"])]


def veil(w, out):
    seen, rng = Counter(), w["veils"]
    for t, path in VEILS if not w["sure"] else []:
        for r in out:
            if r["type"] != t or rng.random() > 0.12:
                continue
            at = r["values"]
            for k in path[:-1]:
                at = at.get(k) if isinstance(at, dict) else at[k] if at and k < len(at) else None
            if not isinstance(at, dict) or at.get(path[-1]) in (None, []):
                continue
            how = rng.choice(["null", "absent"])
            at.update({path[-1]: None}) if how == "null" else at.pop(path[-1])
            seen[f"{t}.{'.'.join(k for k in path if isinstance(k, str))}, {how}"] += 1
            if path == ["policy"] and t != "aws_ecr_lifecycle_policy":
                w["blind"] |= {arn_of(r)} if t == "aws_ecr_repository_policy" else {
                    resource("repo", x)[0] for x in w["repos"] if x["at"] == (r["values"]["registry_id"], r["values"]["region"])}
    return seen


def arn_of(policy):
    v = policy["values"]
    return arn("ecr", f"repository/{v['id']}", v["registry_id"], v["region"])


def aws_side(w):
    out = []
    points = {x["text"].split("/")[2]: x["of"]["name"] for _, x in plants_of(w) if x["how"] == "alias"}
    for i, (alias, bucket) in enumerate(points.items()):
        out.append(res(f"aws_s3_access_point.a{i}", name=f"a{i}", alias=alias, bucket=bucket, account_id=HOME, arn=arn("s3", f"accesspoint/a{i}")))
    account = {"atk": w["atk"]["at"], **{c["name"]: HOME for c in w["compute"]}}
    who = lambda n: {"AWS": f"arn:aws:iam::{account[n]}:role/{n}"}
    for i, b in enumerate(w["buckets"]):
        if not b["in"]:
            continue
        name = None if b["hidden"] else b["name"]
        out.append(res(f"aws_s3_bucket.b{i}", bucket=name, id=name, region=b["at"][1], arn=name and f"arn:aws:s3:::{name}"))
        if b["at"][0] != HOME or True:
            say = [{"Effect": "Allow", "Principal": who(n), "Action": a, "Resource": resource("bucket", b)} for n, a in b["grants"]]
            say.append({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{b['at'][0]}:root"}, "Action": "s3:GetBucketLocation", "Resource": f"arn:aws:s3:::{b['name']}"})
            out.append(res(f"aws_s3_bucket_policy.b{i}", bucket=b["name"], policy=document(say), region=b["at"][1]))
        if b["name"] == REGIONAL and w["veils"].random() < 0.5:
            out[-2]["values"].update(bucket_namespace="account-regional")
        if b["keeps"]:
            out.append(res(f"aws_s3_bucket_versioning.b{i}", bucket=b["name"], id=b["name"], region=b["at"][1], versioning_configuration=[{"status": b["keeps"], "mfa_delete": ""}]))
        if b["rules"]:
            rule = {"id": "r", "status": "Disabled" if b["rules"] == "off" else "Enabled", "filter": [{"prefix": ""}], "expiration": [], "noncurrent_version_expiration": []}
            if b["rules"] in ("expires", "off", "marks"):
                rule["expiration"] = [{"days": 0 if b["rules"] == "marks" else 30, "date": None, "expired_object_delete_marker": b["rules"] == "marks"}]
            if b["rules"] == "old":
                rule["noncurrent_version_expiration"] = [{"noncurrent_days": 7, "newer_noncurrent_versions": None}]
            out.append(res(f"aws_s3_bucket_lifecycle_configuration.b{i}", bucket=b["name"], id=b["name"], region=b["at"][1], rule=[rule]))
    if w["copy"] and w["copy"]["by"].startswith("task"):
        c, places_of = w["copy"], []
        for side in ("from", "to"):
            name, at, folder = c[side]["name"], arn("datasync", f"location/loc-{side}"), "/" + (c["prefix"] or "")
            if c["by"] == "task by a host":
                out.append(res(f"aws_datasync_location_object_storage.{side}", arn=at, server_hostname=f"s3.{R}.amazonaws.com", bucket_name=name, subdirectory=folder, region=R))
            else:
                point = arn("s3", f"accesspoint/copy-{side}")
                if c["by"] == "task by a point":
                    out.append(res(f"aws_s3_access_point.{side}", name=f"copy-{side}", alias=f"copy-{side}-xyz-s3alias", bucket=name, account_id=HOME, arn=point))
                out.append(res(f"aws_datasync_location_s3.{side}", arn=at, s3_bucket_arn=point if c["by"] == "task by a point" else f"arn:aws:s3:::{name}", subdirectory=folder, region=R))
            places_of.append(at)
        out.append(res("aws_datasync_task.t", arn=arn("datasync", "task/task-1"), source_location_arn=places_of[0], destination_location_arn=places_of[1], region=R, schedule=[],
                       options=[{"overwrite_mode": "ALWAYS"}]))
    elif w["copy"]:
        c = w["copy"]
        rule = {"id": "r", "status": "Enabled" if c["on"] else "Disabled", "destination": [{"bucket": f"arn:aws:s3:::{c['to']['name']}"}]}
        rule |= {"filter": [{"prefix": c["prefix"]}]} if c["prefix"] else {"filter": []}
        name = c["from"]["name"]
        owner = next((r for r in out if r["address"] == f"aws_s3_bucket.b{w['buckets'].index(c['from'])}"), None)
        if c["inline"] and owner and owner["values"]["bucket"]:
            owner["values"]["replication_configuration"] = [{"role": given.role_arn("pipe"), "rules": [rule]}]
        else:
            out.append(res("aws_s3_bucket_replication_configuration.r", bucket=name, id=name, region=R, role=given.role_arn("pipe"), rule=[rule]))
    for i, r in enumerate(w["repos"]):
        if not r["in"]:
            continue
        (at, region), n, hidden = r["at"], r["name"], r["hidden"]
        if r.get("life"):
            pick = {"any": {"tagStatus": "any"}, "tagged": {"tagStatus": "tagged", "tagPatternList": ["v*"]}, "untagged": {"tagStatus": "untagged"}, "archive": {"tagStatus": "any"}}[r["life"]]
            act = {"type": "transition", "targetStorageClass": "archive"} if r["life"] == "archive" else {"type": "expire"}
            rules = [{"rulePriority": 1, "selection": {**pick, "countType": "imageCountMoreThan", "countNumber": 5}, "action": act}]
            out.append(res(f"aws_ecr_lifecycle_policy.e{i}", repository=n, id=n, registry_id=at, region=region, policy=json.dumps({"rules": rules})))
        say = [{"Effect": "Allow", "Principal": who(p), "Action": a} for p, a in r["grants"]]
        # A policy that lets in nobody else: without one in the state another account is read as let in.
        say += [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{at}:root"}, "Action": "ecr:DescribeImages"}] * w["sure"]
        policy = document(say)
        if r["public"]:
            out.append(res(f"aws_ecrpublic_repository.e{i}", repository_name=n, id=n, registry_id=at, region="us-east-1",
                           arn=f"arn:aws:ecr-public::{at}:repository/{n}", repository_uri="public.ecr.aws/x1y2/pub"))
            if say:
                out.append(res(f"aws_ecrpublic_repository_policy.e{i}", repository_name=n, registry_id=at, region="us-east-1", policy=policy))
            continue
        values = dict(name=n, id=n, registry_id=at, region=region, arn=arn("ecr", f"repository/{n}", at, region), repository_url=address(r),
                      image_tag_mutability=r["setting"], image_tag_mutability_exclusion_filter=[{"filter": f, "filter_type": "WILDCARD"} for f in r["filters"]])
        if hidden == "setting null":
            values.update(image_tag_mutability=None)
        if hidden == "setting absent":
            del values["image_tag_mutability"], values["image_tag_mutability_exclusion_filter"]
        if hidden == "place null":
            values.update(region=None, registry_id=None, arn=None, repository_url=None)
        if hidden == "arn null":
            values.update(arn=None, repository_url=None)
        out.append(res(f"aws_ecr_repository.e{i}", **values))
        if say:
            out.append(res(f"aws_ecr_repository_policy.e{i}", repository=n, id=n, registry_id=at, region=region, policy=policy))
    by_registry = collections.defaultdict(list)
    for x in w.get("registries", []):
        by_registry[x["at"]].append({"Effect": "Allow", "Principal": who(x["who"]), "Action": x["acts"], "Resource": x["on"]})
    for i, ((at, region), say) in enumerate(by_registry.items()):
        out.append(res(f"aws_ecr_registry_policy.g{i}", registry_id=at, id=at, region=region, policy=document(say)))
    if w["replication"]:
        x = w["replication"]
        out.append(res("aws_ecr_replication_configuration.r", registry_id=HOME, id=HOME, region=x["from"][1], replication_configuration=[{"rule": [
            {"destination": [{"region": x["to"][1], "registry_id": HOME}], "repository_filter": [{"filter": x["prefix"], "filter_type": "PREFIX_MATCH"}] if x["prefix"] else []}]}]))
    if w["cache"]:
        at, region = w["cache"]["of"]
        out.append(res("aws_ecr_pull_through_cache_rule.c", registry_id=HOME, region=R, ecr_repository_prefix="mirror", id="mirror",
                       upstream_registry_url=f"{at}.dkr.ecr.{region}.amazonaws.com", upstream_repository_prefix="ROOT"))
    everyone = document([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": [s + ".amazonaws.com" for s in SERVICES]}}])
    for p in [w["atk"], *w["compute"]]:
        n, at = p["name"], p["at"]
        trust = everyone if n != "atk" else given.trust("events.amazonaws.com")
        out.append(res(f"aws_iam_role.{n}", name=n, arn=f"arn:aws:iam::{at}:role/{n}", assume_role_policy=trust))
        out.append(res(f"aws_iam_instance_profile.{n}", name=n, role=n, arn=f"arn:aws:iam::{at}:instance-profile/{n}"))
        say = [{"Effect": e, "Action": a, "Resource": r} for e, a, r in p["grants"]] or [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]
        out.append(res(f"aws_iam_role_policy.{n}", name="p", role=n, policy=document(say)))
    return out


def google_side(w):
    out = [res(f"google_project.p{n}", project_id=p, number=n) for p, n in given.NUMBER.items()]
    for i, b in enumerate(w["buckets"]):
        if b["in"]:
            out.append(res(f"google_storage_bucket.b{i}", name=None if b["hidden"] else b["name"], project=b["at"][0], location="ASIA-NORTHEAST1", id=None if b["hidden"] else b["name"],
                           lifecycle_rule=[{"action": [{"type": "Delete" if b["rules"] == "expires" else "SetStorageClass", "storage_class": ""}], "condition": [{"age": 30}]}] if b["rules"] else []))
    if w["copy"]:
        c = w["copy"]
        spec = [{f"gcs_data_{end}": [{"bucket_name": c[side]["name"], "path": c["prefix"] or ""}] for end, side in (("source", "from"), ("sink", "to"))}]
        goes_on = c["by"] == "job that goes on"
        out.append(res("google_storage_transfer_job.j", project=PA, name="transferJobs/1", status="ENABLED" if c["on"] else "DISABLED", schedule=[],
                       transfer_spec=[] if goes_on else spec, replication_spec=spec if goes_on else []))
    for i, r in enumerate(w["repos"]):
        if not r["in"]:
            continue
        (at, region), n, hidden = r["at"], r["name"], r["hidden"]
        full = f"projects/{at}/locations/{region}/repositories/{n}"
        fixed = [{"immutable_tags": not r["setting"].startswith("MUTABLE")}] if n != "gcr.io" or not r["setting"].startswith("MUTABLE") else []
        values = dict(repository_id=n, project=at, location=region, format="DOCKER", mode="STANDARD_REPOSITORY", id=full, name=n, docker_config=fixed,
                      virtual_repository_config=[], remote_repository_config=[])
        ups = [f"projects/{u['at'][0]}/locations/{u['at'][1]}/repositories/{u['name']}" for u in r["up"]]
        if r.get("mode") == "virtual":
            values.update(mode="VIRTUAL_REPOSITORY", virtual_repository_config=[{"upstream_policies": [{"id": "a", "priority": 1, "repository": u} for u in ups]}])
        if r.get("mode") == "remote":
            values.update(mode="REMOTE_REPOSITORY", remote_repository_config=[{"common_repository": [{"uri": ups[0]}], "docker_repository": []}])
        if hidden == "setting null":
            values.update(docker_config=[{"immutable_tags": None}])
        if hidden == "setting absent":
            values.pop("docker_config")
        if hidden == "place null":
            values.update(project=None, location=None, id=None)
        if hidden == "arn null":
            values.update(id=None, name=None)
        out.append(res(f"google_artifact_registry_repository.e{i}", **values))
    k = 0
    for p in [w["atk"], *w["compute"]]:
        email = f"{p['name']}@{p['at']}.iam.gserviceaccount.com"
        out.append(res(f"google_service_account.{p['name']}", account_id=p["name"], project=p["at"], email=email, name=f"projects/{p['at']}/serviceAccounts/{email}"))
        for acts, on in p["grants"] or [(["resourcemanager.projects.get"], ("project", PA))]:
            home = on[1] if isinstance(on, tuple) else on["at"][0]
            name = f"projects/{home}/roles/c{k}"
            out.append(res(f"google_project_iam_custom_role.c{k}", id=name, name=name, role_id=f"c{k}", project=home, permissions=acts, stage="GA", deleted=False))
            say = dict(role=name, member=f"serviceAccount:{email}", condition=[])
            if isinstance(on, tuple):
                out.append(res(f"google_project_iam_member.c{k}", project=home, **say))
            elif "setting" in on:
                out.append(res(f"google_artifact_registry_repository_iam_member.c{k}", project=home, location=on["at"][1], repository=on["name"], **say))
            else:
                out.append(res(f"google_storage_bucket_iam_member.c{k}", bucket=on["name"], **say))
            k += 1
    return out


# ---- running ---------------------------------------------------------------------------------------------------
OF = {**given.COMPONENT}


def one(i):
    rng = random.Random(SEED * 100003 + i)
    w = make(rng, FORMS[i // 3 % len(FORMS)] if i % 3 == 0 else None)
    count, bad = Counter(), []
    state, seen = state_of(w)
    with tempfile.TemporaryDirectory() as d:
        path, model = os.path.join(d, "state.json"), os.path.join(d, "m.infra")
        json.dump(state, open(path, "w"))
        run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
        if run.returncode:
            return count, [f"import: {run.stdout}{run.stderr}"], seen
        out = text = run.stdout
        open(model, "w").write(out)
        run = subprocess.run([B, "drift", model, path], capture_output=True, text=True)
        if run.returncode:
            bad.append(f"drift: {run.stdout}")
        names = {m[2]: m[1] for m in re.finditer(r'^const (\w+): .* terraform: "([^"]+)"', out, re.M)}
        atk = names["google_service_account.atk" if w["google"] else "aws_iam_role.atk"]
        real, some, rule = reached(w), reached(w, missed=True), reached(w, rule=True)
        lines = {}
        for i, r in enumerate(w["repos"]):
            if r["in"] and not r["public"] and resource("repo", r)[0] in w["blind"]:
                count["note policy"] += 1
                if not re.search(rf"^// note: aws_ecr_repository\.e{i}: {MISSES['policy']}", out, re.M):
                    bad.append(f"policy, and no note says so: aws_ecr_repository.e{i}")
        c = w["copy"]
        if c and c["on"] and not c["from"]["in"] and c["to"]["in"] and not re.search(
                rf"^// note: \w+_bucket\.b{w['buckets'].index(c['to'])}: what is written to the bucket ({re.escape(c['from']['name'])}|that the state does not name), outside the state", out, re.M):
            bad.append("a bucket is copied from outside, and no note says so")
        for c in w["compute"]:
            of = names.get(OF[c["kind"]])
            if of is None:
                bad.append(f"{OF[c['kind']]} is no component")
                continue
            lines[c["name"], "write"] = f'cannot({atk}, "write", {of})'
            if c["kind"] not in NO_ROLE:
                lines[c["name"], "hold"] = f'cannot({atk}, "hold", {names[("google_service_account." if w["google"] else "aws_iam_role.") + c["name"]]})'
        text = "\n".join([out, *lines.values()]) + "\n"
        open(model, "w").write(text)
        run = subprocess.run([B, "verify", model], capture_output=True, text=True)
        got = {x.rsplit(": ", 1)[0]: x.rsplit(": ", 1)[1] for x in run.stdout.splitlines() if x.startswith("cannot(") and ": " in x}
        exact = w["sure"]
        count["exact"] += exact
        for c in w["compute"]:
            notes = "\n".join(re.findall(rf"^// note: {re.escape(OF[c['kind']])}: (.*)", out, re.M))
            for x in c["plants"]:
                m = miss(w, x)
                if m == "unnamed" and w["google"] and not any(at is x["of"] for h in [w["atk"], *w["compute"]] for _, at in h["grants"]):
                    # A grant on its project reaches it.
                    continue
                if m == "outside" and "pipeline" in x["place"].name and any(f.startswith("aws_codepipeline.") for f in seen):
                    continue
                # Where the state holds nothing that code may come from, a null hides no source of it.
                if m == "null" and not any(s["in"] for s in w["buckets"] + w["repos"]):
                    continue
                if m in MISSES and not x["fixed"]:
                    count[f"note {m}"] += 1
                    if not re.search(MISSES[m], notes if m != "unnamed" else "\n".join(re.findall(r"^// note: (?:aws_s3|google_storage)_bucket.*", out, re.M))):
                        bad.append(f"{m}, and no note says so: {c['kind']}, {x['place'].name}, {x['form']}, {x['text']}")
            for deed in ("write", "hold"):
                line = lines.get((c["name"], deed))
                if line is None:
                    continue
                verdict = got.get(line)
                count["checks"] += 1
                if verdict not in ("met", "unmet"):
                    bad.append(f"{line}: {verdict} {run.stdout[-300:]}{run.stderr[-300:]}")
                    continue
                count[verdict] += 1
                if verdict == "met" and c in real:
                    bad.append(f"false met: {line}")
                elif verdict == "met" and c in some:
                    count["met by a miss"] += 1
                elif verdict == "unmet" and c not in some:
                    count["wide"] += 1
                    if exact and c not in rule:
                        bad.append(f"unmet, and nothing gives it: {line}")
                    elif exact:
                        count["wide by the rule"] += 1
                elif verdict == "unmet":
                    count["right unmet"] += 1
        if bad and os.environ.get("KEEP"):
            base = os.path.join(os.environ["KEEP"], f"{SEED}-{i}")
            json.dump(state, open(base + ".json", "w"), indent=1)
            open(base + ".infra", "w").write(text)
        said = "; ".join(f"{c['kind']}: {x['place'].name}, {x['form']}, {x['text']}" for c, x in plants_of(w))
        said = "; ".join([x for x in seen if "." in x and ":" not in x and "way" not in x] + [said])
        return count, [f"{b}   [{'exact; ' * exact}{said}]" for b in bad], seen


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
                print(f"code_from.py: stopped at the first failure of {COUNT} states (state {i})")
                sys.exit(1)
    every = [f"{p.kind}: {p.name}, {f}" for p, f in FORMS] + [f"{t}.{'.'.join(k for k in p if isinstance(k, str))}, {h}" for t, p in VEILS for h in ("null", "absent")]
    ways = ["s3", "arn", "bare", "name", "https", "path", "version", "gs", "generation", "tag", "no tag", "digest", "tag and digest", "hub", "tag through a cache"]
    if COUNT >= 6 * len(FORMS):
        more = [f"script with {x}" for x in STYLES] + [f"lifecycle {x}" for x in LIVES]
        more += [f"bucket that is replicated, {a}, {b}" for a in ("on", "off") for b in ("inline", "apart")]
        more += [f"bucket that a {by} copies, on" for by in COPIERS[False][2:] + COPIERS[True]] + [f"bucket that a {by} copies, off" for by in COPIERS[True]]
        more += [f"bucket that keeps {k}, with the rule {r}" for k in KEEPS for r in RULES[False]] + [f"bucket that keeps None, with the rule {r}" for r in RULES[True]]
        for f in every + ["way " + x for x in ways] + more:
            if not seen[f]:
                failures += 1
                print(f"  never came up: {f}")
        for f in ("met", "right unmet", "exact", "note outside", "note null", "note unnamed", "note policy", "wide by the rule"):
            if not total[f]:
                failures += 1
                print(f"  never came up: {f}")
    rarest = min(every, key=lambda f: seen[f])
    print(f"code_from.py: seed {SEED}, {ran} states ({total['exact']} exact), {total['checks']} checks: {total['unmet']} unmet ({total['right unmet']} in truth), "
          f"{total['met']} met; met by a miss with its note {total['met by a miss']} (notes: outside {total['note outside']}, null {total['note null']}, unnamed {total['note unnamed']}, policy {total['note policy']}); "
          f"unmet and not in truth {total['wide']}, of them in exact states by the rule {total['wide by the rule']}; "
          f"{len(PLACES)} places, {len(FORMS)} forms of them, the rarest {rarest}: {seen[rarest]}; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
