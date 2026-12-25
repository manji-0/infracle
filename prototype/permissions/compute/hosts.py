#!/usr/bin/env python3
"""hosts.py [path/to/infracle] [count] [seed]: who gets into the compute that runs as a role, on random states.

Each world has two accounts and two Regions with the same names in each, so that they collide: roles,
instance profiles, launch templates with several versions, launch configurations, Auto Scaling groups, ECS
clusters with capacity providers, services and task definitions, CodeBuild projects, stacks, Glue jobs, Batch
job definitions, state machines, one instance in no group. One caller, `atk`, has two or three statements that
allow and deny actions on them. The world is built first and knows everything. Then the state is written:
half of the states say all that a state can say, the other half leaves out ARNs, Regions, templates, task
definitions, capacity providers or the Exec switch.

docs/compute-roles.md, Decisions 3, 4 and 8, are written out here a second time, on the world, in two ways:

  - `truth`: some request, an action on one ARN, is allowed and not denied, and gets into the compute;
  - `rule`: the same, but a Deny counts only when it covers every action that gives the deed (Decision 8).

What `truth` reaches and the binary calls `met` fails the run. So does, in a state that says all, an `unmet`
that `rule` does not reach, and a `met` that it does. In a state that leaves something out an `unmet` that
`rule` does not reach is counted (`wide`): the silence of the state is read toward reachable. An import that
`verify` refuses, or that has a `drift` against its own state, fails the run.
"""
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../../../target/release/infracle"))
COUNT = int(sys.argv[2]) if len(sys.argv) > 2 else 300
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 4242
ACCOUNTS = ["111111111111", "222222222222"]
REGIONS = ["ap-northeast-1", "eu-west-1"]
KNOWN = "i-0known"
HOME = (ACCOUNTS[0], REGIONS[0])  # where the instance is

# The actions that write an instance, by the type of the ARN they are on (P45, P51a).
INSTANCE = {a: ["instance"] for a in (
    "ssm:SendCommand", "ssm:StartSession", "ssm:CreateAssociation", "ssm:UpdateAssociation", "ssm:CreateAssociationBatch",
    "ec2-instance-connect:SendSSHPublicKey", "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
    "ec2:ModifyInstanceAttribute", "ec2:CreateReplaceRootVolumeTask")}
INSTANCE.update({"ssm:RegisterTaskWithMaintenanceWindow": ["maintenancewindow"],
                 "ssm:UpdateMaintenanceWindowTask": ["maintenancewindow", "windowtask"], "ssm:ResumeSession": ["session"]})
TD, DTD = "ecs:RegisterTaskDefinition", "ecs:RegisterDaemonTaskDefinition"
# Jobs: kind -> (service, own ARN, {action: ARN or None for its own}, {delete actions}, trust)
JOBS = {
    "codebuild": ("aws_codebuild_project", "codebuild", "project/x",
                  {"StartBuild": 0, "StartBuildBatch": 0, "StartSandbox": 0, "UpdateProject": 0,
                   "StartCommandExecution": "sandbox/{}", "StartSandboxConnection": "sandbox/{}"}, ["DeleteProject"]),
    "stack": ("aws_cloudformation_stack", "cloudformation", "stack/x/7", {"UpdateStack": 0, "ExecuteChangeSet": 0}, ["DeleteStack"]),
    "glue": ("aws_glue_job", "glue", "job/x",
             {"StartJobRun": 0, "UpdateJob": 0, "UpdateJobFromSourceControl": 0, "CreateTrigger": "trigger/{}",
              "UpdateTrigger": "trigger/{}"}, ["DeleteJob"]),
    "batch": ("aws_batch_job_definition", "batch", "job-definition/x:2", {"SubmitJob": 0}, ["DeregisterJobDefinition"]),
    "sfn": ("aws_sfn_state_machine", "states", "stateMachine:x", {"UpdateStateMachine": 0}, ["DeleteStateMachine"]),
}
SERVICE = {"codebuild": "codebuild", "stack": "cloudformation", "glue": "glue", "batch": "ecs-tasks", "sfn": "states"}


def arn(service, at, rest):
    return f"arn:aws:{service}:{at[1]}:{at[0]}:{rest}"


def role_arn(a, n):
    return f"arn:aws:iam::{a}:role/{n}"


def glob(pattern, text, fold=False):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), text, re.I if fold else 0) is not None


class Policy:
    """The caller's documents: `hit` asks one request of every statement, or of those of one document."""

    def __init__(self, documents):
        self.documents = documents
        self.every = [s for d in documents for s in d]

    def hit(self, effect, action, on, within=None):
        return any(s["Effect"] == effect and any(glob(a, action, True) for a in s["Action"])
                   and any(glob(r, on) for r in s["Resource"]) for s in (self.every if within is None else within))

    def may(self, action, on):
        return self.hit("Allow", action, on) and not self.hit("Deny", action, on)


# ---- the world ------------------------------------------------------------------------------------------
def make(rng, whole):
    w = {"roles": {}, "profiles": {}, "place": {}, "whole": whole}
    for a in ACCOUNTS:
        for n, s in (("t1", "ecs-tasks"), ("t2", "ecs-tasks"), ("h1", "ec2"), ("h2", "ec2"), ("bare", "ec2"),
                     ("j1", "jobs"), ("j2", "jobs")):
            w["roles"][a, n] = s
        for n in ("h1", "h2"):
            w["profiles"][a, "p" + n[1]] = rng.choice(["h1", "h2"])
    for a in ACCOUNTS:
        for r in REGIONS:
            if (a, r) == (ACCOUNTS[0], REGIONS[0]) or rng.random() < 0.6:
                w["place"][a, r] = place(rng, whole)
    return w


def place(rng, whole):
    p = {}
    pick = lambda *of: rng.choice(of)
    profile = lambda: pick("p1", "p2", None)
    p["versions"] = [profile() for _ in range(rng.randint(1, 3))]
    p["default"] = rng.randint(1, len(p["versions"]))
    p["config"] = profile()
    p["groups"] = {}
    for n in ("g1", "g2"):
        if rng.random() < 0.7:
            how = pick("$Latest", "$Default", "fixed", None, "config")
            v = rng.randint(1, len(p["versions"]))
            if whole and how == "fixed":
                v = len(p["versions"])
            if whole and how in ("$Default", None) and p["default"] != len(p["versions"]):
                how = "$Latest"
            p["groups"][n] = {"how": how, "v": v, "by": pick("id", "name"), "min": pick(0, 1), "mixed": rng.random() < 0.2}
    p["instance"] = None if whole else profile()
    # A cluster, with the groups its instances are of. `tied`: by capacity providers.
    p["clusters"] = {}
    for c in ("c1", "c2"):
        # An instance registers with a cluster as the role of its profile.
        on = [g for g in p["groups"] if launched(p, g) and rng.random() < 0.6]
        p["clusters"][c] = {"on": on, "tied": whole or rng.random() < 0.8, "default": bool(on) and rng.random() < 0.4,
                            "lost": not whole and rng.random() < 0.1}
        # The default strategy of a cluster is what a service that says nothing runs on.
        p["clusters"][c]["spot"] = p["clusters"][c]["tied"] and not p["clusters"][c]["default"] and rng.random() < 0.3
    p["lost"] = [g for g in p["groups"] if not whole and rng.random() < 0.15]
    p["defs"] = {(f, n): {"role": pick("t1", "t2", None), "fargate": True} for f in ("app", "web") for n in (1, 2) if rng.random() < 0.7}
    p["services"] = {}
    for n in ("s1", "s2", "s3"):
        if not p["defs"] or rng.random() < 0.35:
            continue
        c = pick("c1", "c2")
        cl = p["clusters"][c]
        cap = pick("FARGATE", "FARGATE", "SPOT", "EC2", "none", "cp")
        if cap == "none" and cl["spot"]:
            pass
        elif cap == "cp" and not cl["on"] or (whole and cap in ("EC2", "none") and not cl["on"]):
            cap = "FARGATE"
        p["services"][n] = {"cluster": c, "def": pick(*p["defs"]), "cap": cap, "cp": pick(*cl["on"]) if cl["on"] else None,
                            "exec": pick(True, False), "long": rng.random() < 0.5}
        if cap not in ("FARGATE", "SPOT") and not (cap == "none" and cl["spot"]):
            p["defs"][p["services"][n]["def"]]["fargate"] = False
    # Not built: a group whose instances register with a cluster of which the state shows no host at all, by
    # a capacity provider, by the providers of the cluster or by a service.
    for n, c in p["clusters"].items():
        used = [s for s in p["services"].values() if s["cluster"] == n and (s["cap"] == "EC2" or s["cap"] == "none" and not c["spot"])]
        if not used and not (c["tied"] and not c["lost"]):
            c["on"] = [g for g in c["on"] if c["tied"] and g not in p["lost"]]
        # The instance is in a cluster whose services the state ties to no host.
        c["vm"] = bool(used) and p["instance"] is not None and not (c["tied"] and not c["lost"]) and rng.random() < 0.5
    p["jobs"] = {}
    for k in JOBS:
        if rng.random() < 0.4:
            role = pick("t1", "t2") if k == "batch" else pick("j1", "j2")
            p["jobs"][k] = {"role": pick(role, role, None) if k in ("batch", "stack") else role,
                            "ec2": k == "batch" and rng.random() < 0.5}
    p["env"] = pick("p1", "p2")
    return p


def launched(p, g):
    """The profile of the instances a group launches."""
    g = p["groups"][g]
    if g["how"] == "config":
        return p["config"]
    return p["versions"][{"$Latest": len(p["versions"]), "$Default": p["default"], None: p["default"]}.get(g["how"], g["v"]) - 1]


def on_hosts(p, s):
    """The groups the tasks of a service run on, or None."""
    s = p["services"][s]
    c = p["clusters"][s["cluster"]]
    if s["cap"] in ("FARGATE", "SPOT") or s["cap"] == "none" and c["spot"]:
        return None
    if s["cap"] == "none" and c["default"] and c["tied"]:
        # "If no `capacityProviderStrategy` or `launchType` is specified, the
        # `defaultCapacityProviderStrategy` for the cluster is used" (CreateService).
        return c["on"][:1]
    return [s["cp"]] if s["cap"] == "cp" else c["on"]


def on_vm(p, s):
    """The tasks of the service may run on the instance of the state."""
    return on_hosts(p, s) is not None and p["services"][s]["cap"] != "cp" and p["clusters"][p["services"][s]["cluster"]]["vm"]


def runs(w, at):
    """What each compute of a place runs as (Decision 3), by `(kind, name)`."""
    p, a = w["place"][at], at[0]
    out = {}
    of = lambda profile: {w["profiles"][a, profile]} if profile else set()
    own = {s: {p["defs"][v["def"]]["role"]} - {None} for s, v in p["services"].items()}
    hosted = {s: on_hosts(p, s) for s in p["services"]}
    for g in p["groups"]:
        out["group", g] = of(launched(p, g)).union(*[own[s] for s, on in hosted.items() if on and g in on])
    for s, v in p["services"].items():
        out["service", s] = set(own[s])
        if hosted[s] is not None:
            beside = [o for o in p["services"] if hosted[o] is not None and p["services"][o]["cluster"] == v["cluster"]]
            out["service", s] |= set().union(*[of(launched(p, g)) for g in hosted[s]], *[own[o] for o in beside])
            if at == HOME and on_vm(p, s):
                out["service", s] |= of(p["instance"])
    if at == HOME:
        out["vm", "known"] = of(p["instance"]).union(*[own[s] for s in hosted if on_vm(p, s)])
    used = {v["def"] for v in p["services"].values()}
    for d, v in p["defs"].items():
        if d not in used:
            out["def", d] = {v["role"]} - {None}
    for k, v in p["jobs"].items():
        out["job", k] = {v["role"]} - {None} | (of(p["env"]) if v["ec2"] else set())
    return out


ANY = ["0", "zz"]


def ways(w, at, what):
    """The requests that write or delete a compute (Decision 4): `(deed, group of the Deny, [(action, [ARNs])])`,
    each a list of actions the caller needs together, on one ARN of each list."""
    kind, name = what
    p = w["place"][at]
    here = lambda service, rests: [arn(service, at, r) for r in rests]
    out = []
    add = lambda deed, *acts: out.append((deed, list(acts)))

    def onto(clusters):
        """A task of the caller's gets onto the machines of the clusters."""
        definitions = here("ecs", [f"task-definition/{f}:{n}" for f in ("app", "zz") for n in (1, 9)])
        for act in ("ecs:RunTask", "ecs:StartTask"):
            if clusters:
                add("write", (act, definitions))
        for c in clusters:
            for act, on in (("UpdateService", f"service/{c}/{{}}"), ("CreateService", f"service/{c}/{{}}"),
                            ("CreateTaskSet", f"task-set/{c}/s1/{{}}")):
                add("write", ("ecs:" + act, here("ecs", [on.format(x) for x in ["s1", "s2", "s3", *ANY]])), (TD, definitions))
            for act in ("CreateDaemon", "UpdateDaemon"):
                add("write", ("ecs:" + act, here("ecs", [f"daemon/{c}/{x}" for x in ANY])),
                    (DTD, here("ecs", [f"daemon-task-definition/{x}:1" for x in ANY])))

    if kind == "job":
        _, service, own, writes, deletes = JOBS[name]
        for act, on in writes.items():
            rests = [on.format(x) for x in ANY] if on else [own]
            if "Trigger" in act:
                # The caller chooses the name, and a `*` of a policy goes over a colon.
                rests += [f"trigger/z:{more}{x}" for x in ("job/x", "job/y", "trigger/z") for more in ("", *(a + ":" for a in ACCOUNTS))]
            if act == "SubmitJob":
                rests = ["job-definition/x", "job-definition/x:2", "job-definition/x:9"]
            more = [("cloudformation:CreateChangeSet", here(service, [own]))] if act == "ExecuteChangeSet" else []
            add("write", (f"{service}:{act}", here(service, rests)), *more)
        for act in deletes:
            add("delete", (f"{service}:{act}", here(service, [own])))
    if kind == "group":
        g = p["groups"][name]
        for act, types in INSTANCE.items():
            for t in types:
                add("write", (act, here("ec2" if t == "instance" else "ssm", [f"{t}/{x}" for x in (("i-0", "i-zz") if t == "instance" else ANY)])))
        for acts in template(p, at, g):
            add("write", *acts)
        full = f"autoScalingGroup:u-{name}:autoScalingGroupName/{name}"
        for act in ("UpdateAutoScalingGroup", "DeleteAutoScalingGroup", "PutScheduledUpdateGroupAction",
                    "BatchPutScheduledUpdateGroupAction") + (("SetDesiredCapacity",) if g["min"] == 0 else ()):
            add("delete", ("autoscaling:" + act, here("autoscaling", [full])))
        onto([c for c, v in p["clusters"].items() if name in v["on"]])
    if kind == "vm":
        for act, types in INSTANCE.items():
            for t in types:
                add("write", (act, here("ec2" if t == "instance" else "ssm", [f"{t}/{x}" for x in ([KNOWN] if t == "instance" else ANY)])))
        onto([c for c, v in p["clusters"].items() if v["vm"]])
    if kind in ("service", "def"):
        s = p["services"].get(name, {})
        # Nothing says where the task of a definition alone runs: it may be a cluster that the state does not show.
        clusters = [s["cluster"]] if s else ["c1", "c2", "c-other"]
        own = here("ecs", [f"service/{clusters[0]}/{name}"])
        off = [("ecs:UpdateService", own)] if s and not s["exec"] else []
        for act in ("ecs:ExecuteCommand", "ssm:StartSession"):
            add("write", (act, here("ecs", [f"task/{c}/{x}" for c in clusters for x in ANY])), *off)
        if s:
            for act in ("UpdateService", "DeleteService"):
                add("delete", ("ecs:" + act, own))
            for act in ("UpdateTaskSet", "DeleteTaskSet"):
                add("delete", ("ecs:" + act, here("ecs", [f"task-set/{clusters[0]}/{name}/{x}" for x in ANY])))
            if on_hosts(p, name) is not None:
                add("write", ("ecs:RegisterContainerInstance", here("ecs", [f"cluster/{clusters[0]}"])))
    return out


def template(p, at, g):
    on = [arn("ec2", at, f"launch-template/{template_id(at)}")]
    create, modify = ("ec2:CreateLaunchTemplateVersion", on), ("ec2:ModifyLaunchTemplate", on)
    return {"$Latest": [[create]], "$Default": [[modify, create]], None: [[modify, create]]}.get(g["how"], [])


def template_id(at):
    return f"lt-{ACCOUNTS.index(at[0])}{REGIONS.index(at[1])}"


def reach(w, who, policy, rule):
    """What the caller gets: `(deed, place, compute)` and the roles it holds."""
    def opens(acts):
        if rule:
            return all(any(policy.hit("Allow", a, on) for on in ons) for a, ons in acts)
        return all(any(policy.may(a, on) for on in ons) for a, ons in acts)

    def closed(ways):
        """One document denies every way: the statements of a document are read together, and no others."""
        return rule and any(all(any(all(policy.hit("Deny", a, on, d) for on in ons) for a, ons in acts) for acts in ways)
                            for d in policy.documents)

    got, held = set(), set()
    for at in w["place"]:
        if at[0] != who:
            continue
        for what, roles in runs(w, at).items():
            every = ways(w, at, what)
            for deed in ("write", "delete"):
                mine = [acts for d, acts in every if d == deed]
                if any(opens(a) for a in mine) and not closed(mine):
                    got.add((deed, at, what))
                    if deed == "write":
                        held |= {(at[0], r) for r in roles}
    # A launch template puts any role with an instance profile on an instance (Decision 8). Beside it stand
    # iam:PassRole and iam:UpdateAssumeRolePolicy, which the caller never has here.
    passes = [acts for at, p in w["place"].items() if at[0] == who for g in p["groups"].values() for acts in template(p, at, g)]
    beside = [[(a, [role_arn(who, "x")])] for a in ("iam:PassRole", "iam:UpdateAssumeRolePolicy")]
    if any(opens(a) for a in passes) and not closed(passes + beside):
        held |= {(who, r) for (a, _), r in w["profiles"].items() if a == who}
        # A role that EC2 may take and whose instance profile the state does not hold may have one elsewhere.
        if rule:
            held |= {(who, r) for (a, r), s in w["roles"].items() if (a, s) == (who, "ec2")}
    return got, held


# ---- the policy -----------------------------------------------------------------------------------------
def statements(rng, w):
    acts = {("ecs", a) for a in ("ExecuteCommand", "RunTask", "StartTask", "UpdateService", "CreateService", "CreateTaskSet",
                                 "DeleteService", "UpdateTaskSet", "RegisterContainerInstance", "CreateDaemon", "UpdateDaemon",
                                 "RegisterTaskDefinition", "RegisterDaemonTaskDefinition")}
    acts |= {tuple(a.split(":")) for a in INSTANCE} | {("autoscaling", a) for a in ("UpdateAutoScalingGroup", "SetDesiredCapacity")}
    acts |= {("ec2", a) for a in ("CreateLaunchTemplateVersion", "ModifyLaunchTemplate")}
    acts |= {(j[1], a) for j in JOBS.values() for a in [*j[3], *j[4]]} | {("cloudformation", "CreateChangeSet")}
    acts = sorted(acts)
    rests = {"ecs": ["*", "task/c1/*", "task/c2/*", "task/*", "service/c1/*", "service/c2/s1", "service/*/s2", "cluster/c1", "cluster/*",
                     "task-definition/*", "task-definition/app:*", "task-set/c1/*", "daemon/*", "task/c1/0", "daemon-task-definition/*"],
             "ec2": ["*", "instance/*", f"instance/{KNOWN}", "instance/i-0", "launch-template/*", "launch-template/lt-00", "launch-template/lt-01"],
             "ssm": ["*", "maintenancewindow/*", "windowtask/*", "session/*", "session/zz"],
             "autoscaling": ["*", "autoScalingGroup:*:autoScalingGroupName/g1"], "codebuild": ["*", "project/x", "sandbox/*", "project/y"],
             "cloudformation": ["*", "stack/x/*", "stack/y/*"], "glue": ["*", "job/x", "trigger/*", "job/y"],
             "batch": ["*", "job-definition/x", "job-definition/x:*", "job-definition/x:2", "job-definition/y"],
             "states": ["*", "stateMachine:x", "stateMachine:y"]}

    def resources(actions):
        if rng.random() < 0.35:
            return ["*"]
        out = []
        for a in actions:
            s = a.split(":")[0]
            pool = {"ssm": ["ssm", "ec2", "ecs"], "ec2-instance-connect": ["ec2"]}.get(s, [s] if s in rests else ["ecs"])
            service = rng.choice(pool)
            for _ in range(rng.randint(1, 2)):
                out.append(f"arn:aws:{service}:{rng.choice([*REGIONS, '*', '*'])}:{rng.choice([*ACCOUNTS, '*', '*'])}:{rng.choice(rests[service])}")
        return out

    pair = {"ecs:UpdateService": [TD, "ecs:ExecuteCommand"], "ecs:CreateService": [TD], "ecs:CreateTaskSet": [TD], "ecs:CreateDaemon": [DTD],
            "ecs:UpdateDaemon": [DTD], "ec2:ModifyLaunchTemplate": ["ec2:CreateLaunchTemplateVersion"],
            "cloudformation:ExecuteChangeSet": ["cloudformation:CreateChangeSet"]}
    out = []
    for i in range(rng.randint(2, 4)):
        effect = "Allow" if i == 0 else rng.choice(["Allow", "Allow", "Deny"])
        some = rng.random()
        if some < 0.15:
            actions = [rng.choice(["ecs:*", "ec2:*", "ssm:*", "ssm:Start*", "ecs:*Service", "glue:*", "batch:*", "codebuild:*", "states:*"])]
        else:
            actions = [":".join(a) for a in rng.sample(acts, rng.randint(1, 3))]
            for a in list(actions):
                if a in pair and rng.random() < 0.6:
                    actions.append(rng.choice(pair[a]))
        if effect == "Deny" and rng.random() < 0.3:
            actions = [["ssm:*", "ecs:*"], ["ssm:*", "ec2:*", "ec2-instance-connect:*", "ecs:*"], ["*"]][rng.randint(0, 2)]
        out.append({"Effect": effect, "Action": sorted(set(actions)), "Resource": resources(actions)})
    return out


# ---- the state ------------------------------------------------------------------------------------------
def res(tf_type, label, **values):
    values.setdefault("id", label)
    return {"address": f"{tf_type}.{label}", "mode": "managed", "type": tf_type, "name": label, "schema_version": 0,
            "values": {k: v for k, v in values.items() if v is not None}}


def document(sts):
    return json.dumps({"Version": "2012-10-17", "Statement": sts})


def state_of(rng, w, who, documents):
    """The state, and the address of each compute by `(place, what)`."""
    out, name_of = [], {}
    whole = w["whole"]
    lost = lambda p: not whole and rng.random() < p
    tag = lambda at: f"{ACCOUNTS.index(at[0])}{REGIONS.index(at[1])}"
    trust = lambda services: document([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {
        "Service": [f"{s}.amazonaws.com" for s in services]}}])
    for (a, n), s in w["roles"].items():
        services = [v for v in SERVICE.values() if v != "ecs-tasks"] if s == "jobs" else [s]
        out.append(res("aws_iam_role", f"{n}_{ACCOUNTS.index(a)}", name=n, arn=role_arn(a, n), assume_role_policy=trust(services)))
    for (a, n), r in w["profiles"].items():
        # The profile of the instance is there: P51b does not read one that is not (docs/compute-roles.md).
        kept = (a, n) == (HOME[0], w["place"][HOME]["instance"])
        if kept or not lost(0.1):
            out.append(res("aws_iam_instance_profile", f"{n}_{ACCOUNTS.index(a)}", name=n, role=r,
                           arn=None if not kept and lost(0.1) else f"arn:aws:iam::{a}:instance-profile/{n}"))
    out.append(res("aws_iam_role", "atk", name="atk", arn=role_arn(who, "atk"), assume_role_policy=trust(["events"])))
    for i, d in enumerate(documents):
        out.append(res("aws_iam_role_policy", f"atk{i}", name=f"p{i}", role="atk", policy=document(d)))
    for at, p in w["place"].items():
        t, a = tag(at), at[0]

        def put(tf_type, label, what=None, **values):
            """`values["arn"]` is the ARN; a compute may lose it and its Region."""
            if what and lost(0.12):
                values.pop("arn", None)
                values["id"] = label
            r = res(tf_type, f"{label}_{t}", region=None if lost(0.1) else at[1], **values)
            if what:
                name_of[at, what] = r["address"]
            out.append(r)

        profile = lambda n: n if rng.random() < 0.5 or n is None else f"arn:aws:iam::{a}:instance-profile/{n}"
        block = lambda n: [] if n is None else [{"arn": profile(n)} if profile(n).startswith("arn") else {"name": n}]
        if not lost(0.15):
            put("aws_launch_template", "lt", id=template_id(at), name="lt", latest_version=len(p["versions"]), default_version=p["default"],
                arn=None if lost(0.1) else arn("ec2", at, f"launch-template/{template_id(at)}"), iam_instance_profile=[
                    ({"arn": f"arn:aws:iam::{a}:instance-profile/{n}"} if rng.random() < 0.5 else {"name": n})
                    for n in [p["versions"][-1]] if n])
        if not lost(0.15):
            put("aws_launch_configuration", "lc", name="lc", iam_instance_profile=profile(p["config"]),
                arn=None if lost(0.1) else arn("autoscaling", at, "launchConfiguration:u:launchConfigurationName/lc"))
        for n, g in p["groups"].items():
            version = {"fixed": str(g["v"])}.get(g["how"], g["how"])
            spec = {"id" if g["by"] == "id" else "name": template_id(at) if g["by"] == "id" else "lt", "version": version}
            if g["how"] == "config":
                launch = {"launch_configuration": "lc"}
            elif g["mixed"]:
                launch = {"mixed_instances_policy": [{"launch_template": [{"launch_template_specification": [
                    {("launch_template_" + k if k != "version" else k): v for k, v in spec.items() if v}]}]}]}
            else:
                launch = {"launch_template": [{k: v for k, v in spec.items() if v}]}
            full = arn("autoscaling", at, f"autoScalingGroup:u-{n}:autoScalingGroupName/{n}")
            put("aws_autoscaling_group", n, ("group", n), name=n, min_size=None if lost(0.1) else g["min"], arn=full, **launch)
            if any(n in c["on"] and c["tied"] for c in p["clusters"].values()) and n not in p["lost"]:
                put("aws_ecs_capacity_provider", f"cp_{n}", name=f"cp-{n}", arn=arn("ecs", at, f"capacity-provider/cp-{n}"),
                    auto_scaling_group_provider=[{"auto_scaling_group_arn": full}])
        for n, c in p["clusters"].items():
            if c["tied"] and not c["lost"]:
                first = c["on"][:1] if c["default"] else []
                put("aws_ecs_cluster_capacity_providers", n, id=n, cluster_name=n, capacity_providers=["FARGATE"] + [f"cp-{g}" for g in c["on"]],
                    default_capacity_provider_strategy=[{"capacity_provider": x} for x in (["FARGATE"] if c["spot"] else [f"cp-{g}" for g in first])])
        used = {v["def"] for v in p["services"].values()}
        for (f, n), d in p["defs"].items():
            if (f, n) in used and lost(0.15):
                continue
            what = None if (f, n) in used else ("def", (f, n))
            put("aws_ecs_task_definition", f"{f}{n}", what, family=f, revision=n, arn=arn("ecs", at, f"task-definition/{f}:{n}"),
                task_role_arn=d["role"] and role_arn(a, d["role"]),
                requires_compatibilities=["FARGATE"] if d["fargate"] or (f, n) not in used else ["EC2"])
        for n, s in p["services"].items():
            f, rev = s["def"]
            by = arn("ecs", at, f"task-definition/{f}:{rev}") if s["long"] else f"{f}:{rev}"
            strategy = {"cp": f"cp-{s['cp']}", "SPOT": "FARGATE_SPOT"}.get(s["cap"])
            put("aws_ecs_service", n, ("service", n), name=n, cluster=arn("ecs", at, f"cluster/{s['cluster']}") if s["long"] else s["cluster"],
                task_definition=by, launch_type={"EC2": "EC2", "FARGATE": "FARGATE"}.get(s["cap"]),
                capacity_provider_strategy=[{"capacity_provider": strategy, "weight": 1}] if strategy else [],
                enable_execute_command=None if lost(0.2) else s["exec"], arn=arn("ecs", at, f"service/{s['cluster']}/{n}"))
        for k, v in p["jobs"].items():
            tf_type, service, rest, *_ = JOBS[k]
            own = arn(service, at, rest)
            role = v["role"] and role_arn(a, v["role"])
            more = {"codebuild": {"service_role": role}, "stack": {"iam_role_arn": role}, "glue": {"role_arn": role}, "sfn": {"role_arn": role}}.get(k)
            if k == "stack":
                name_of[at, ("job", k)] = f"{tf_type}.{k}_{t}"
                out.append(res(tf_type, f"{k}_{t}", name="x", id="x" if lost(0.12) else own, region=None if lost(0.1) else at[1], **more))
                continue
            if k == "batch":
                more = {"revision": 2, "platform_capabilities": [None, ["EC2"]][rng.randint(0, 1)] if v["ec2"] else ["FARGATE"],
                        "container_properties": json.dumps({"image": "x", **({"jobRoleArn": role} if role else {})})}
            put(tf_type, k, ("job", k), name="x", arn=own, **more)
        if not lost(0.2):
            put("aws_batch_compute_environment", "ce", type="MANAGED", arn=arn("batch", at, "compute-environment/ce"),
                compute_resources=[{"type": "EC2", "instance_role": f"arn:aws:iam::{a}:instance-profile/{p['env']}"}])
        if at == HOME:
            name_of[at, ("vm", "known")] = "aws_instance.known"
            out.append(res("aws_instance", "known", iam_instance_profile=p["instance"], id=KNOWN,
                           arn=arn("ec2", at, f"instance/{KNOWN}"), region=at[1], availability_zone=at[1] + "a"))
    if not whole:
        rng.shuffle(out)
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}, name_of


# ---- running --------------------------------------------------------------------------------------------
def silent(w):
    """What even a whole state does not say: the account of a cluster's providers, where the other account has a
    cluster of the name in the Region and tasks on hosts ask for it, or lacks a provider that the cluster lists."""
    for r in REGIONS:
        here = [w["place"][a, r] for a in ACCOUNTS if (a, r) in w["place"]]
        if len(here) == 2 and any(s["cap"] in ("EC2", "none") for p in here for s in p["services"].values()):
            return True
        lent = [{(n, g) for n, c in p["clusters"].items() for g in c["on"]} for p in here]
        if len(here) == 2 and lent[0] != lent[1]:
            return True
    return False


def one(i):
    rng = random.Random(SEED * 100003 + i)
    w = make(rng, whole=i % 2 == 0)
    w["split"] = rng.random() < 0.5
    who = rng.choice([ACCOUNTS[0], ACCOUNTS[0], ACCOUNTS[1]])
    sts = statements(rng, w)
    policy = Policy([[s] for s in sts] if w["split"] else [sts])
    state, name_of = state_of(rng, w, who, policy.documents)
    count, bad = Counter(), []
    with tempfile.TemporaryDirectory() as d:
        path, model = os.path.join(d, "state.json"), os.path.join(d, "m.infra")
        json.dump(state, open(path, "w"))
        run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
        if run.returncode:
            return count, [f"import: {run.stdout}{run.stderr}"]
        out = run.stdout
        names = {m.group(2): m.group(1) for m in re.finditer(r'^const (\w+): .* terraform: "([^"]+)"', out, re.M)}
        true, true_held = reach(w, who, policy, rule=False)
        rule, rule_held = reach(w, who, policy, rule=True)
        checks = {}
        for (a, n) in w["roles"]:
            line = f'cannot({names["aws_iam_role.atk"]}, "hold", {names[f"aws_iam_role.{n}_{ACCOUNTS.index(a)}"]})'
            checks[line] = ((a, n) in true_held, (a, n) in rule_held)
        for (at, what), address in name_of.items():
            if address not in names:
                bad.append(f"{address} is no component")
                continue
            for deed in ("write", "delete")[:1 if what[0] in ("def", "vm") else 2]:
                line = f'cannot({names["aws_iam_role.atk"]}, "{deed}", {names[address]})'
                checks[line] = ((deed, at, what) in true, (deed, at, what) in rule)
        open(model, "w").write(out)
        run = subprocess.run([B, "drift", model, path], capture_output=True, text=True)
        if run.returncode:
            bad.append(f"drift: {run.stdout}")
        open(model, "w").write(out + "\n" + "\n".join(checks) + "\n")
        run = subprocess.run([B, "verify", model], capture_output=True, text=True)
        exact = w["whole"] and not silent(w)
        for line, (t, r) in checks.items():
            got = next((x.split(": ", 1)[1] for x in run.stdout.splitlines() if x.startswith(line + ": ")), None)
            count["checks"] += 1
            if got not in ("met", "unmet"):
                bad.append(f"{line}: {got} {run.stdout[-600:]}{run.stderr}")
            elif got == "met":
                count["met"] += 1
                if t:
                    bad.append(f"false met: {line}")
                elif r and exact:
                    bad.append(f"met, and the rule reaches it: {line}")
            else:
                count["unmet"] += 1
                if not r:
                    count["wide"] += 1
                    # The rows on an instance are of P51a, which reads a session as a maintenance window too.
                    if exact and "InstanceKnown" not in line:
                        bad.append(f"unmet, and the rule does not reach it: {line}")
                elif not t:
                    count["by the rule of the Deny"] += 1
        count["whole"] += exact
        if bad and os.environ.get("KEEP"):
            base = os.path.join(os.environ["KEEP"], f"{SEED}-{i}")
            json.dump(state, open(base + ".json", "w"), indent=1)
            open(base + ".infra", "w").write(out + "\n" + "\n".join(checks) + "\n")
    return count, bad


def main():
    total, failures = Counter(), 0
    with ThreadPoolExecutor(int(os.environ.get("THREADS", 8))) as pool:
        for i, (count, bad) in enumerate(pool.map(one, range(COUNT))):
            total += count
            for b in bad:
                failures += 1
                if failures <= 40:
                    print(f"  state {i}: {b}")
            # For mutants.py: one failure is enough.
            if failures and os.environ.get("FIRST"):
                pool.shutdown(cancel_futures=True)
                print(f"hosts.py: stopped at the first failure of {COUNT} states (state {i})")
                sys.exit(1)
    print(f"hosts.py: {COUNT} states ({total['whole']} that say all), {total['checks']} checks: {total['unmet']} unmet, "
          f"{total['met']} met; unmet by the rule of the Deny {total['by the rule of the Deny']}, by the silence of the state "
          f"{total['wide']}; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
