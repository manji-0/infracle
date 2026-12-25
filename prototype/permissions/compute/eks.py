#!/usr/bin/env python3
"""eks.py [path/to/infracle] [count] [seed]: who gets into an EKS cluster, on random states.

Each world has two accounts and two Regions, with clusters `main` and `next` in each that collide: node
groups, Fargate profiles, Auto Mode, self-managed nodes, Pod Identity associations, add-ons, capabilities,
access entries of each type with access policies, the map `aws-auth`, and roles that trust the issuer of one
cluster, of one that is nowhere, or of none. The caller `atk` is a role, or a user, of either account; it has
two or three statements that allow and deny actions, under a permissions boundary now and then. The world is
built first and knows everything. Then the state is written: half of the states say all that a state can say,
the other half leaves out ARNs, Regions, issuers, whole clusters, the mode, the type or the groups of an
entry, a policy, or writes null, or a map that is no YAML.

docs/compute-roles.md, Decisions 3, 4, 5, 8 and 13, are written out here a second time, on the world, in two
ways:

  - `truth`: some request, an action on one ARN, is allowed and not denied, or the cluster lets its caller in;
  - `rule`: the same, but a Deny counts only when it covers every way to the deed (Decision 8). An access
    entry and `aws-auth` are ways that no Deny covers.

What `truth` reaches and the binary calls `met` fails the run. So does, in a state that says all, any
difference from `rule`. In a state that leaves something out an `unmet` that `rule` does not reach is counted
(`wide`). An import that `verify` refuses, or that has a `drift` against its own state, fails the run. So does
a run of 600 states or more in which one of BRANCHES never came up.

Decision 13 is the user's exception, and is in both readings: who created a cluster, and who can only connect to
it, are in the world, get nothing here, and the note that says so has to be in the import. The same holds of an
`aws-auth` that the state does not hold, of an entry without a group or a policy, and of a principal of the
state's accounts that the state does not hold, which has no declaration to ask of.

Not built, so this run says nothing of them: a cluster that neither it nor a node group shows, a node group that
the state does not hold where it shows other nodes or a Fargate profile of the cluster, an entry or an association that it does not hold.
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
# What each role of an account is for: the service that takes it, or `irsa`.
ROLES = {"n1": "ec2", "n2": "ec2", "p1": "pods.eks", "p2": "pods.eks", "cap": "capabilities.eks", "far": "eks-fargate-pods",
         "ctl": "eks", "i1": "irsa", "i2": "irsa", "x1": "events", "team/x2": "events"}
NODE_TYPES = ["EC2_LINUX", "EC2_WINDOWS", "EC2", "HYBRID_LINUX", "HYPERPOD_LINUX"]
POLICIES = ["AmazonEKSClusterAdminPolicy", "AmazonEKSAdminPolicy", "AmazonEKSEditPolicy", "AmazonEKSViewPolicy", "AmazonEKSAdminViewPolicy"]
MACHINE = {a: ["ec2:instance/{}"] for a in (
    "ssm:SendCommand", "ssm:StartSession", "ssm:CreateAssociation", "ssm:UpdateAssociation", "ssm:CreateAssociationBatch",
    "ec2-instance-connect:SendSSHPublicKey", "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
    "ec2:ModifyInstanceAttribute", "ec2:CreateReplaceRootVolumeTask")}
MACHINE.update({"ssm:RegisterTaskWithMaintenanceWindow": ["ssm:maintenancewindow/{}"], "ssm:ResumeSession": ["ssm:session/{}"],
                "ssm:UpdateMaintenanceWindowTask": ["ssm:maintenancewindow/{}", "ssm:windowtask/{}"]})
# The actions that write a cluster: what each is on, and the second action it needs.
WRITE = {"eks:AssociateAccessPolicy": "entry", "eks:CreateAccessEntry": "cluster", "eks:UpdateAccessEntry": "entry",
         "eks:AssociateIdentityProviderConfig": "cluster", "eks:UpdateCapability": "capability", "eks:CreateAddon": "cluster",
         "eks:UpdateAddon": "addon", "eks:UpdateNodegroupVersion": "nodes"}
SCALE = ["autoscaling:" + a for a in ("UpdateAutoScalingGroup", "DeleteAutoScalingGroup", "PutScheduledUpdateGroupAction",
                                      "BatchPutScheduledUpdateGroupAction", "SetDesiredCapacity")]
VERSION, CONFIG = "ec2:CreateLaunchTemplateVersion", "eks:UpdateClusterConfig"
CONNECT = ["eks:AccessKubernetesApi", "eks:DescribeCluster"]
BRANCHES = ["two clusters of a name", "two clusters of a Region", "issuer not in the state", "cluster not in the state", "no ARN", "no Region",
            "entry STANDARD", "entry FARGATE_LINUX", *("entry " + t for t in NODE_TYPES), "entry without a type", "entry without its groups",
            "entry with a group", "View alone", "policy not known", "policy not in the state", "association without a principal",
            "aws-auth of one cluster", "aws-auth of several", "aws-auth null", "aws-auth without a key", "aws-auth no YAML", "aws-auth in part",
            "aws-auth as a manifest", "aws-auth of a path", "mode CONFIG_MAP", "second condition", "Deny of all", "Deny of some", "boundary", "user", "creator", "connects",
            "Auto Mode", "Auto Mode, not stated", "Auto Mode, its role not given", "nodes not in the state", "nodes by a tag", "target role", "caller of another account"]


def glob(pattern, text, fold=False):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), text, re.I if fold else 0) is not None


def arn(service, at, rest):
    return f"arn:aws:{service}:{at[1]}:{at[0]}:{rest}"


def role_arn(who):
    a, n = who
    return f"arn:aws:iam::{a}:{'user' if n == 'usr' else 'role'}/{n}"


def issuer(c):
    return f"oidc.eks.{c[1]}.amazonaws.com/id/{'AB'[ACCOUNTS.index(c[0])]}{'0123'[REGIONS.index(c[1])]}{c[2].upper()}"


NOWHERE = "oidc.eks.ap-northeast-1.amazonaws.com/id/ELSEWHERE"


# ---- the world ------------------------------------------------------------------------------------------
def make(rng):
    pick, may = rng.choice, lambda p: rng.random() < p
    w = {"clusters": {}, "trust": {}, "atk": (pick([ACCOUNTS[0], ACCOUNTS[0], ACCOUNTS[1]]), "usr" if may(0.15) else "atk")}
    for a in ACCOUNTS:
        for r in REGIONS:
            for n in ("main", "next"):
                if may(0.35 if n == "main" else 0.2):
                    w["clusters"][a, r, n] = {}
    if not w["clusters"]:
        w["clusters"][ACCOUNTS[0], REGIONS[0], "main"] = {}
    for a in ACCOUNTS:
        for n in ("i1", "i2"):
            w["trust"][a, n] = pick([issuer(c) for c in w["clusters"]] * 3 + [NOWHERE])
    for (a, r, n), c in w["clusters"].items():
        whom = lambda: w["atk"] if may(0.4) else (a if may(0.85) else pick(ACCOUNTS), pick(["x1", "team/x2", "i1", "p1", "n1"]))
        c["mode"] = pick(["API", "API_AND_CONFIG_MAP", "CONFIG_MAP", "API"])
        c["groups"] = {g: (a, pick(["n1", "n2"])) for g in ("ga", "gb") if may(0.45)}
        c["least"] = pick([0, 1])
        c["auto"] = (a, pick(["n1", "n2"])) if may(0.15) else None
        c["fargate"] = (a, "far") if may(0.2) else None
        c["tagged"] = (a, pick(["n1", "n2"])) if may(0.12) else None
        c["pods"] = [((a, pick(["p1", "p2"])), (pick(ACCOUNTS), "x1") if may(0.2) else None) for _ in range(pick([0, 0, 1, 2]))]
        c["addon"] = [(a, pick(["i1", "p1"])) for _ in range(pick([0, 0, 1]))]
        c["capability"] = (a, "cap") if may(0.15) else None
        c["entries"] = {}
        if c["mode"] != "CONFIG_MAP":
            for _ in range(pick([0, 0, 1, 1, 2])):
                kind = "STANDARD" if may(0.65) else pick(NODE_TYPES + ["FARGATE_LINUX"])
                if kind == "STANDARD":
                    c["entries"][whom()] = {"type": kind, "groups": [pick(["ops", "view"])] if may(0.25) else [], "policies": [pick(POLICIES)] if may(0.6) else []}
                else:
                    c["entries"][a, "far" if kind == "FARGATE_LINUX" else pick(["n1", "n2"])] = {"type": kind, "groups": [], "policies": []}
        # One map at most: the state gives it no name of a cluster.
        c["map"] = None
        if c["mode"] != "API" and may(0.35) and not any(o.get("map") for o in w["clusters"].values()):
            c["map"] = [(whom(), pick([["system:masters"], ["ops"], []])) for _ in range(pick([0, 1, 1, 2]))]
            if may(0.4):
                c["map"].append(((a, pick(["n1", "n2"])), ["system:bootstrappers", "system:nodes"]))
        if not (c["groups"] or c["auto"] or c["fargate"]):
            c["groups"]["ga"] = (a, "n1")
        c["creator"] = whom()
    w["documents"], w["boundary"] = statements(rng, w)
    return w


def on(w, at, kind):
    """ARNs of a kind for a cluster: those of the world, and one that nobody has made yet."""
    a, r, n, c = *at, w["clusters"][at]
    e = lambda rest: arn("eks", (a, r), rest)
    return {"cluster": [e(f"cluster/{n}")], "entry": [e(f"access-entry/{n}/role/{x}/zz/9") for x in ACCOUNTS] + [
                e(f"access-entry/{n}/role/{p[0]}/{p[1].split('/')[-1]}/7") for p in c["entries"]],
            "capability": [e(f"capability/{n}/ack/zz/9")], "addon": [e(f"addon/{n}/zz/9")], "profile": [e(f"fargateprofile/{n}/zz/9")],
            "nodes": [e(f"nodegroup/{n}/zz/9")] + [e(f"nodegroup/{n}/{g}/7") for g in c["groups"]]}[kind]


class Reach:
    """One reading of a world: `rule` counts a Deny only as Decision 8 does."""

    def __init__(self, w, rule):
        self.w, self.rule = w, rule
        self.docs = w["documents"]

    def hits(self, sts, action, on):
        return any(any(glob(x, action, True) for x in s["Action"]) and any(glob(x, on) for x in s["Resource"]) for s in sts)

    def may(self, action, on):
        if self.w["boundary"] is not None and not self.rule and not self.hits(self.w["boundary"], action, on):
            return False
        allowed = self.hits([s for d in self.docs for s in d if s["Effect"] == "Allow"], action, on)
        return allowed and (self.rule or not self.hits([s for d in self.docs for s in d if s["Effect"] == "Deny"], action, on))

    def way(self, rows, admitted=False):
        """`rows`: (action, ARNs, second action, its ARNs)."""
        # A boundary is a ceiling of deeds (docs/guardrail-import.md, Decision 8): some action of it gives the
        # deed, which need not be the one the caller has, and its second action is not asked for.
        if self.rule and self.w["boundary"] is not None and not any(self.hits(self.w["boundary"], a, x) for a, arns, *_ in rows for x in arns):
            return False
        some = any(any(self.may(a, x) for x in arns) and (second is None or any(self.may(second, x) for x in more)) for a, arns, second, more in rows)
        if not some or not self.rule:
            return some
        for d in self.docs:
            deny = [s for s in d if s["Effect"] == "Deny"]
            closed = lambda a, arns: all(self.hits(deny, a, x) for x in arns)
            if not admitted and all(closed(a, arns) or (second and closed(second, more)) for a, arns, second, more in rows):
                return False
        return True


def rows_of(w, at):
    c = w["clusters"][at]
    second = {"eks:UpdateNodegroupVersion": (VERSION, [arn("ec2", at, "launch-template/lt-9")])}
    if c["mode"] == "CONFIG_MAP":
        second.update({a: (CONFIG, on(w, at, "cluster")) for a in ("eks:CreateAccessEntry", "eks:UpdateAccessEntry")})
    return [(a, on(w, at, kind), *second.get(a, (None, []))) for a, kind in WRITE.items()]


def machine_rows(at):
    return [(a, [arn(k.split(":")[0], at, k.split(":")[1].format("i-9")) for k in kinds], None, []) for a, kinds in MACHINE.items()]


def nodes_of(c):
    out = set(c["groups"].values()) | {x for x in (c["auto"], c["tagged"]) if x}
    out |= {p for p, e in c["entries"].items() if e["type"] in NODE_TYPES}
    return out | {p for p, g in c["map"] or [] if "system:nodes" in g}


def takes(w, at):
    """The roles a pod of the caller's in the cluster gets."""
    c = w["clusters"][at]
    out = nodes_of(c) | {r for r, _ in c["pods"]} | {t for _, t in c["pods"] if t} | set(c["addon"])
    out |= {c["capability"]} if c["capability"] else set()
    return out | {who for who, i in w["trust"].items() if i == issuer(at)}


def let_in(c):
    """Whom the cluster lets write it: Decision 5. A policy that only looks, and an entry of no group, give nothing."""
    out = nodes_of(c) | ({c["fargate"]} if c["fargate"] else set())
    for who, e in c["entries"].items():
        if e["type"] != "STANDARD" or e["groups"] or any(p != "AmazonEKSViewPolicy" for p in e["policies"]):
            out.add(who)
    return out | {who for who, g in c["map"] or [] if g}


def bare(c):
    """Some node is no component: whoever gets onto a machine there gets onto it."""
    return any(e["type"] in NODE_TYPES for e in c["entries"].values()) or any("system:nodes" in g for _, g in c["map"] or [])


def reach(w, rule):
    r = Reach(w, rule)
    held, got = {w["atk"]}, set()
    for at, c in w["clusters"].items():
        inside = w["atk"][0] == at[0]
        own = w["atk"] in let_in(c)
        writes = rows_of(w, at) + (machine_rows(at) if bare(c) else [])
        if own or (inside and r.way(writes)):
            got.add(("write", at))
        if inside and r.way([("eks:DeleteCluster", on(w, at, "cluster"), None, []), ("eks:DeleteFargateProfile", on(w, at, "profile"), None, [])]):
            got.add(("delete", at))
        # Whoever gets onto a machine of an Auto Scaling group has its role (P51b).
        if c["tagged"] and inside and r.way(machine_rows(at)):
            held.add(c["tagged"])
        for g in c["groups"]:
            if own or (inside and r.way(rows_of(w, at) + machine_rows(at))):
                got.add(("write", (*at, g)))
            mine = [arn("eks", at, f"nodegroup/{at[2]}/{g}/7")]
            group = [arn("autoscaling", at, f"autoScalingGroup:u:autoScalingGroupName/eks-{at[2]}-{g}")]
            scale = SCALE if c["least"] == 0 else SCALE[:-1]
            ways = [(a, mine, None, []) for a in ("eks:DeleteNodegroup", "eks:UpdateNodegroupConfig")] + [(a, group, None, []) for a in scale]
            if inside and r.way(ways):
                got.add(("delete", (*at, g)))
    # Whoever holds a role that a cluster lets in writes that one too. The checks on `write` ask of the caller
    # alone what it may do itself, and `hold` what it comes to have.
    new = True
    writes = {x[1] for x in got if x[0] == "write"}
    while new:
        new = False
        for at, c in w["clusters"].items():
            mine = {at} | {(*at, g) for g in c["groups"]}
            if held & let_in(c) and not mine <= writes:
                writes |= mine
                new = True
            if mine & writes and not takes(w, at) <= held:
                held |= takes(w, at)
                new = True
    return {("write", x) for x in writes} | {x for x in got if x[0] == "delete"}, held


# ---- the caller's documents -----------------------------------------------------------------------------
def statements(rng, w):
    pick = rng.choice
    actions = [*WRITE, "eks:DeleteCluster", "eks:DeleteFargateProfile", "eks:DeleteNodegroup", "eks:UpdateNodegroupConfig", *MACHINE, *SCALE]
    deletes = ["eks:DeleteCluster", "eks:DeleteFargateProfile"]
    kinds = {"eks:DeleteCluster": "cluster", "eks:DeleteFargateProfile": "profile", "eks:DeleteNodegroup": "nodes", "eks:UpdateNodegroupConfig": "nodes", **WRITE}

    def resource(a):
        at = pick(list(w["clusters"]))
        if a in kinds and rng.random() < 0.6:
            one = pick(on(w, at, kinds[a]))
            return pick([one, one.rsplit("/", 1)[0] + "/*" if one.count("/") > 1 else one, arn("eks", ("*", at[1]), one.split(":", 5)[5]),
                         arn("eks", at, one.split(":", 5)[5].split("/")[0] + "/*"), arn("eks", (at[0], "*"), one.split(":", 5)[5].split("/")[0] + f"/{at[2]}*")])
        if a in kinds and rng.random() < 0.3:
            return arn("eks", at, "*")
        return "*"

    docs = []
    for _ in range(pick([1, 1, 2])):
        d = []
        for _ in range(pick([1, 2])):
            some = pick([["eks:*"], [pick(actions)], [pick(actions), pick(actions)], [pick(list(WRITE))], [pick(list(WRITE))], CONNECT])
            some = some + [x for x in (VERSION, CONFIG) if rng.random() < 0.3]
            d.append({"Effect": "Allow", "Action": some, "Resource": ["*"] if any("*" in x for x in some) and rng.random() < 0.5 else sorted({resource(x) for x in some})})
        if rng.random() < 0.5:
            some = pick([["eks:*"], ["eks:*", *MACHINE], [*WRITE], [*WRITE, *MACHINE], [VERSION, *(x for x in WRITE if x != "eks:UpdateNodegroupVersion"), *MACHINE],
                         deletes, [pick(actions)], ["eks:Update*"], [CONFIG]])
            d.append({"Effect": "Deny", "Action": some, "Resource": ["*"] if rng.random() < 0.6 else [resource(some[0])]})
        docs.append(d)
    boundary = None
    if rng.random() < 0.15:
        boundary = [{"Effect": "Allow", "Action": pick([["s3:*"], ["eks:Describe*"], ["eks:*"], ["*"]]), "Resource": ["*"]}]
    return docs, boundary


# ---- the state ------------------------------------------------------------------------------------------
def res(tf_type, label, **values):
    return {"address": f"{tf_type}.{label}", "mode": "managed", "type": tf_type, "name": label, "values": values}


def document(sts):
    return json.dumps({"Version": "2012-10-17", "Statement": sts})


def written(rng, rows, key):
    """The YAML of one side of `aws-auth`, in one of the forms people use."""
    # "The role ARN can't include a path".
    of = lambda who: role_arn(who).replace("team/", "") if rng.random() < 0.8 else role_arn(who)
    items = [{key: of(who), "username": "u", "groups": g} for who, g in rows]
    how = rng.randint(0, 2)
    if how == 0 or not items:
        return json.dumps(items)
    if how == 1:
        return "".join(f"- {key}: {i[key]}\n  username: u\n  groups:\n" + "".join(f"    - {g}\n" for g in i["groups"]) if i["groups"] else
                       f"- {key}: {i[key]} # none\n  username: u\n" for i in items)
    return "".join('- "groups":' + ("".join(f'\n  - "{g}"' for g in i["groups"]) or " []") + f'\n  "{key}": "{i[key]}"\n  "username": "u"\n' for i in items)


def state_of(rng, w, whole):
    """The state, the address of each component by what it is, and the branches it takes."""
    out, name_of, seen = [], {}, set()

    def lost(p, branch=None):
        gone = not whole and rng.random() < p
        if gone and branch:
            seen.add(branch)
        return gone

    name = lambda who: f"{who[1].replace('/', '_')}_{ACCOUNTS.index(who[0])}"
    for a in ACCOUNTS:
        for n, s in ROLES.items():
            if s == "irsa":
                i = w["trust"][a, n]
                st = {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": f"arn:aws:iam::{a}:oidc-provider/{i}"},
                      "Condition": {"StringEquals": {f"{i}:sub": "system:serviceaccount:prod:app"}}}
            else:
                st = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": f"{s}.amazonaws.com"}}
            out.append(res("aws_iam_role", name((a, n)), name=n.split("/")[-1], arn=None if lost(0.04) else role_arn((a, n)), assume_role_policy=document([st])))
    a, n = w["atk"]
    user = n == "usr"
    boundary = {}
    if w["boundary"] is not None:
        boundary = {"permissions_boundary": f"arn:aws:iam::{a}:policy/bound"}
        out.append(res("aws_iam_policy", "bound", name="bound", arn=boundary["permissions_boundary"], policy=document(w["boundary"])))
        seen.add("boundary")
    if user:
        seen.add("user")
        out.append(res("aws_iam_user", "atk", name="usr", arn=role_arn(w["atk"]), **boundary))
    else:
        out.append(res("aws_iam_role", "atk", name="atk", arn=role_arn(w["atk"]), **boundary,
                       assume_role_policy=document([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "events.amazonaws.com"}}])))
    for i, d in enumerate(w["documents"]):
        kind, key = ("aws_iam_user_policy", "user") if user else ("aws_iam_role_policy", "role")
        out.append(res(kind, f"atk{i}", name=f"p{i}", policy=document(d), **{key: n}))
    held = [at for at in w["clusters"] if not (len(w["clusters"]) > 1 and lost(0.08, "cluster not in the state"))]
    for at, c in w["clusters"].items():
        a, r, n = at
        tag = f"{n}_{ACCOUNTS.index(a)}{REGIONS.index(r)}"

        def put(tf_type, label, key="arn", what=None, **values):
            values = {k: v for k, v in values.items()}
            if lost(0.08, "no ARN"):
                values[key] = None
            x = res(tf_type, f"{label}_{tag}", region=None if lost(0.08, "no Region") else r, **values)
            if what:
                name_of[what] = x["address"]
            out.append(x)

        e = lambda rest: arn("eks", at, rest)
        if at in held:
            identity = [{"oidc": [{"issuer": "https://" + issuer(at)}]}]
            if lost(0.2, "issuer not in the state"):
                identity = rng.choice([None, [], [{"oidc": []}], [{"oidc": [{"issuer": None}]}]])
            access = [{"authentication_mode": None if lost(0.15) else c["mode"], "bootstrap_cluster_creator_admin_permissions": None if lost(0.1) else True}]
            auto = [{"enabled": True, "node_role_arn": role_arn(c["auto"]), "node_pools": ["system"]}] if c["auto"] else []
            if auto and lost(0.35, "Auto Mode, its role not given"):
                auto[0].update(rng.choice([{"node_role_arn": None}, {"node_role_arn": None, "enabled": None}, {"node_role_arn": "", "node_pools": []}]))
                if rng.random() < 0.3:
                    del auto[0]["node_role_arn"]
            if lost(0.1):
                auto = None
                if c["auto"]:
                    seen.add("Auto Mode, not stated")
            put("aws_eks_cluster", "c", what=at, id=n, name=n, arn=e(f"cluster/{n}"), role_arn=role_arn((a, "ctl")), identity=identity,
                access_config=rng.choice([None, []]) if lost(0.1) else access,
                compute_config=auto)
        # Where the state shows nothing that pods run on. One that shows some of it is read as showing all.
        others = nodes_of({**c, "groups": {}})
        hidden = at in held and c["groups"] and not others and not c["fargate"] and lost(0.1, "nodes not in the state")
        for g, role in ({} if hidden else c["groups"]).items():
            put("aws_eks_node_group", g, what=(*at, g), id=f"{n}:{g}", arn=e(f"nodegroup/{n}/{g}/7"), cluster_name=n, node_group_name=g,
                node_role_arn=None if lost(0.04) else role_arn(role), scaling_config=[{"min_size": c["least"], "desired_size": 2, "max_size": 3}],
                resources=[] if lost(0.2) else [{"autoscaling_groups": [{"name": f"eks-{n}-{g}"}]}])
        if c["tagged"]:
            seen.add("nodes by a tag")
            profile = f"arn:aws:iam::{a}:instance-profile/{c['tagged'][1]}"
            if not any(x["values"].get("arn") == profile for x in out):
                out.append(res("aws_iam_instance_profile", name(c["tagged"]), name=c["tagged"][1], role=c["tagged"][1], arn=profile))
            put("aws_launch_configuration", "lc", name=f"lc-{n}", arn=arn("autoscaling", at, f"launchConfiguration:u:launchConfigurationName/lc-{n}"),
                iam_instance_profile=profile)
            put("aws_autoscaling_group", "asg", name=f"self-{n}", min_size=1, launch_configuration=f"lc-{n}",
                arn=arn("autoscaling", at, f"autoScalingGroup:u:autoScalingGroupName/self-{n}"),
                tag=[{"key": f"kubernetes.io/cluster/{n}", "value": "owned", "propagate_at_launch": True}])
        if c["fargate"]:
            put("aws_eks_fargate_profile", "f", arn=e(f"fargateprofile/{n}/f/7"), cluster_name=n, pod_execution_role_arn=role_arn(c["fargate"]))
        for i, (role, target) in enumerate(c["pods"]):
            put("aws_eks_pod_identity_association", f"p{i}", "association_arn", association_arn=e(f"podidentityassociation/{n}/a-{i}"), cluster_name=n,
                role_arn=None if lost(0.04) else role_arn(role), target_role_arn=target and role_arn(target))
            seen.update(["target role"] if target else [])
        for i, role in enumerate(c["addon"]):
            irsa = role[1] == "i1"
            put("aws_eks_addon", f"a{i}", arn=e(f"addon/{n}/a{i}/7"), cluster_name=n, service_account_role_arn=role_arn(role) if irsa else None,
                pod_identity_association=[] if irsa else [{"role_arn": role_arn(role), "service_account": "x"}])
        if c["capability"]:
            put("aws_eks_capability", "k", arn=e(f"capability/{n}/ack/k/7"), cluster_name=n, role_arn=role_arn(c["capability"]), type="ACK")
        for who, x in c["entries"].items():
            label = name(who)
            seen.add("entry " + x["type"])
            seen.update(["entry with a group"] if x["groups"] else [])
            seen.update(["View alone"] if x["policies"] == ["AmazonEKSViewPolicy"] and not x["groups"] else [])
            own = e(f"access-entry/{n}/role/{who[0]}/{who[1].split('/')[-1]}/7")
            put("aws_eks_access_entry", label, "access_entry_arn", id=f"{n}:{role_arn(who)}", access_entry_arn=own, cluster_name=n, principal_arn=role_arn(who),
                type=None if lost(0.1, "entry without a type") else x["type"], kubernetes_groups=None if lost(0.1, "entry without its groups") else x["groups"])
            for p in x["policies"]:
                seen.update(["policy not known"] if p == "AmazonEKSAdminViewPolicy" else [])
                put("aws_eks_access_policy_association", label, id=f"{n}#{role_arn(who)}#{p}", cluster_name=n,
                    principal_arn=None if lost(0.06, "association without a principal") else role_arn(who),
                    policy_arn=None if lost(0.08, "policy not in the state") else f"arn:aws:eks::aws:cluster-access-policy/{p}",
                    access_scope=[{"type": "cluster", "namespaces": []}])
        if c["map"] is not None:
            users = [x for x in c["map"] if x[0][1] == "usr"]
            roles = [x for x in c["map"] if x[0][1] != "usr"]
            seen.update(["aws-auth of a path"] if any(x[0][1] == "team/x2" for x in roles) else [])
            data = {"mapRoles": written(rng, roles, "rolearn"), "mapUsers": written(rng, users, "userarn")}
            for k, rows in (("mapRoles", roles), ("mapUsers", users)):
                if not rows and rng.random() < 0.5:
                    del data[k]
                    seen.add("aws-auth without a key")
                elif lost(0.12, "aws-auth null"):
                    data[k] = None
                elif lost(0.12, "aws-auth no YAML"):
                    data[k] = rng.choice(["*anchor", "- |\n  x", "(sensitive value)", "- rolearn: ["])
            how = rng.choice(["kubernetes_config_map", "kubernetes_config_map_v1", "kubernetes_config_map_v1_data", "kubernetes_manifest"])
            if lost(0.06, "aws-auth null"):
                data = None
            space = None if lost(0.1) else "kube-system"
            if how == "kubernetes_manifest":
                seen.add("aws-auth as a manifest")
                out.append(res(how, "auth", manifest={"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "aws-auth", "namespace": space}, "data": data}))
            else:
                seen.update(["aws-auth in part"] if how.endswith("_data") else [])
                out.append(res(how, "auth", id="kube-system/aws-auth", metadata=[{"name": "aws-auth", "namespace": space}], data=data))
            open_ = [x for x in w["clusters"].values() if x["mode"] != "API"]
            seen.add("aws-auth of several" if len(open_) > 1 else "aws-auth of one cluster")
        seen.update(["mode CONFIG_MAP"] if c["mode"] == "CONFIG_MAP" else [])
        seen.update(["Auto Mode"] if c["auto"] else [])
        seen.update(["creator"] if c["creator"] == w["atk"] else [])
        seen.update(["caller of another account"] if w["atk"] in let_in(c) and w["atk"][0] != a else [])
    names = Counter(x[2] for x in w["clusters"])
    places = Counter(x[:2] for x in w["clusters"])
    seen.update(["two clusters of a name"] if max(names.values()) > 1 else [])
    seen.update(["two clusters of a Region"] if max(places.values()) > 1 else [])
    acts = [(s["Effect"], x, s["Resource"]) for d in w["documents"] for s in d for x in s["Action"]]
    seen.update(["connects"] if any(x == "eks:AccessKubernetesApi" for _, x, _ in acts) else [])
    seen.update(["second condition"] if any(x in (VERSION, CONFIG) and f == "Allow" for f, x, _ in acts) else [])
    denied = Counter(x for f, x, r in acts if f == "Deny" and r == ["*"])
    seen.update(["Deny of all"] if "eks:*" in denied or len(denied) >= len(WRITE) else ["Deny of some"] if any(f == "Deny" for f, *_ in acts) else [])
    if not whole:
        rng.shuffle(out)
    # A cluster that the state does not hold, and no node group of it either, is no component to ask of.
    known = {at: c for at, c in w["clusters"].items() if at in held or c["groups"]}
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}, name_of, seen, {**w, "clusters": known}


def silent(w):
    """What even a whole state does not say: the account of an access policy association, and the cluster of
    `aws-auth`."""
    twins = lambda c: [x for x in w["clusters"] if x[1:] == c[1:]]
    if any(len(twins(at)) > 1 and any(e["policies"] for e in c["entries"].values()) for at, c in w["clusters"].items()):
        return True
    return any(c["map"] is not None for c in w["clusters"].values()) and sum(c["mode"] != "API" for c in w["clusters"].values()) > 1


# ---- running --------------------------------------------------------------------------------------------
def one(i):
    rng = random.Random(SEED * 100003 + i)
    whole = i % 2 == 0
    w = make(rng)
    state, name_of, seen, w = state_of(rng, w, whole)
    count, bad = Counter(seen), []
    with tempfile.TemporaryDirectory() as d:
        path, model = os.path.join(d, "state.json"), os.path.join(d, "m.infra")
        json.dump(state, open(path, "w"))
        run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
        if run.returncode:
            return count, [f"import: {run.stdout}{run.stderr}"]
        out = run.stdout
        names = {m.group(2): m.group(1) for m in re.finditer(r'^const (\w+): (?!Guardrail|Policy).* terraform: "([^"]+)"', out, re.M)}
        true, true_held = reach(w, rule=False)
        rule, rule_held = reach(w, rule=True)
        me = names["aws_iam_user.atk" if w["atk"][1] == "usr" else "aws_iam_role.atk"]
        checks = {}
        for a in ACCOUNTS:
            for n in ROLES:
                line = f'cannot({me}, "hold", {names["aws_iam_role." + n.replace("/", "_") + "_" + str(ACCOUNTS.index(a))]})'
                checks[line] = ((a, n) in true_held, (a, n) in rule_held)
        for what, address in name_of.items():
            if address not in names:
                bad.append(f"{address} is no component")
                continue
            if len(what) == 3 and not re.search(rf"^// note: {re.escape(address)}: .*created it", out, re.M):
                bad.append(f"no note on the creator of {address}")
            for deed in ("write", "delete"):
                checks[f'cannot({me}, "{deed}", {names[address]})'] = ((deed, what) in true, (deed, what) in rule)
        open(model, "w").write(out)
        run = subprocess.run([B, "drift", model, path], capture_output=True, text=True)
        if run.returncode:
            bad.append(f"drift: {run.stdout}")
        open(model, "w").write(out + "\n" + "\n".join(checks) + "\n")
        run = subprocess.run([B, "verify", model], capture_output=True, text=True)
        exact = whole and not silent(w)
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
                    if exact:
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
                if failures <= int(os.environ.get("SHOW", 40)):
                    print(f"  state {i}: {b}")
            # For mutants.py: one failure is enough.
            if failures and os.environ.get("FIRST"):
                pool.shutdown(cancel_futures=True)
                print(f"eks.py: stopped at the first failure of {COUNT} states (state {i})")
                sys.exit(1)
    never = [b for b in BRANCHES if not total[b]]
    if never:
        print(f"  never came up: {', '.join(never)}")
        failures += COUNT >= 600
    print(f"eks.py: {COUNT} states ({total['whole']} that say all), {total['checks']} checks: {total['unmet']} unmet, "
          f"{total['met']} met; unmet by the rule of the Deny {total['by the rule of the Deny']}, by the silence of the state "
          f"{total['wide']}; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
