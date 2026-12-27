#!/usr/bin/env python3
"""net.py [path/to/infracle] [count] [seed]: where the compute that runs as a role is in the networks, what guards
it, and to which queues it sends, on random states (docs/compute-roles.md, Implemented (P51f)).

Each world is of one cloud. It is built first and knows everything. On AWS: two accounts and two Regions with VPCs whose
groups have the same names, subnets with a route to an internet gateway or without, by their own route table or by the
main one of the VPC, security groups whose rules admit every address, a subnet, a VPC or a group, and compute of every
kind of P51b and P51d. On Google Cloud: two projects with networks and subnetworks of the same names, rules by tag, by
account and for all, and compute of every kind of P51c and P51d. Then the state is written: a third of the states say all
that a state can say; the others write each attribute of ATTRIBUTES as null, leave it out, write it empty or with a part
withheld, or name something that the state does not hold.

What an attacker on the Internet reaches is computed twice, each time by the search written here:

  - `truth`, on the world: every machine by itself, with its own subnet, its own groups and its own public address, and a
    load balancer that connects to what it serves;
  - `rule`, on the world as the table of the memo reads it: a component is in every network of its machines behind all of
    their guards, a subnet is as public as its route table, and what no state can say of the kind (the network of a task
    definition that no service names and of a Batch job, a machine behind Auto Mode) is any subnet of the VPC and an unknown guard.

What `truth` reaches with N components taken and `resistsCompromise(_, N)` calls `met` fails the run, but for EXCEPTIONS,
each of which has to have its note in the import. In a state that says all, any difference from `rule` fails it. In the
others an `unmet` that `rule` does not reach is counted (`wide`). So fail: a component without `attaches` that is no stack
and no state machine; a sender of the world that the import does not write; a sender without a set in its `runsAs` that
may send, and a set that may send in the `runsAs` of what is none; an import that `verify` refuses, or that differs from
its own state; and, in a run of 12,000 states or more, a kind, an attribute or a form of it that never came up, and in
one of 40,000 an exception.

Not built, so this run says nothing of them: NAT gateways, VPNs, peerings and Transit Gateways, IPv6, network ACLs,
prefix lists, ports; deny rules and firewall policies; Shared VPC; proxy-only subnetworks; a component that reads a queue itself, whose
readers here are a function of its own; resource policies of a queue; groups and users as senders (tests); the versions of a launch template before the latest, but for
one that the state does not hold; network attachments of a template; clusters of several subnetworks.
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
ACCOUNTS, REGIONS = ["111111111111", "222222222222"], ["ap-northeast-1", "eu-west-1"]
PROJECTS, GREGION = ["shop-a", "shop-b"], "asia-northeast1"
GONE = object()  # an attribute that the state does not write
N, A, E, P, D = "null", "absent", "empty", "partial", "dangling"
# The attributes that place or guard each kind, by the provider schemas (hashicorp/aws 6.75.0, hashicorp/google), and the
# forms in which the state does not settle them. `[]` for a block and a list that the provider writes from the API is a
# statement where the world has none, and is written there too.
ATTRIBUTES = {
    "aws_ecs_service": {"network_configuration": (N, A, E), "network_configuration.subnets": (N, A, E, P, D), "network_configuration.security_groups": (N, A, P, D),
                        "capacity_provider_strategy": (N, A)},
    "aws_ecs_task_set": {"network_configuration": (N, A, E), "network_configuration.subnets": (N, A, E, P, D), "network_configuration.security_groups": (N, A, P, D)},
    "aws_ecs_express_gateway_service": {"network_configuration": (N, A, E), "network_configuration.subnets": (N, A, E, P, D), "network_configuration.security_groups": (N, A, P, D)},
    "aws_ecs_task_definition": {"network_mode": (N, A)},
    "aws_autoscaling_group": {"vpc_zone_identifier": (N, A, E, P, D), "launch_template": (D,), "launch_configuration": (D,)},
    "aws_launch_template": {"network_interfaces": (N, A), "network_interfaces.subnet_id": (N, A, E, D), "network_interfaces.security_groups": (N, A, P, D),
                            "vpc_security_group_ids": (N, A, P, D), "security_group_names": (A, D)},
    "aws_launch_configuration": {"security_groups": (N, A, P, D)},
    "aws_codebuild_project": {"vpc_config": (N, A), "vpc_config.subnets": (N, A, E, P, D), "vpc_config.security_group_ids": (N, A, E, P, D), "vpc_config.vpc_id": (N, A, E, D)},
    "aws_codebuild_project.environment": {"": (N, A, E), "fleet": (N, A), "fleet.fleet_arn": (N, A, D)},
    "aws_codebuild_fleet": {"vpc_config": (N, A), "vpc_config.subnets": (N, A, E, P, D), "vpc_config.security_group_ids": (N, A, E, P, D), "vpc_config.vpc_id": (N, A, E, D)},
    # A target of a rule, a schedule, a pipe or a state of a state machine.
    "start of a task": {"": (N, A), "task_definition_arn": (N, A), "network_configuration": (N, A, E), "network_configuration.subnets": (N, A, E, P, D),
                        "network_configuration.security_groups": (N, A, P, D)},
    "aws_glue_job": {"connections": (A, P, D)},
    "aws_glue_connection": {"physical_connection_requirements": (N, A), "physical_connection_requirements.subnet_id": (N, A, E, D),
                            "physical_connection_requirements.security_group_id_list": (N, A, E, P, D)},
    "aws_batch_compute_environment": {"compute_resources": (N, A, E), "compute_resources.subnets": (N, A, E, P, D), "compute_resources.security_group_ids": (N, A, P, D)},
    "aws_eks_cluster": {"vpc_config": (N, A, E), "vpc_config.subnet_ids": (N, A, E, P, D), "vpc_config.security_group_ids": (N, A, P, D), "vpc_config.vpc_id": (N, A, E, D),
                        "vpc_config.cluster_security_group_id": (N, A, E, D), "vpc_config.endpoint_public_access": (N, A), "vpc_config.public_access_cidrs": (N, A, E, P)},
    "aws_eks_node_group": {"subnet_ids": (N, A, E, P, D), "launch_template": (N, A), "remote_access": (N, A), "remote_access.source_security_group_ids": (N, A, P, D), "cluster_name": (D,)},
    "aws_eks_fargate_profile": {"subnet_ids": (N, A, E, P, D)},
    "aws_subnet": {"route table": (D,)},
    "instance template": {"network_interface": (N, A, E), "network_interface.network": (N, A, D), "network_interface.subnetwork": (N, A, D), "network_interface.access_config": (N, A), "network_interface.ipv6_access_config": (N, A),
                          "tags": (A, P)},
    "instance group manager": {"version": (N, A, E), "version.instance_template": (D,), "stateful_external_ip": (N, A)},
    "per instance config": {"preserved_state": (N, A), "preserved_state.external_ip": (N, A)},
    "google_cloud_run_v2_job": {"vpc_access": (N, A), "vpc_access.connector": (D,), "vpc_access.network_interfaces": (N, A), "vpc_access.network_interfaces.network": (N, A, D),
                                "vpc_access.network_interfaces.subnetwork": (N, A, D), "vpc_access.egress": (N, A), "vpc_access.network_interfaces.tags": (A, P)},
    "google_vpc_access_connector": {"network": (N, A, D), "subnet": (N, A)},
    "google_composer_environment": {"config": (N, A, E), "config.node_config": (N, A, E), "config.node_config.network": (N, A, D), "config.node_config.subnetwork": (N, A, D),
                                    "config.node_config.tags": (A, P), "config.private_environment_config": (N, A), "config.web_server_network_access_control": (N, A),
                                    "config.web_server_network_access_control.allowed_ip_range": (N, A, E)},
    "google_container_cluster": {"network": (N, A, D), "subnetwork": (N, A, D), "private_cluster_config": (N, A), "private_cluster_config.enable_private_nodes": (N, A),
                                 "private_cluster_config.enable_private_endpoint": (N, A), "master_authorized_networks_config": (N, A), "master_authorized_networks_config.cidr_blocks": (N, A),
                                 "master_authorized_networks_config.gcp_public_cidrs_access_enabled": (N, A), "control_plane_endpoints_config": (N, A), "node_config.tags": (A, P),
                                 "cluster_autoscaling": (N, A), "cluster_autoscaling.auto_provisioning_defaults.service_account": (A,)},
    "google_container_node_pool": {"network_config": (N, A), "network_config.subnetwork": (D,), "network_config.enable_private_nodes": (N, A), "cluster": (D,), "node_config.tags": (A, P)},
}
KINDS = ["service awsvpc", "service on hosts", "task set", "express", "definition", "group by a template", "group by a configuration", "build", "build outside", "build on a fleet", "glue", "glue outside",
         "batch", "stack", "machine", "cluster", "cluster with Fargate", "cluster with Auto Mode", "node group",
         "zonal group", "regional group", "job outside", "job in a subnetwork", "job by a connector", "composer 1", "composer 2", "composer 3", "gke", "gke with its nodes", "node pool"]
OF_AWS = KINDS.index("zonal group")
# A `met` that is wrong and has its note, as the memo lists it.
EXCEPTIONS = {
    "a load balancer": r"through a load balancer",
    # The reading of an instance is older than this stage, which leaves it alone: it is the target here, and a hop.
    "an instance or a balancer whose subnet has no route table in the state": r"no route table association|route_table_id .* is not in the state",
    "an instance whose subnet or group is not in the state": r"^// note: aws_instance\.\w+: .* is not in the state|^// note: google_compute_instance\.\w+: .* not in the state",
}


def arn(service, at, rest):
    return f"arn:aws:{service}:{at[1]}:{at[0]}:{rest}"


# ---- the search -------------------------------------------------------------------------------------------
# A place is (network, address): the subnet, or the VPC itself for `rule`; "Internet" for a public one of Google Cloud, or
# outside every network. A guard is ("all",), ("from", set of networks), ("group", id), ("rules", network, tags, account)
# or ("within",): every network and not the Internet.
RANGES = ["203.0.113.0/24", "198.51.100.0/24"]


class Search:
    def __init__(self, w):
        self.w = w

    def up(self, n):
        out = [n]
        while n in self.w["part"]:
            n = self.w["part"][n]
            out.append(n)
        return out

    def carries(self, a, b, public):
        """Packets of a machine in the network `a` get to one in `b`; `public` tells whether a subnet has a way out."""
        if a == b or (a != "Internet" and b != "Internet" and self.up(a)[-1] == self.up(b)[-1]):
            return True
        return (a == "Internet" or public(a)) and (b == "Internet" or public(b))

    def admits(self, guard, src):
        nets, guards, who = src
        kind = guard[0]
        over = {x for n in nets for x in self.up(n)}
        if kind == "all":
            return True
        if kind == "within":
            return bool(over - {"Internet"})
        if kind == "from":
            return bool(over & guard[1]) or who in guard[1]
        if kind == "group":
            mine = {g[1] for g in guards if g[0] == "group"}
            for source in self.w["groups"][guard[1]]:
                if source == "all" or source in over or source in mine:
                    return True
            return False
        for rule in self.w["rules"]:
            if rule["network"] != guard[1] or not (rule["for"] is None or rule["for"] in guard[2]):
                continue
            theirs = {(t, g[1]) for g in guards if g[0] == "rules" for t in g[2]}
            for source in rule["from"]:
                if source == "all" or source in over or (source[0] == "tag" and (source[1], guard[1]) in theirs):
                    return True
        return False

    def reach(self, machines, public, balancers=()):
        """How many components are taken before each is reached. `machines`: component -> [(networks, guards)]."""
        far, best = {}, {"Internet": 0}
        # A range that a door names is somebody's outside, who may be taken over too (docs/compromise.md, S2a).
        machines = {**machines, **{r: [(["Internet"], [("all",)])] for r in RANGES}}
        todo = ["Internet"]
        for b in balancers:
            machines = {**machines, ("lb", b["name"]): [([s], [("group", b["group"])]) for s in b["subnets"]]}
        while todo:
            todo.sort(key=lambda x: -best[x])
            at = todo.pop()
            here = [(["Internet"], [], at)] if at == "Internet" else [(n, g, at) for n, g in machines[at]]
            only = next((b["serves"] for b in balancers if at == ("lb", b["name"])), None)
            for name, places in machines.items():
                if name == at or (only is not None and name not in only):
                    continue
                hit = any(self.carries(a, b, public) and any(self.admits(x, src) for x in guards) for src in here for nets, guards in places for a in src[0] for b in nets)
                if not hit:
                    continue
                far[name] = min(far.get(name, 99), best[at])
                cost = best[at] + (0 if isinstance(name, tuple) and name[0] == "lb" else 1)
                if cost < best.get(name, 99):
                    best[name] = cost
                    todo.append(name)
        for q, senders in self.w["queues"].items():
            costs = [best[s] for s in senders if s in best]
            if costs:
                far[q] = min(costs)
        return far


# ---- the world of AWS --------------------------------------------------------------------------------------
def make_aws(rng):
    pick, may = rng.choice, lambda p: rng.random() < p
    w = {"cloud": "aws", "part": {}, "groups": {}, "rules": [], "queues": {}, "vpcs": {}, "subnets": {}, "in": {}, "compute": [], "lbs": [], "stores": []}
    places = [(a, r) for a in ACCOUNTS for r in REGIONS]
    homes = rng.sample(places, pick([1, 1, 2, 3]))
    for at in homes:
        for k in range(pick([1, 1, 2])):
            v = f"vpc-{len(w['vpcs'])}"
            base = f"10.{len(w['vpcs'])}"
            w["vpcs"][v] = {"at": at, "cidr": f"{base}.0.0/16", "main": may(0.2)}
            for j in range(pick([1, 2, 3])):
                s = f"subnet-{len(w['subnets'])}"
                by_main = may(0.2)
                w["subnets"][s] = {"vpc": v, "at": at, "cidr": f"{base}.{j}.0/24", "main": by_main, "public": w["vpcs"][v]["main"] if by_main else may(0.45), "zone": at[1] + "ac"[j % 2]}
                w["part"][s] = v
            for name in ("default", "app", "db", "nodes")[: pick([2, 3, 4])]:
                w["in"][f"sg-{len(w['in'])}"] = {"vpc": v, "name": name, "at": at}
    of = lambda v, m, k: [x for x in m if m[x][k] == v]
    for g, x in w["in"].items():
        v = x["vpc"]
        rules = [g] if x["name"] in ("default", "nodes") else []
        for _ in range(pick([0, 1, 1, 2])):
            rules.append("all" if may(0.3) else pick([v] + of(v, w["subnets"], "vpc") + of(v, w["in"], "vpc")))
        w["groups"][g] = rules
    for i in range(pick([1, 2, 2, 3])):
        w["compute"].append(aws_compute(rng, w, pick(KINDS[:OF_AWS]), i, pick(homes)))
    w["compute"] = [c for c in w["compute"] if c]
    # What the attacker is after: a store behind a group.
    v = pick(list(w["vpcs"]))
    w["stores"].append({"name": "store0", "subnet": pick(of(v, w["subnets"], "vpc")), "group": pick(of(v, w["in"], "vpc"))})
    if may(0.3):
        seen = [c for c in w["compute"] if c["kind"] in ("service awsvpc", "group by a template")]
        if seen:
            c = pick(seen)
            v = w["part"][c["machines"][0]["subnet"]]
            w["lbs"].append({"name": "lb0", "vpc": v, "subnets": of(v, w["subnets"], "vpc"), "group": pick(of(v, w["in"], "vpc")), "serves": [c["name"], "web0"]})
            # An instance that the state shows behind it too: a role of the model has to have a member.
            w["stores"].append({"name": "web0", "subnet": pick(of(v, w["subnets"], "vpc")), "group": pick(of(v, w["in"], "vpc"))})
    if may(0.6):
        w["queues"]["queue0"] = [c["name"] for c in w["compute"] if c.get("sends")]
        w["queue at"] = pick(homes)
    return w


def aws_compute(rng, w, kind, i, at):
    pick, may = rng.choice, lambda p: rng.random() < p
    vpcs = [v for v, x in w["vpcs"].items() if x["at"] == at]
    v = pick(vpcs)
    subnets = [s for s, x in w["subnets"].items() if x["vpc"] == v]
    groups = [g for g, x in w["in"].items() if x["vpc"] == v]
    default = next(g for g in groups if w["in"][g]["name"] == "default")
    some = lambda xs, n=2: rng.sample(xs, min(len(xs), pick(range(1, n + 1))))
    c = {"kind": kind, "name": f"c{i}", "at": at, "vpc": v, "sends": may(0.5), "extra": {}, "default": default}
    x = c["extra"]
    where, own = some(subnets), some(groups) if may(0.8) else []
    x["subnets"], x["groups"] = where, own
    c["machines"] = [{"subnet": s, "groups": own or [default], "address": may(0.6)} for s in where]
    if kind in ("build outside", "glue outside"):
        c["machines"] = [{"subnet": "Internet", "groups": None, "address": True}]
    elif kind in ("stack", "machine"):
        c["machines"] = []
    elif kind in ("build", "build on a fleet"):
        x["groups"] = own or [default]
        for m in c["machines"]:
            m["address"] = False
    elif kind == "glue":
        x["subnets"], x["groups"] = where[:1], own or [default]
        c["machines"] = [{"subnet": where[0], "groups": x["groups"], "address": False}]
    elif kind == "express":
        # Its load balancer is part of it, and admits whoever gets to it.
        c["machines"] = [{"subnet": s, "groups": own or [default], "address": True, "open": True} for s in where]
    elif kind == "service awsvpc" and may(0.5):
        # Something else starts a task of its definition too, and gives it a network of its own.
        there, theirs = some(subnets), some(groups) if may(0.8) else []
        x["start"] = {"by": pick(["rule", "schedule", "pipe", "states"]), "subnets": there, "groups": theirs}
        c["machines"] += [{"subnet": s, "groups": theirs or [default], "address": may(0.6)} for s in there]
    elif kind == "definition":
        x["mode"] = pick(["awsvpc", "bridge", "host"])
    elif kind == "service on hosts":
        x["mode"] = pick(["bridge", "host", "none"])
        x["interfaces"] = False
    elif kind == "group by a template":
        x["interfaces"] = may(0.7)
        x["stale"] = may(0.15)
        x["pinned"] = pick(subnets) if x["interfaces"] and may(0.6) else None
        # "Amazon EC2 Auto Scaling ignores the subnets defined in the launch template": it says nothing.
    elif kind == "batch":
        x["groups"] = own or [default]
        for m in c["machines"]:
            m["groups"] = x["groups"]
    elif kind.startswith("cluster") or kind == "node group":
        nodes = next((g for g in groups if w["in"][g]["name"] == "nodes"), default)
        x["cluster group"] = nodes
        x["public"], x["cidrs"] = may(0.5), pick([["0.0.0.0/0"], ["203.0.113.0/24"], ["198.51.100.0/24", "203.0.113.0/24"]])
        x["fargate"] = some(subnets) if kind == "cluster with Fargate" else []
        x["auto"] = kind == "cluster with Auto Mode"
        # The network interfaces of the control plane and the pods on Fargate have no public address.
        c["machines"] = [{"subnet": s, "groups": (own or [default]) + [nodes], "address": False} for s in where]
        c["machines"] += [{"subnet": s, "groups": [nodes], "address": False} for s in x["fargate"]]
        if x["public"]:
            c["machines"].append({"subnet": "Internet", "groups": None, "address": True, "open": "0.0.0.0/0" in x["cidrs"], "ranges": [r for r in x["cidrs"] if r in RANGES]})
        x["nodes"] = None
        if kind == "node group" or not (x["fargate"] or x["auto"]):
            of = some(subnets)
            ssh = pick([None, None, "all", "groups"])
            template = own if ssh is None and own and may(0.4) else None
            x["nodes"] = {"subnets": of, "remote": ssh, "sources": some(groups) if ssh == "groups" else [], "template": template}
            x["node machines"] = [{"subnet": s, "groups": template or [nodes], "address": may(0.7), "open": ssh == "all", "from": x["nodes"]["sources"]} for s in of]
            c["machines"] += x["node machines"]
        if x["fargate"]:
            # The role that starts a pod on Fargate is not one that the pod has.
            c["sends"] = False
        if x["auto"]:
            c["machines"].append({"subnet": pick(subnets), "groups": [pick(groups)], "address": may(0.7)})
    return c


def guards_of(m):
    out = [("group", g) for g in m["groups"] or ()]
    if m.get("open"):
        out.append(("all",))
    out += [("member", g) for g in m.get("from", [])]
    if m.get("ranges"):
        out.append(("from", set(m["ranges"])))
    return out


class SearchAws(Search):
    def admits(self, guard, src):
        if guard[0] == "member":
            return guard[1] in {g[1] for g in src[1] if g[0] == "group"}
        return super().admits(guard, src)


def truth_aws(w, hidden=True, routes=(), gone=()):
    """`hidden`: with what the balancers serve that is no member of a target group in the file. `routes`: subnets that
    are no way out for an instance; `gone`: components that are left out."""
    machines = {}
    for c in w["compute"]:
        machines[c["name"]] = [([m["subnet"]], guards_of(m)) for m in c["machines"]]
        if c["extra"].get("node machines") and c["kind"] == "node group":
            machines[c["name"] + "n"] = [([m["subnet"]], guards_of(m)) for m in c["extra"]["node machines"]]
        if c["kind"] == "service on hosts":
            machines[c["name"] + "g"] = machines[c["name"]]
    for s in w["stores"]:
        machines[s["name"]] = [([s["subnet"]], [("group", s["group"])])]
    # A machine without a public address has no way to the Internet and is not reached from there.
    address = {}
    private = {}
    for name, places in list(machines.items()):
        c = next((c for c in w["compute"] if c["name"] == name or name in (c["name"] + "n", c["name"] + "g")), None)
        ms = c["machines"] if c and name[-1] != "n" else (c["extra"]["node machines"] if c else [{"address": True}])
        out = []
        for m, (nets, guards) in zip(ms, places):
            s = nets[0]
            if s != "Internet" and not m["address"]:
                private[s] = True
                nets = [s + "/private"]
            out.append((nets, guards))
        machines[name] = out
    for s in w["stores"]:
        if s["subnet"] in routes:
            machines[s["name"]] = [([s["subnet"] + "/private"], [("group", s["group"])])]
    machines = {k: v for k, v in machines.items() if k not in gone}
    return SearchAws(with_private(w)).reach(machines, lambda n: n in w["subnets"] and w["subnets"][n]["public"], w["lbs"] if hidden else shown_balancers(w, routes))


def with_private(w):
    return {**w, "part": {**w["part"], **{s + "/private": s for s in w["subnets"]}}}


def shown_balancers(w, routes):
    """The balancers with the one member that the file gives them; in one of `routes` they have no way out either."""
    return [{**b, "serves": ["web0"], "subnets": [s + "/private" if s in routes else s for s in b["subnets"]]} for b in w["lbs"]]


def rule_aws(w):
    """Every machine of a component behind every guard of it, and what no state says of the kind."""
    machines, near = {}, {}
    # A subnet without a route table of its own has that of its VPC, which the import does not read: any may be public.
    by_main = {s for s, x in w["subnets"].items() if x["main"]}
    unknown = lambda vs: ([v for v in vs] + [s for s, x in w["subnets"].items() if x["vpc"] in vs] + ["Internet"], [("all",)])
    here = lambda at: [v for v, x in w["vpcs"].items() if x["at"] == at]
    for c in w["compute"]:
        x, nets, guards = c["extra"], [], []
        if c["kind"] in ("stack", "machine"):
            machines[c["name"]] = []
            continue
        def place(ms):
            nets, guards = [], []
            for m in ms:
                nets.append(m["subnet"])
                guards += guards_of(m)
            return nets + (["Internet"] if set(nets) & by_main else []), guards
        ms = list(c["machines"])
        if c["kind"] == "definition":
            nets, guards = unknown(here(c["at"]))
        elif c["kind"] == "group by a template" and x["stale"]:
            nets, _ = place(ms)
            guards = [("all",)] + [("group", g) for g in w["in"] if w["in"][g]["vpc"] == c["vpc"]]
        elif x.get("auto"):
            nets, guards = place(ms[:-1])
            more = unknown([c["vpc"]])
            nets, guards = nets + more[0], guards + more[1] + [("group", g) for g in w["in"] if w["in"][g]["vpc"] == c["vpc"]]
        elif c["kind"] == "batch":
            # A job may be sent to every environment there, and no state says that it holds them all.
            nets, guards = unknown(here(c["at"]))
            guards += [("group", g) for g in w["in"] if w["vpcs"][w["in"][g]["vpc"]]["at"] == c["at"]]
            for o in w["compute"]:
                if o["kind"] == "batch" and o["at"] == c["at"]:
                    more = place(o["machines"])
                    nets, guards = nets + more[0], guards + more[1]
        else:
            nets, guards = place(ms)
        machines[c["name"]] = [(nets, guards)]
        if c["kind"] == "node group":
            machines[c["name"] + "n"] = [place(x["node machines"])]
        if c["kind"] == "service on hosts":
            machines[c["name"] + "g"] = machines[c["name"]]
    # Tasks of a definition run on the groups of the state too, and may be on them.
    hosts = [c for c in w["compute"] if c["kind"] in ("service on hosts", "group by a template", "group by a configuration")]
    for c in w["compute"]:
        if c["kind"] == "definition":
            nets, guards = machines[c["name"]][0]
            guards = guards + [("group", g) for g in w["in"] if w["vpcs"][w["in"][g]["vpc"]]["at"] == c["at"]]
            machines[c["name"]] = [(nets, guards)]
    for s in w["stores"]:
        # An instance in a subnet without a route table of its own has no route, as before this stage.
        machines[s["name"]] = [([s["subnet"] + ("/private" if s["subnet"] in by_main else "")], [("group", s["group"])])]
    return SearchAws(with_private(w)).reach(machines, lambda n: n in w["subnets"] and w["subnets"][n]["public"], shown_balancers(w, by_main))


# ---- the state of AWS --------------------------------------------------------------------------------------
class Writer:
    """Writes the resources, each attribute in a form, and counts the forms."""

    def __init__(self, rng, whole):
        self.rng, self.whole, self.out, self.seen, self.hidden = rng, whole, [], Counter(), set()

    def may(self, p):
        return self.rng.random() < p

    def hide(self, *what):
        """Some of these are not in the state."""
        if not self.whole:
            self.hidden |= {x for x in what if self.may(0.12)}

    def form(self, kind, key, value, given=True, refs=()):
        """`value` in some form of the attribute. `given`: whether the world has something there; `refs`: what it names."""
        forms = ATTRIBUTES[kind][key]
        if D in forms and any(r in self.hidden for r in refs):
            self.seen[f"{kind} {key} {D}"] += 1
        self.seen[f"{kind} {key} present" if given else f"{kind} {key} none"] += 1
        plain = [f for f in forms if f != D and (given or f in (N, A, P))]
        if self.whole or not plain or not self.may(0.2):
            return value
        form = self.rng.choice(plain)
        self.seen[f"{kind} {key} {form}"] += 1
        return {N: None, A: GONE, E: "" if isinstance(value, str) else [], P: None}[form] if form != P else self.partial(value)

    def partial(self, value):
        value = list(value)
        if value:
            value[self.rng.randrange(len(value))] = None
        return value or [None]

    def res(self, address, values):
        ty, name = address.split(".", 1)
        gone = lambda v: {k: gone(x) for k, x in v.items() if x is not GONE} if isinstance(v, dict) else [gone(x) for x in v] if isinstance(v, list) else v
        self.out.append({"address": address, "mode": "managed", "type": ty, "name": name, "values": gone(values), "schema_version": 0,
                         "provider_name": "registry.terraform.io/hashicorp/" + ty.split("_")[0]})


def state_aws(rng, w, whole):
    t = Writer(rng, whole)
    f, may, pick = t.form, t.may, rng.choice
    t.hide(*w["vpcs"])
    # A subnet whose VPC is not in the state is an error of the file, whatever is in it.
    t.hidden |= {s for s, x in w["subnets"].items() if x["vpc"] in t.hidden}
    t.hide(*w["subnets"], *w["in"], *(c["name"] + " template" for c in w["compute"]), *(c["name"] + " cluster" for c in w["compute"]), *("route " + s for s in w["subnets"]))
    if not whole and t.may(0.25):
        t.hidden.add(w["stores"][0]["subnet"])
    # What the import reads of a balancer and of an instance is not of this stage.
    for b in w["lbs"]:
        web = next(s for s in w["stores"] if s["name"] == "web0")
        t.hidden -= {b["vpc"], *b["subnets"], *("route " + s for s in b["subnets"]), b["group"], web["group"]}
    named = {}
    t.res("aws_ecs_cluster.main", {"name": "main", "id": "main", "arn": arn("ecs", (ACCOUNTS[0], REGIONS[0]), "cluster/main")})
    for v, x in w["vpcs"].items():
        if v in t.hidden:
            continue
        default = next(g for g, y in w["in"].items() if y["vpc"] == v and y["name"] == "default")
        t.res(f"aws_vpc.{v}", {"id": v, "arn": arn("ec2", x["at"], "vpc/" + v), "cidr_block": x["cidr"], "region": x["at"][1],
                               "default_security_group_id": default if whole else pick([default, None, GONE])})
        t.res(f"aws_internet_gateway.{v}", {"id": "igw-" + v, "vpc_id": v, "arn": arn("ec2", x["at"], "internet-gateway/igw-" + v), "region": x["at"][1]})
    tables = set()
    for s, x in w["subnets"].items():
        if s in t.hidden:
            continue
        t.res(f"aws_subnet.{s}", {"id": s, "arn": arn("ec2", x["at"], "subnet/" + s), "vpc_id": x["vpc"], "cidr_block": x["cidr"], "availability_zone": x["zone"], "region": x["at"][1],
                                  "map_public_ip_on_launch": pick([True, False, None])})
        f("aws_subnet", "route table", s, refs=["route " + s])
        if x["main"] or "route " + s in t.hidden:
            continue
        t.res(f"aws_route_table_association.{s}", {"id": "assoc-" + s, "subnet_id": s, "route_table_id": "rtb-" + s, "region": x["at"][1]})
        route = [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-" + x["vpc"]}] if x["public"] else []
        t.res(f"aws_route_table.{s}", {"id": "rtb-" + s, "arn": arn("ec2", x["at"], "route-table/rtb-" + s), "vpc_id": x["vpc"], "route": route, "region": x["at"][1]})
    for g, x in w["in"].items():
        if g in t.hidden:
            continue
        rules = []
        for source in w["groups"][g]:
            rule = {"cidr_blocks": [], "security_groups": [], "self": False, "from_port": 0, "to_port": 0, "protocol": "-1"}
            if source == "all":
                rule["cidr_blocks"] = ["0.0.0.0/0"]
            elif source == g:
                rule["self"] = True
            elif source.startswith("sg-"):
                rule["security_groups"] = [source]
            else:
                rule["cidr_blocks"] = [(w["vpcs"].get(source) or w["subnets"].get(source))["cidr"]]
            rules.append(rule)
        t.res(f"aws_security_group.{g}", {"id": g, "arn": arn("ec2", x["at"], "security-group/" + g), "name": x["name"], "vpc_id": x["vpc"], "ingress": rules, "egress": [], "region": x["at"][1]})
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "*"}]})
    trust = lambda s: json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": f"{s}.amazonaws.com"}}]})
    service_of = {"stack": "cloudformation", "machine": "states", "build": "codebuild", "build outside": "codebuild", "build on a fleet": "codebuild", "glue": "glue", "glue outside": "glue"}
    for c in w["compute"]:
        if c["kind"].startswith(("group", "cluster", "node")):
            service = "ec2"
        else:
            service = service_of.get(c["kind"], "ecs-tasks")
        name = f"r-{c['name']}"
        c["role"] = f"arn:aws:iam::{c['at'][0]}:role/{name}"
        t.res(f"aws_iam_role.{name}", {"name": name, "id": name, "arn": c["role"], "assume_role_policy": trust(service)})
        if c["sends"]:
            t.res(f"aws_iam_role_policy.{name}", {"id": name, "name": "send", "role": name, "policy": policy})
        aws_resources(t, w, c, named)
    for s in w["stores"]:
        x = w["subnets"][s["subnet"]]
        t.res(f"aws_instance.{s['name']}", {"id": "i-" + s["name"], "arn": arn("ec2", x["at"], "instance/i-" + s["name"]), "subnet_id": s["subnet"], "vpc_security_group_ids": [s["group"]],
                                            "availability_zone": x["zone"], "region": x["at"][1], "instance_type": "t3.micro"})
        if s["subnet"] not in t.hidden and s["group"] not in t.hidden:
            named[s["name"]] = f"aws_instance.{s['name']}"
    for b in w["lbs"]:
        at = w["vpcs"][b["vpc"]]["at"]
        t.res("aws_lb.lb0", {"id": "lb0", "arn": arn("elasticloadbalancing", at, "loadbalancer/app/lb0/1"), "name": "lb0", "internal": False, "load_balancer_type": "application",
                             "subnets": b["subnets"], "security_groups": [b["group"]], "region": at[1]})
        t.res("aws_lb_target_group.lb0", {"id": "tg0", "arn": arn("elasticloadbalancing", at, "targetgroup/lb0/1"), "name": "lb0", "vpc_id": b["vpc"], "region": at[1]})
        t.res("aws_lb_target_group_attachment.lb0", {"id": "a0", "target_group_arn": arn("elasticloadbalancing", at, "targetgroup/lb0/1"), "target_id": "i-web0", "region": at[1]})
        t.res("aws_lb_listener.lb0", {"id": "l0", "arn": arn("elasticloadbalancing", at, "listener/app/lb0/1/2"), "load_balancer_arn": arn("elasticloadbalancing", at, "loadbalancer/app/lb0/1"),
                                      "region": at[1], "default_action": [{"type": "forward", "target_group_arn": arn("elasticloadbalancing", at, "targetgroup/lb0/1"), "forward": []}]})
    if "queue0" in w["queues"]:
        at = w["queue at"]
        # A role of another account asks for the policy of the queue too, which is not built.
        w["queues"]["queue0"] = [n for n in w["queues"]["queue0"] if next(c for c in w["compute"] if c["name"] == n)["at"][0] == at[0]]
        more = [n + "g" for n in w["queues"]["queue0"] if n + "g" in named] + [n + "n" for n in w["queues"]["queue0"] if n + "n" in named]
        w["queues"]["queue0"] += more
        t.res("aws_sqs_queue.queue0", {"id": "queue0", "name": "queue0", "arn": arn("sqs", at, "queue0"), "policy": "", "region": at[1]})
        # A queue that nobody reads is no channel.
        reader = arn("lambda", at, "function:reader")
        t.res("aws_lambda_function.reader", {"id": "reader", "function_name": "reader", "arn": reader, "region": at[1], "vpc_config": []})
        t.res("aws_lambda_event_source_mapping.reader", {"id": "m0", "event_source_arn": arn("sqs", at, "queue0"), "function_name": reader, "function_arn": reader, "enabled": True, "region": at[1]})
        named["queue0"] = "aws_sqs_queue.queue0"
    return t, named


def aws_resources(t, w, c, named):
    f, x, at, name, kind, pick = t.form, c["extra"], c["at"], c["name"], c["kind"], t.rng.choice
    place = {"region": at[1]}
    a = lambda service, rest: arn(service, at, rest)
    role = c["role"]

    def config(ty, key="network_configuration"):
        block = {"subnets": f(ty, key + ".subnets", x["subnets"], refs=x["subnets"]), "security_groups": f(ty, key + ".security_groups", x["groups"], bool(x["groups"]), x["groups"]),
                 "assign_public_ip": c["machines"][0]["address"] if t.whole else pick([True, False, None])}
        return f(ty, key, [block])

    def definition(mode):
        text = json.dumps([{"name": "app", "image": "app"}])
        on = "FARGATE" if mode == "awsvpc" and t.may(0.5) else "EC2"
        mode = f("aws_ecs_task_definition", "network_mode", mode, mode != "bridge" or None is not mode)
        t.res(f"aws_ecs_task_definition.{name}", {"id": name, "family": name, "revision": 1, "arn": a("ecs", f"task-definition/{name}:1"), "task_role_arn": role, "network_mode": mode,
                                                  "requires_compatibilities": [on], "container_definitions": text, **place})
        return on

    def profile():
        t.res(f"aws_iam_instance_profile.{name}", {"id": "p-" + name, "name": "p-" + name, "arn": f"arn:aws:iam::{at[0]}:instance-profile/p-{name}", "role": f"r-{name}"})

    def template(groups, interfaces, pinned=None):
        ty = "aws_launch_template"
        if name + " template" in t.hidden:
            return
        block = {"security_groups": f(ty, "network_interfaces.security_groups", groups, bool(groups), groups) if interfaces else [], "network_interface_id": None,
                 "associate_public_ip_address": pick(["true", "false", "", None]), "subnet_id": f(ty, "network_interfaces.subnet_id", pinned, bool(pinned), [pinned]) if interfaces else None}
        names = []
        if not interfaces and not t.whole and groups and t.may(0.15) and len(groups) == 1:
            # By its name: a group of the default VPC, which no attribute says this one is.
            names, t.seen["aws_launch_template security_group_names present"] = [w["in"][groups[0]]["name"]], 1
        names = f(ty, "security_group_names", names, bool(names), [])
        if names and names is not GONE:
            t.seen[f"{ty} security_group_names {D}"] += 1
        plain = [] if interfaces or (names and names is not GONE) else groups
        t.res(f"{ty}.{name}", {"id": "lt-" + name, "arn": a("ec2", "launch-template/lt-" + name), "name": "t-" + name, "latest_version": 3, "default_version": 3,
                               "iam_instance_profile": [{"arn": None, "name": "p-" + name}], "vpc_security_group_ids": f(ty, "vpc_security_group_ids", plain, bool(plain), plain),
                               "security_group_names": names, "network_interfaces": f(ty, "network_interfaces", [block] if interfaces else [], interfaces), **place})

    def group(who, stale=False):
        ty = "aws_autoscaling_group"
        profile()
        values = {"name": who, "id": who, "arn": a("autoscaling", f"autoScalingGroup:1:autoScalingGroupName/{who}"), "launch_template": [], "mixed_instances_policy": [], "target_group_arns": [],
                  "vpc_zone_identifier": f(ty, "vpc_zone_identifier", x["subnets"], refs=x["subnets"]), "availability_zones": None, "traffic_source": [], "tag": [], "min_size": 1, **place}
        if kind == "group by a configuration":
            cty = "aws_launch_configuration"
            values["launch_configuration"] = f(ty, "launch_configuration", "lc-" + name, refs=[name + " template"])
            if name + " template" not in t.hidden:
                t.res(f"{cty}.{name}", {"id": "lc-" + name, "name": "lc-" + name, "arn": a("autoscaling", f"launchConfiguration:1:launchConfigurationName/lc-{name}"),
                                        "iam_instance_profile": "p-" + name, "security_groups": f(cty, "security_groups", x["groups"], bool(x["groups"]), x["groups"]),
                                        "associate_public_ip_address": pick([True, False, None]), **place})
        else:
            f(ty, "launch_template", 1, refs=[name + " template"])
            spec = {"id": "lt-" + name, "name": "t-" + name, "version": "1" if stale else pick(["$Latest", "3"])}
            if t.may(0.3) and not stale:
                values["mixed_instances_policy"] = [{"launch_template": [{"launch_template_specification": [{"launch_template_id": spec["id"], "launch_template_name": spec["name"], "version": spec["version"]}],
                                                                          "override": []}]}]
            else:
                values["launch_template"] = [spec]
            template(x["groups"], x.get("interfaces", False), x.get("pinned"))
        for b in w["lbs"]:
            if name in b["serves"]:
                values["target_group_arns"] = [arn("elasticloadbalancing", w["vpcs"][b["vpc"]]["at"], "targetgroup/lb0/1")]
        t.res(f"{ty}.{who}", values)

    def cluster():
        ty, conf = "aws_eks_cluster", {}
        vpc = "vpc_config."
        conf = {"subnet_ids": f(ty, vpc + "subnet_ids", x["subnets"], refs=x["subnets"]), "security_group_ids": f(ty, vpc + "security_group_ids", x["groups"], bool(x["groups"]), x["groups"]),
                "vpc_id": f(ty, vpc + "vpc_id", c["vpc"], refs=[c["vpc"]]), "cluster_security_group_id": f(ty, vpc + "cluster_security_group_id", x["cluster group"], refs=[x["cluster group"]]),
                "endpoint_public_access": f(ty, vpc + "endpoint_public_access", x["public"], x["public"]), "endpoint_private_access": True,
                "public_access_cidrs": f(ty, vpc + "public_access_cidrs", x["cidrs"], x["public"])}
        auto = [{"enabled": True, "node_role_arn": role, "node_pools": ["general-purpose"]}] if x["auto"] else []
        if name + " cluster" not in t.hidden:
            t.res(f"{ty}.{name}", {"name": "k-" + name, "id": "k-" + name, "arn": a("eks", "cluster/k-" + name), "vpc_config": f(ty, "vpc_config", [conf]), "compute_config": auto,
                                   "identity": [{"oidc": [{"issuer": f"https://oidc.eks.{at[1]}.amazonaws.com/id/{name.upper()}{at[0][0]}"}]}],
                                   "access_config": [{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": False}], **place})
            named[name] = f"{ty}.{name}"
        if x["fargate"]:
            ty = "aws_eks_fargate_profile"
            t.res(f"{ty}.{name}", {"id": "f-" + name, "cluster_name": "k-" + name, "fargate_profile_name": "f", "arn": a("eks", f"fargateprofile/k-{name}/f/1"), "pod_execution_role_arn": role,
                                   "subnet_ids": f(ty, "subnet_ids", x["fargate"], refs=x["fargate"]), **place})
        if x["nodes"]:
            ty, n = "aws_eks_node_group", x["nodes"]
            remote = [{"ec2_ssh_key": "k", "source_security_group_ids": f(ty, "remote_access.source_security_group_ids", n["sources"], bool(n["sources"]), n["sources"])}] if n["remote"] else []
            spec = [{"id": "lt-" + name, "name": "t-" + name, "version": "3"}] if n["template"] else []
            if n["template"]:
                profile()
                template(n["template"], False)
            f(ty, "cluster_name", 1, refs=[name + " cluster"])
            t.res(f"{ty}.{name}", {"id": "k-" + name + ":n", "cluster_name": "k-" + name, "node_group_name": "n", "arn": a("eks", f"nodegroup/k-{name}/n/1"), "node_role_arn": role,
                                   "subnet_ids": f(ty, "subnet_ids", n["subnets"], refs=n["subnets"]), "remote_access": f(ty, "remote_access", remote, bool(remote)),
                                   "launch_template": f(ty, "launch_template", spec, bool(spec)), "scaling_config": [{"min_size": 1}], "resources": [], **place})
            if kind == "node group":
                named[name + "n"] = f"{ty}.{name}"

    if kind in ("service awsvpc", "task set"):
        on = definition("awsvpc")
        ty = "aws_ecs_service"
        serves = [{"target_group_arn": arn("elasticloadbalancing", w["vpcs"][b["vpc"]]["at"], "targetgroup/lb0/1")} for b in w["lbs"] if name in b["serves"]]
        own = kind == "service awsvpc"
        t.res(f"{ty}.{name}", {"name": name, "id": a("ecs", f"service/main/{name}"), "arn": a("ecs", f"service/main/{name}"), "cluster": "main", "launch_type": on, "load_balancer": serves,
                               "task_definition": a("ecs", f"task-definition/{name}:1") if own else None, "capacity_provider_strategy": [], "deployment_controller": [] if own else [{"type": "EXTERNAL"}],
                               "network_configuration": config(ty) if own else [], **place})
        if not own:
            ty = "aws_ecs_task_set"
            t.res(f"{ty}.{name}", {"id": "ts-" + name, "service": name, "cluster": "main", "arn": a("ecs", f"task-set/main/{name}/ts-1"), "launch_type": on, "capacity_provider_strategy": [],
                                   "task_definition": a("ecs", f"task-definition/{name}:1"), "network_configuration": config(ty), "load_balancer": [], **place})
        named[name] = f"aws_ecs_service.{name}"
        if x.get("start"):
            started(t, c, a)
    elif kind == "service on hosts":
        definition(x["mode"])
        group(name + "g")
        ty = "aws_ecs_service"
        t.res(f"aws_ecs_capacity_provider.{name}", {"id": "cp-" + name, "name": "cp-" + name, "arn": a("ecs", "capacity-provider/cp-" + name), "managed_instances_provider": [],
                                                    "auto_scaling_group_provider": [{"auto_scaling_group_arn": a("autoscaling", f"autoScalingGroup:1:autoScalingGroupName/{name}g")}], **place})
        strategy = f(ty, "capacity_provider_strategy", [{"capacity_provider": "cp-" + name, "base": 0, "weight": 1}])
        t.res(f"{ty}.{name}", {"name": name, "id": a("ecs", f"service/main/{name}"), "arn": a("ecs", f"service/main/{name}"), "cluster": "main", "launch_type": None, "load_balancer": [],
                               "task_definition": a("ecs", f"task-definition/{name}:1"), "capacity_provider_strategy": strategy, "deployment_controller": [],
                               "network_configuration": f(ty, "network_configuration", [], False), **place})
        named[name], named[name + "g"] = f"{ty}.{name}", f"aws_autoscaling_group.{name}g"
    elif kind == "express":
        ty = "aws_ecs_express_gateway_service"
        t.res(f"{ty}.{name}", {"service_name": name, "service_arn": a("ecs", f"service/main/{name}"), "cluster": "main", "task_role_arn": role, "primary_container": [{"image": "app"}],
                               "network_configuration": config(ty), **place})
        named[name] = f"{ty}.{name}"
    elif kind == "definition":
        definition(x["mode"])
        named[name] = f"aws_ecs_task_definition.{name}"
    elif kind.startswith("group"):
        group(name, x.get("stale", False))
        named[name] = f"aws_autoscaling_group.{name}"
    elif kind in ("build", "build outside", "build on a fleet"):
        ty, key = "aws_codebuild_project", "vpc_config"
        inside = kind == "build"
        block = {"subnets": f(ty, key + ".subnets", x["subnets"], refs=x["subnets"]), "security_group_ids": f(ty, key + ".security_group_ids", x["groups"], refs=x["groups"]),
                 "vpc_id": f(ty, key + ".vpc_id", c["vpc"], refs=[c["vpc"]])} if inside else {}
        ety, of, on = ty + ".environment", a("codebuild", f"fleet/f-{name}:1"), kind == "build on a fleet"
        if on:
            t.hide(name + " fleet")
            fty = "aws_codebuild_fleet"
            its = {"subnets": f(fty, key + ".subnets", x["subnets"], refs=x["subnets"]), "security_group_ids": f(fty, key + ".security_group_ids", x["groups"], refs=x["groups"]),
                   "vpc_id": f(fty, key + ".vpc_id", c["vpc"], refs=[c["vpc"]])}
            if name + " fleet" not in t.hidden:
                t.res(f"{fty}.{name}", {"id": of, "arn": of, "name": "f-" + name, "base_capacity": 1, key: f(fty, key, [its]), **place})
        fleet = [{"fleet_arn": f(ety, "fleet.fleet_arn", of, refs=[name + " fleet"])}] if on else []
        environment = f(ety, "", [{"image": "app", "fleet": f(ety, "fleet", fleet, on), "docker_server": []}])
        t.res(f"{ty}.{name}", {"name": name, "id": a("codebuild", "project/" + name), "arn": a("codebuild", "project/" + name), "service_role": role, "environment": environment, "source": [],
                               key: f(ty, key, [block] if inside else [], inside), **place})
        named[name] = f"{ty}.{name}"
    elif kind in ("glue", "glue outside"):
        ty, link = "aws_glue_job", "conn-" + name
        inside = kind == "glue"
        t.hide(link)
        refs = [link] if inside else []
        t.res(f"{ty}.{name}", {"name": name, "id": name, "arn": a("glue", "job/" + name), "role_arn": role, "command": [], "connections": f(ty, "connections", refs if inside else pick([None, []]) or [], inside, refs), **place})
        if inside and link not in t.hidden:
            ty, key = "aws_glue_connection", "physical_connection_requirements"
            block = {"subnet_id": f(ty, key + ".subnet_id", x["subnets"][0], refs=x["subnets"]), "security_group_id_list": f(ty, key + ".security_group_id_list", x["groups"], refs=x["groups"]),
                     "availability_zone": None}
            t.res(f"{ty}.{name}", {"name": link, "id": f"{at[0]}:{link}", "arn": a("glue", "connection/" + link), "connection_type": "NETWORK", key: f(ty, key, [block]), **place})
        named[name] = f"aws_glue_job.{name}"
    elif kind == "batch":
        ty, key = "aws_batch_compute_environment", "compute_resources"
        t.hide("env " + name)
        block = {"type": "FARGATE", "subnets": f(ty, key + ".subnets", x["subnets"], refs=x["subnets"]), "security_group_ids": f(ty, key + ".security_group_ids", x["groups"], refs=x["groups"]),
                 "launch_template": []}
        if "env " + name not in t.hidden:
            t.res(f"{ty}.{name}", {"id": "env-" + name, "name": "env-" + name, "arn": a("batch", "compute-environment/env-" + name), "type": "MANAGED", key: f(ty, key, [block]),
                                   "eks_configuration": [], **place})
        text = json.dumps({"image": "app", "jobRoleArn": role})
        t.res(f"aws_batch_job_definition.{name}", {"id": a("batch", f"job-definition/{name}:1"), "arn": a("batch", f"job-definition/{name}:1"), "name": name, "revision": 1, "type": "container",
                                                   "platform_capabilities": ["FARGATE"], "container_properties": text, "eks_properties": [], **place})
        named[name] = f"aws_batch_job_definition.{name}"
    elif kind == "stack":
        t.res(f"aws_cloudformation_stack.{name}", {"id": a("cloudformation", f"stack/{name}/1"), "name": name, "iam_role_arn": role, **place})
        named[name] = f"aws_cloudformation_stack.{name}"
    elif kind == "machine":
        t.res(f"aws_sfn_state_machine.{name}", {"id": a("states", "stateMachine:" + name), "arn": a("states", "stateMachine:" + name), "name": name, "role_arn": role, "definition": "{}", **place})
        named[name] = f"aws_sfn_state_machine.{name}"
    else:
        cluster()


def started(t, c, a):
    """What starts a task of the definition of the service `c`, in the network that it gives."""
    f, ty, name, x = t.form, "start of a task", c["name"], c["extra"]["start"]
    to, cluster, region = a("ecs", f"task-definition/{name}:1"), a("ecs", "cluster/main"), {"region": c["at"][1]}
    front = "network_configuration"
    net = {"subnets": f(ty, front + ".subnets", x["subnets"], refs=x["subnets"]), "security_groups": f(ty, front + ".security_groups", x["groups"], bool(x["groups"]), x["groups"])}
    if x["by"] == "states":
        # What a run gives is no text of the definition.
        def put(o, key, value):
            if value is None or value is GONE:
                o[key + ".$"] = "$.given"
            else:
                o[key] = ["{% $given %}" if v is None else v for v in value] if isinstance(value, list) else value
        inner, given = {}, {}
        put(inner, "Subnets", net["subnets"])
        put(inner, "SecurityGroups", net["security_groups"])
        whole = f(ty, front, [inner])
        if whole != []:
            put(given, "NetworkConfiguration", {"AwsvpcConfiguration": inner} if whole not in (None, GONE) else None)
        put(given, "TaskDefinition", f(ty, "task_definition_arn", to))
        run = {"Type": "Task", "Resource": "arn:aws:states:::ecs:runTask" + t.rng.choice(["", ".sync"]), t.rng.choice(["Parameters", "Arguments"]): given, "End": True}
        states = {"StartAt": "All", "States": {"All": {"Type": "Parallel", "Branches": [{"StartAt": "Run", "States": {"Run": run}}], "End": True}}}
        trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "states.amazonaws.com"}}]}
        role = f"arn:aws:iam::{c['at'][0]}:role/start-{name}"
        t.res(f"aws_iam_role.start-{name}", {"name": "start-" + name, "id": "start-" + name, "arn": role, "assume_role_policy": json.dumps(trust)})
        machine = a("states", "stateMachine:start-" + name)
        t.res(f"aws_sfn_state_machine.start-{name}", {"id": machine, "arn": machine, "name": "start-" + name, "role_arn": role, "definition": f(ty, "", json.dumps(states)), **region})
        return
    net = [{"aws_vpc_configuration": [net]}] if x["by"] == "pipe" else [net]
    task = f(ty, "", [{"task_definition_arn": f(ty, "task_definition_arn", to), front: f(ty, front, net)}])
    if x["by"] == "rule":
        t.res(f"aws_cloudwatch_event_target.{name}", {"id": "start-" + name, "rule": "r", "arn": cluster, "ecs_target": task, **region})
    elif x["by"] == "schedule":
        t.res(f"aws_scheduler_schedule.{name}", {"id": "start-" + name, "name": name, "arn": a("scheduler", "schedule/default/" + name), "target": [{"arn": cluster, "ecs_parameters": task}], **region})
    else:
        t.res(f"aws_pipes_pipe.{name}", {"id": "start-" + name, "name": name, "arn": a("pipes", "pipe/" + name), "target": cluster, "target_parameters": [{"ecs_task_parameters": task}], **region})


# ---- the world of Google Cloud ------------------------------------------------------------------------------
EXTERNAL = "203.0.113.0/24"


def make_google(rng):
    pick, may = rng.choice, lambda p: rng.random() < p
    w = {"cloud": "google", "part": {}, "groups": {}, "rules": [], "queues": {}, "nets": {}, "subnets": {}, "compute": [], "lbs": [], "stores": []}
    for p in rng.sample(PROJECTS, pick([1, 1, 2])):
        for n in rng.sample(["main", "side"], pick([1, 1, 2])):
            net = f"projects/{p}/global/networks/{n}"
            k = len(w["nets"])
            w["nets"][net] = {"project": p, "name": n, "out": may(0.8)}
            for j in range(pick([1, 2])):
                s = f"projects/{p}/regions/{GREGION}/subnetworks/{n}-{j}"
                w["subnets"][s] = {"net": net, "project": p, "name": f"{n}-{j}", "cidr": f"10.{k}.{j}.0/24"}
                w["part"][s] = net
    tags = ["web", "job", "node", "db"]
    for net, x in w["nets"].items():
        for _ in range(pick([1, 2, 3])):
            sources = pick([["all"], [pick([s for s in w["subnets"] if w["subnets"][s]["net"] == net])], [("tag", pick(tags))]])
            w["rules"].append({"network": net, "for": pick([None, *tags]), "from": sources})
    for i in range(pick([1, 2, 2, 3])):
        w["compute"].append(google_compute(rng, w, pick(KINDS[OF_AWS:]), i))
    # Rules by the account of the nodes that a cluster makes by itself: `@` marks it among the tags.
    for c in w["compute"]:
        if c["extra"].get("auto"):
            who = "@" + c["name"]
            w["rules"].append({"network": c["net"], "for": who, "from": pick([["all"], [c["subnet"]]])} if may(0.6) else {"network": c["net"], "for": pick(tags), "from": [("tag", who)]})
    s = pick(list(w["subnets"]))
    w["stores"].append({"name": "store0", "subnet": s, "tags": pick([["db"], ["db", "web"], []]), "address": may(0.2)})
    if may(0.6):
        w["queues"]["queue0"] = [c["name"] for c in w["compute"] if c["sends"]]
    return w


def google_compute(rng, w, kind, i):
    pick, may = rng.choice, lambda p: rng.random() < p
    s = pick(list(w["subnets"]))
    net = w["subnets"][s]["net"]
    c = {"kind": kind, "name": f"c{i}", "subnet": s, "net": net, "project": w["nets"][net]["project"], "sends": may(0.5), "tags": rng.sample(["web", "job", "node"], pick([0, 1, 1])), "extra": {}}
    x = c["extra"]
    machine = {"nets": [s], "rules": (net, c["tags"]), "address": may(0.4), "open": False, "from": set()}
    outside = {"nets": [], "rules": None, "address": True, "open": False, "from": set()}
    c["machines"] = [machine]
    if kind.endswith("group"):
        # Its external address: of the template, of IPv6, or one that the group or the config of an instance keeps.
        x["address"] = pick([None, None, None, "template", "template", "ipv6", "group", "instance"])
        machine["address"] = x["address"] is not None
    if kind == "job outside":
        c["machines"] = [outside]
    elif kind in ("job in a subnetwork", "job by a connector"):
        x["all"] = may(0.5)
        x["by subnet"] = may(0.5)
        if kind == "job by a connector":
            c["tags"] = []
            machine["nets"] = [s] if x["by subnet"] else [net]
        machine.update(rules=None, tags=(net, c["tags"]), address=not x["all"])
    elif kind.startswith("composer"):
        x["generation"] = int(kind[-1])
        x["attached"] = x["generation"] != 3 or may(0.6)
        x["private"] = may(0.5)
        x["web"] = pick([None, [EXTERNAL], None])
        if x["generation"] == 3:
            machine.update(rules=None, address=not x["private"])
            if not x["attached"]:
                c["machines"] = [outside]
            c["tags"] = []
            machine["tags"] = (net, [])
        else:
            machine.update(address=not x["private"])
            machine["from"] = {s}
        c["machines"].append({"nets": [], "rules": None, "address": True, "open": x["web"] is None, "from": set(), "ranges": x["web"] or []})
    elif kind.startswith("gke") or kind == "node pool":
        x["private nodes"] = may(0.5)
        x["private endpoint"] = x["private nodes"] and may(0.4)
        x["authorized"] = pick([None, None, [EXTERNAL]])
        x["google"] = may(0.3)
        x["enforced"] = x["authorized"] is not None and may(0.3)
        x["dns"] = may(0.15)
        machine.update(address=not x["private nodes"])
        machine["from"] = {s}
        x["node"] = dict(machine)
        inside = {"nets": [s], "rules": None, "address": False, "open": not x["enforced"], "from": {s}, "ranges": x["authorized"] if x["enforced"] else []}
        open_ = x["authorized"] is None or x["google"]
        public = {"nets": [], "rules": None, "address": True, "open": open_, "from": set(), "ranges": x["authorized"] or []}
        c["machines"] = [machine, inside]
        if not x["private endpoint"]:
            c["machines"].append(public)
        if x["dns"]:
            c["machines"].append({**public, "open": True})
        if kind == "node pool":
            x["pool subnet"] = pick([t for t in w["subnets"] if w["subnets"][t]["net"] == net]) if may(0.4) else None
            x["pool private"] = pick([None, True, False])
            pool = x["pool subnet"] or s
            private = x["private nodes"] if x["pool private"] is None else x["pool private"]
            x["pool"] = {"nets": [pool], "rules": (net, c["tags"]), "address": not private, "open": False, "from": {s, pool}}
            c["machines"] = [x["pool"]] + c["machines"][1:]
        x["auto"] = may(0.4)
        if x["auto"]:
            c["machines"].append({"nets": [s], "rules": (net, ["@" + c["name"]]), "address": not x["private nodes"], "open": False, "from": {s}})
    return c


def of_google(w, m, within=False):
    nets = list(m["nets"])
    guards = []
    if m["address"] and (not nets or w["nets"][w["part"].get(nets[0], nets[0])]["out"] or m["rules"] is None):
        nets.append("Internet")
    if m["rules"]:
        guards.append(("rules", *m["rules"]))
    elif m.get("tags"):
        guards.append(("mark", *m["tags"]))
    if m["open"]:
        guards.append(("within",) if m["nets"] else ("all",))
    if m.get("ranges"):
        guards.append(("from", set(m["ranges"])))
    if m["from"]:
        guards.append(("from", set(m["from"])))
    return nets, guards


class SearchGoogle(Search):
    def admits(self, guard, src):
        if guard[0] == "mark":
            return False
        # The tags of a sender that nobody connects to are those of a machine.
        marks = [("rules", *g[1:]) if g[0] == "mark" else g for g in src[1]]
        return super().admits(guard, (src[0], marks, src[2]))


def components_google(w):
    out = {c["name"]: c["machines"] for c in w["compute"]}
    for c in w["compute"]:
        if c["kind"] == "node pool":
            out[c["name"] + "n"] = [c["extra"]["pool"]]
    for s in w["stores"]:
        out[s["name"]] = [{"nets": [s["subnet"]], "rules": (w["subnets"][s["subnet"]]["net"], s["tags"]), "address": s["address"], "open": False, "from": set()}]
    return out


def truth_google(w, gone=()):
    return SearchGoogle(w).reach({k: [of_google(w, m) for m in ms] for k, ms in components_google(w).items() if k not in gone}, lambda n: False)


def rule_google(w):
    machines = {}
    for k, ms in components_google(w).items():
        both = [of_google(w, m) for m in ms]
        machines[k] = [([n for nets, _ in both for n in nets], [g for _, guards in both for g in guards])]
    return SearchGoogle(w).reach(machines, lambda n: False)


def state_google(rng, w, whole):
    t = Writer(rng, whole)
    f, may, pick = t.form, t.may, rng.choice
    t.hide(*w["nets"])
    t.hidden |= {s for s, x in w["subnets"].items() if x["net"] in t.hidden}
    t.hide(*w["subnets"], *(c["name"] + " " + k for c in w["compute"] for k in ("template", "connector", "cluster")))
    named = {}
    link = lambda x: x if may(0.5) else "https://www.googleapis.com/compute/v1/" + x
    for n, x in w["nets"].items():
        if n not in t.hidden:
            t.res(f"google_compute_network.n{list(w['nets']).index(n)}", {"id": n, "self_link": "https://www.googleapis.com/compute/v1/" + n, "name": x["name"], "project": x["project"],
                                                                         "delete_default_routes_on_create": not x["out"], "auto_create_subnetworks": False})
    for s, x in w["subnets"].items():
        if s not in t.hidden:
            t.res(f"google_compute_subnetwork.s{list(w['subnets']).index(s)}", {"id": s, "self_link": "https://www.googleapis.com/compute/v1/" + s, "name": x["name"], "project": x["project"],
                                                                               "region": GREGION, "network": link(x["net"]), "ip_cidr_range": x["cidr"], "purpose": None})
    auto = lambda who: f"auto-{who}@{next(c['project'] for c in w['compute'] if c['name'] == who)}.iam.gserviceaccount.com"
    by = lambda side, xs: {side + "_tags": [x for x in xs if x[0] != "@"], side + "_service_accounts": [auto(x[1:]) for x in xs if x[0] == "@"]}
    for i, r in enumerate(w["rules"]):
        cidrs = ["0.0.0.0/0" if x == "all" else w["subnets"][x]["cidr"] for x in r["from"] if isinstance(x, str)]
        t.res(f"google_compute_firewall.f{i}", {"id": f"f{i}", "name": f"f{i}", "project": w["nets"][r["network"]]["project"], "network": link(r["network"]), "direction": "INGRESS",
                                                "allow": [{"protocol": "tcp", "ports": []}], "deny": [], "source_ranges": cidrs, **by("source", [x[1] for x in r["from"] if isinstance(x, tuple)]),
                                                **by("target", [r["for"]] if r["for"] else [])})
    for c in w["compute"]:
        email = f"sa-{c['name']}@{c['project']}.iam.gserviceaccount.com"
        t.res(f"google_service_account.{c['name']}", {"account_id": "sa-" + c["name"], "email": email, "project": c["project"], "id": f"projects/{c['project']}/serviceAccounts/{email}"})
        if c["extra"].get("auto"):
            t.res(f"google_service_account.auto-{c['name']}", {"account_id": "auto-" + c["name"], "email": auto(c["name"]), "project": c["project"], "id": f"projects/{c['project']}/serviceAccounts/{auto(c['name'])}"})
        google_resources(t, w, c, email, named, link)
    for s in w["stores"]:
        x = w["subnets"][s["subnet"]]
        nic = [{"network": link(x["net"]), "subnetwork": link(s["subnet"]), "access_config": [{}] if s["address"] else [], "network_ip": "10.250.0.9"}]
        t.res(f"google_compute_instance.{s['name']}", {"id": s["name"], "name": s["name"], "project": x["project"], "zone": GREGION + "-a", "machine_type": "e2-small", "network_interface": nic,
                                                       "tags": s["tags"], "service_account": []})
        if s["subnet"] not in t.hidden and x["net"] not in t.hidden:
            named[s["name"]] = f"google_compute_instance.{s['name']}"
    if "queue0" in w["queues"]:
        t.res("google_pubsub_topic.queue0", {"id": f"projects/{PROJECTS[0]}/topics/queue0", "name": "queue0", "project": PROJECTS[0]})
        for c in w["compute"]:
            if c["sends"]:
                member = f"serviceAccount:sa-{c['name']}@{c['project']}.iam.gserviceaccount.com"
                t.res(f"google_pubsub_topic_iam_member.{c['name']}", {"id": c["name"], "topic": "queue0", "project": PROJECTS[0], "role": "roles/pubsub.publisher", "member": member, "condition": []})
        w["queues"]["queue0"] += [n + "n" for n in w["queues"]["queue0"] if n + "n" in named]
        t.res("google_cloudfunctions2_function.reader", {"id": f"projects/{PROJECTS[0]}/locations/{GREGION}/functions/reader", "name": "reader", "project": PROJECTS[0], "location": GREGION,
                                                         "event_trigger": [{"pubsub_topic": f"projects/{PROJECTS[0]}/topics/queue0", "event_type": "google.cloud.pubsub.topic.v1.messagePublished"}],
                                                         "service_config": [{"service_account_email": f"none@{PROJECTS[0]}.iam.gserviceaccount.com"}]})
        named["queue0"] = "google_pubsub_topic.queue0"
    return t, named


def google_resources(t, w, c, email, named, link):
    f, x, name, kind, pick, p = t.form, c["extra"], c["name"], c["kind"], t.rng.choice, c["project"]
    m = c["machines"][0]

    def nets(ty, front, net=c["net"], sub=c["subnet"]):
        return {"network": f(ty, front + "network", link(net), refs=[net]), "subnetwork": f(ty, front + "subnetwork", link(sub), refs=[sub])}

    if kind.endswith("group"):
        ty = "instance template"
        own = f"projects/{p}/global/instanceTemplates/t-{name}"
        nic = {**nets(ty, "network_interface."), "access_config": f(ty, "network_interface.access_config", [{"nat_ip": ""}] if x["address"] == "template" else [], x["address"] == "template"),
               "ipv6_access_config": f(ty, "network_interface.ipv6_access_config", [{"network_tier": "PREMIUM"}] if x["address"] == "ipv6" else [], x["address"] == "ipv6")}
        if name + " template" not in t.hidden:
            t.res(f"google_compute_instance_template.{name}", {"id": own, "name": "t-" + name, "self_link": "https://www.googleapis.com/compute/v1/" + own, "project": p,
                                                               "tags": f(ty, "tags", c["tags"] or pick([None, []]) or [], bool(c["tags"])),
                                                               "network_interface": f(ty, "network_interface", [nic]), "service_account": [{"email": email, "scopes": []}]})
        ty = "instance group manager"
        zonal = kind == "zonal group"
        real = "google_compute_instance_group_manager" if zonal else "google_compute_region_instance_group_manager"
        version = [{"name": "v", "instance_template": f(ty, "version.instance_template", link(own), refs=[name + " template"])}]
        where = {"zone": GREGION + "-a"} if zonal else {"region": GREGION}
        t.res(f"{real}.{name}", {"id": name, "name": name, "project": p, "instance_group": f"projects/{p}/groups/{name}", "version": f(ty, "version", version), "update_policy": [{"type": "PROACTIVE"}],
                               "stateful_external_ip": f(ty, "stateful_external_ip", [{"interface_name": "nic0", "delete_rule": "NEVER"}] if x["address"] == "group" else [], x["address"] == "group"), **where})
        if x["address"] == "instance" or t.may(0.1):
            ty, given = "per instance config", x["address"] == "instance"
            state = [{"external_ip": f(ty, "preserved_state.external_ip", [{"interface_name": "nic0", "ip_address": [{"address": "a"}]}] if given else [], given), "internal_ip": []}]
            one_of, key = ("google_compute_per_instance_config", "") if zonal else ("google_compute_region_per_instance_config", "region_")
            t.res(f"{one_of}.{name}", {"id": "one-" + name, "name": "one", "project": p, key + "instance_group_manager": name, "preserved_state": f(ty, "preserved_state", state), **where})
        named[name] = f"{real}.{name}"
    elif kind.startswith("job"):
        ty, front = "google_cloud_run_v2_job", "vpc_access."
        access = []
        if kind == "job by a connector":
            cty, own = "google_vpc_access_connector", f"projects/{p}/locations/{GREGION}/connectors/k-{name}"
            access = [{"connector": f(ty, front + "connector", own, refs=[name + " connector"]), "network_interfaces": []}]
            if name + " connector" not in t.hidden:
                by = x["by subnet"]
                sub = [{"name": w["subnets"][c["subnet"]]["name"], "project_id": p}] if by else []
                t.res(f"{cty}.{name}", {"id": own, "name": "k-" + name, "project": p, "region": GREGION, "ip_cidr_range": None if by else "10.99.0.0/28",
                                        "network": f(cty, "network", link(c["net"]), refs=[c["net"]]), "subnet": f(cty, "subnet", sub, by)})
        elif kind == "job in a subnetwork":
            tags = f(ty, front + "network_interfaces.tags", c["tags"] or pick([None, []]) or [], bool(c["tags"]))
            access = [{"connector": None, "network_interfaces": f(ty, front + "network_interfaces", [{**nets(ty, front + "network_interfaces."), "tags": tags}])}]
        if access:
            access[0]["egress"] = f(ty, front + "egress", "ALL_TRAFFIC" if x["all"] else "PRIVATE_RANGES_ONLY")
        inner = {"service_account": email, "containers": [{"image": "app"}], "vpc_access": f(ty, "vpc_access", access, bool(access))}
        t.res(f"{ty}.{name}", {"id": f"projects/{p}/locations/{GREGION}/jobs/{name}", "name": name, "project": p, "location": GREGION, "template": [{"template": [inner]}]})
        named[name] = f"{ty}.{name}"
    elif kind.startswith("composer"):
        ty, g = "google_composer_environment", x["generation"]
        node = {"service_account": email, "tags": f(ty, "config.node_config.tags", c["tags"] or pick([None, []]) or [], bool(c["tags"])), "composer_network_attachment": None}
        node.update(nets(ty, "config.node_config.") if x["attached"] else {"network": None, "subnetwork": None})
        if g == 3 and x["attached"] and not node.get("network") and not node.get("subnetwork") and GONE not in (node["network"], node["subnetwork"]):
            # Null for both is what the provider writes where there is no network: no state says it of one that has.
            node["network"] = link(c["net"])
        web = [{"allowed_ip_range": f(ty, "config.web_server_network_access_control.allowed_ip_range", [{"value": v, "description": ""} for v in x["web"]])}] if x["web"] else []
        private = [{"enable_private_endpoint": True}] if x["private"] and g != 3 else []
        config = {"node_config": f(ty, "config.node_config", [node]), "software_config": [{"image_version": f"composer-{g}.1.0-airflow-2.9.1"}],
                  "enable_private_environment": x["private"] if g == 3 else None,
                  "private_environment_config": f(ty, "config.private_environment_config", private, bool(private)),
                  "web_server_network_access_control": f(ty, "config.web_server_network_access_control", web, bool(web))}
        t.res(f"{ty}.{name}", {"id": f"projects/{p}/locations/{GREGION}/environments/{name}", "name": name, "project": p, "region": GREGION, "config": f(ty, "config", [config]), "storage_config": []})
        named[name] = f"{ty}.{name}"
    else:
        ty, own = "google_container_cluster", f"projects/{p}/locations/{GREGION}/clusters/k-{name}"
        pcc, man = "private_cluster_config.", "master_authorized_networks_config."
        private = [{"enable_private_nodes": f(ty, pcc + "enable_private_nodes", x["private nodes"]), "enable_private_endpoint": f(ty, pcc + "enable_private_endpoint", x["private endpoint"])}] if x["private nodes"] else []
        auth = [{"cidr_blocks": f(ty, man + "cidr_blocks", [{"cidr_block": v, "display_name": ""} for v in x["authorized"]]),
                 "gcp_public_cidrs_access_enabled": f(ty, man + "gcp_public_cidrs_access_enabled", x["google"]), "private_endpoint_enforcement_enabled": x["enforced"]}] if x["authorized"] else []
        points = [{"dns_endpoint_config": [{"allow_external_traffic": x["dns"]}], "ip_endpoints_config": [{"enabled": True}]}]
        config = [{"service_account": email, "tags": f(ty, "node_config.tags", c["tags"] or pick([None, []]) or [], bool(c["tags"]))}]
        inline = [{"name": "own", "node_config": config, "network_config": []}] if kind == "gke with its nodes" else []
        account = f"auto-{name}@{p}.iam.gserviceaccount.com"
        scaling = [{"enabled": True, "auto_provisioning_defaults": [{"service_account": f(ty, "cluster_autoscaling.auto_provisioning_defaults.service_account", account)}]}] if x["auto"] else []
        scaling = scaling or [{"enabled": False, "auto_provisioning_defaults": []}]
        if name + " cluster" not in t.hidden or kind != "node pool":
            t.res(f"{ty}.{name}", {"id": own, "name": "k-" + name, "project": p, "location": GREGION, **nets(ty, ""), "private_cluster_config": f(ty, "private_cluster_config", private, bool(private)),
                                   "master_authorized_networks_config": f(ty, "master_authorized_networks_config", auth, bool(auth)),
                                   "control_plane_endpoints_config": f(ty, "control_plane_endpoints_config", points), "remove_default_node_pool": kind == "node pool",
                                   "node_config": config if kind != "node pool" else [], "node_pool": inline, "cluster_autoscaling": f(ty, "cluster_autoscaling", scaling, x["auto"]),
                                   "workload_identity_config": [], "node_pool_auto_config": []})
            named[name] = f"{ty}.{name}"
        if kind == "node pool":
            ty = "google_container_node_pool"
            conf = [{"subnetwork": f(ty, "network_config.subnetwork", link(x["pool subnet"]), refs=[x["pool subnet"]]) if x["pool subnet"] else None,
                     "enable_private_nodes": f(ty, "network_config.enable_private_nodes", x["private nodes"] if x["pool private"] is None else x["pool private"]), "additional_node_network_configs": []}]
            stated = x["pool subnet"] or x["pool private"] is not None
            t.res(f"{ty}.{name}", {"id": f"{own}/nodePools/n", "name": "n", "project": p, "location": GREGION, "cluster": f(ty, "cluster", own, refs=[name + " cluster"]),
                                   "network_config": f(ty, "network_config", conf if stated else [], bool(stated)),
                                   "node_config": [{"service_account": email, "tags": f(ty, "node_config.tags", c["tags"] or pick([None, []]) or [], bool(c["tags"]))}]})
            named[name + "n"] = f"{ty}.{name}"


# ---- running ------------------------------------------------------------------------------------------------
NOWHERE = ("aws_cloudformation_stack", "aws_sfn_state_machine")


def sending(w, names):
    """The sets of the import that may send, by the roles that were planted."""
    aws = w["cloud"] == "aws"
    own = {("aws_iam_role.r-" if aws else "google_service_account.") + c["name"] for c in w["compute"] if c["sends"] and (not aws or c["at"][0] == w["queue at"][0])}
    return {name for a, name in names.items() if a in own}


def runs_as(line):
    return set((re.search(r"runsAs: \[([^\]]*)\]", line) or [0, ""])[1].replace("uncertain(", "").replace(")", "").split(", "))


def by_roles(w, names, lines, named):
    """For `rule`: who holds a role that may send. Whose roles a task beside others may hold is the matter of hosts.py."""
    return [who for who, a in named.items() if who not in w["queues"] and a in lines and runs_as(lines[a]) & sending(w, names)]


def one(i):
    rng = random.Random(SEED * 100003 + i)
    whole = i % 3 == 0
    aws = i % 5 < 3
    w = (make_aws if aws else make_google)(rng)
    t, named = (state_aws if aws else state_google)(rng, w, whole)
    if not whole:
        rng.shuffle(t.out)
    state = {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": t.out}}}
    count, bad = Counter({f"form {k}": n for k, n in t.seen.items()}), []
    count.update(f"kind {c['kind']}" for c in w["compute"])
    with tempfile.TemporaryDirectory() as d:
        path, model = os.path.join(d, "state.json"), os.path.join(d, "m.infra")
        json.dump(state, open(path, "w"))
        run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
        if run.returncode:
            return count, [f"import: {run.stdout}{run.stderr}"[:900]]
        out = run.stdout
        lines = {m.group(2): m.group(0) for m in re.finditer(r'^const \w+: .* terraform: "([^"]+)" }$'.replace(r"([^", r"()([^", 1), out, re.M)}
        names = {a: re.match(r"const (\w+)", line).group(1) for a, line in lines.items()}
        about = lambda a: "\n".join(re.findall(rf"^// note: {re.escape(a)}: .*$", out, re.M))
        # A cluster that the state does not hold is no component, and nothing can be said of what goes through it.
        unseen = {c["name"] for c in w["compute"] if c["name"] + " cluster" in t.hidden and c["name"] not in named}
        truth, rule = (truth_aws, truth_google)[not aws](w, gone=unseen), (rule_aws, rule_google)[not aws]({**w, "queues": {q: by_roles(w, names, lines, named) for q in w["queues"]}})
        checks = {}
        for who, address in named.items():
            if address not in names:
                bad.append(f"{address} is no component")
                continue
            line = lines[address]
            nowhere = address.startswith(NOWHERE)
            if who not in w["queues"] and nowhere != (" attaches: [" not in line):
                bad.append(f"attaches of {address}: {line}")
            if who not in w["queues"] and who not in ("store0", "web0") and not nowhere and " guardedBy: [" not in line:
                bad.append(f"no guardedBy on {address}")
            if not nowhere:
                for k in (0, 1, 2):
                    checks[f"resistsCompromise({names[address]}, {k}).from(Internet)"] = (who, k)
        for q in w["queues"]:
            line = lines[named[q]]
            senders = set(re.search(r"senders: \[([^\]]*)\]", line).group(1).split(", ")) - {""}
            for s in w["queues"][q]:
                if s in named and names.get(named[s]) not in senders:
                    bad.append(f"{named[s]} sends to {named[q]}: {line}")
            sets = sending(w, names)
            for a, line in lines.items():
                runs = runs_as(line)
                if (names[a] in senders) != bool(runs & sets):
                    bad.append(f"{a} runs as {runs & sets}, and is {'a' if names[a] in senders else 'no'} sender")
            count["senders"] += len(senders)
        open(model, "w").write(out)
        run = subprocess.run([B, "drift", model, path], capture_output=True, text=True)
        if run.returncode:
            bad.append(f"drift: {run.stdout}"[:600])
        internet = "" if re.search(r"^const Internet: ", out, re.M) else 'const Internet: Network = { label: "Internet" }\n'
        body = out + "\n" + internet + "\n".join(checks) + "\n"
        open(model, "w").write(body)
        run = subprocess.run([B, "verify", model], capture_output=True, text=True)
        for line, (who, k) in checks.items():
            got = next((x.split(": ", 1)[1] for x in run.stdout.splitlines() if x.startswith(line.replace(").from(", ") from ")[:-1] + ": ")), None)
            t_, r_ = truth.get(who, 99) <= k, rule.get(who, 99) <= k
            count["checks"] += 1
            # Where the attacker gets nowhere at all there is no verdict.
            not_sent = bool(got) and got.startswith("not decided") and "to no network" not in got
            if not got or not (got.startswith(("met", "unmet")) or not_sent):
                bad.append(f"{line}: {got} {run.stdout[-300:]}{run.stderr[-300:]}")
            elif got.startswith("met") or not_sent:
                count["met"] += 1
                if t_:
                    why = excused(w, t, who, k, unseen, out)
                    if why:
                        count["exception " + why] += 1
                    else:
                        bad.append(f"false met: {line} ({named[who]})")
                elif r_ and whole:
                    bad.append(f"met, and the rule reaches it: {line} ({named[who]})")
            else:
                count["unmet"] += 1
                if not r_:
                    count["wide"] += 1
                    if whole:
                        bad.append(f"unmet, and the rule does not reach it: {line} ({named[who]})")
                elif not t_:
                    count["wide by the rule"] += 1
        count["whole"] += whole
        if bad and os.environ.get("KEEP"):
            base = os.path.join(os.environ["KEEP"], f"{SEED}-{i}")
            json.dump(state, open(base + ".json", "w"), indent=1)
            open(base + ".infra", "w").write(body)
            open(base + ".world", "w").write(json.dumps(w, indent=1, default=str) + f"\ntruth {truth}\nrule {rule}\nhidden {sorted(t.hidden)}\n")
    return count, bad


def excused(w, t, who, k, unseen, out):
    """The exception that a wrong `met` falls under, where the import says so. Each leaves out a part of the world; the
    part that is enough by itself is the one, or else all of them are, each with its note."""
    said = lambda what: re.search(EXCEPTIONS[what], out, re.M)
    aws = w["cloud"] == "aws"
    parts = {}
    if w["lbs"]:
        parts["a load balancer"] = {"hidden": False}
    if aws:
        theirs = {s["subnet"] for s in w["stores"]} | {s for b in w["lbs"] for s in b["subnets"]}
        routes = {s for s in theirs if w["subnets"][s]["main"] or "route " + s in t.hidden}
        if routes:
            parts["an instance or a balancer whose subnet has no route table in the state"] = {"routes": routes}
    place = lambda s: {s["subnet"], s["group"]} if aws else {s["subnet"], w["subnets"][s["subnet"]]["net"]}
    dropped = {s["name"] for s in w["stores"] if place(s) & t.hidden}
    if dropped:
        parts["an instance whose subnet or group is not in the state"] = {"gone": dropped}
    look = truth_aws if aws else truth_google
    clear = lambda ps: not look(w, **{key: v for p in ps for key, v in p.items() if key != "gone"}, gone=unseen.union(*(p.get("gone", ()) for p in ps))).get(who, 99) <= k
    for what, part in parts.items():
        if said(what) and clear([part]):
            return what
    if len(parts) > 1 and clear(parts.values()) and all(said(what) for what in parts):
        return next(iter(parts))
    return None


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
                print(f"net.py: stopped at the first failure of {COUNT} states (state {i})")
                sys.exit(1)
    want = [f"kind {k}" for k in KINDS]
    want += [f"form {ty} {key} {form}" for ty, keys in ATTRIBUTES.items() for key, forms in keys.items() for form in forms]
    never = [b for b in want if not total[b]]
    if never:
        print(f"  never came up: {', '.join(never)}")
        failures += COUNT >= 12000
    # The rarest comes up once in a thousand states.
    unused = [e for e in EXCEPTIONS if not total["exception " + e]]
    if unused and COUNT >= 40000:
        print(f"  never came up: exception {', '.join(unused)}")
        failures += 1
    exceptions = ", ".join(f"{e} {total['exception ' + e]}" for e in EXCEPTIONS)
    forms = [total[x] for x in want if x.startswith("form")]
    print(f"net.py: {COUNT} states ({total['whole']} that say all), {total['checks']} checks: {total['unmet']} unmet, {total['met']} met; "
          f"unmet by the rule {total['wide by the rule']}, by the silence of the state {total['wide']}; senders {total['senders']}; "
          f"{len(forms)} forms, the rarest {min(forms)} times; noted false met: {exceptions}; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
