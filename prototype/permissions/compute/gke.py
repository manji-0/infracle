#!/usr/bin/env python3
"""gke.py [path/to/infracle] [count] [seed]: who gets into a GKE cluster, on random states.

Each world has two projects, one of them in a folder and both in an organization, with clusters `main` and
`next` of the same names in each and in two regions, or in a zone of one. A cluster is Autopilot or not, has
node pools of its own resource and node pools that only it lists, may make node pools by itself, and is in the
workload identity pool of its project, of the other project, or in none. Accounts trust identities of the pools
in each form that a policy may name them by. The caller `atk`, some accounts and some workload identities hold
custom and predefined roles on a project, on the folder, on the organization or on an account, some under a
condition on one cluster; deny policies close some permissions for some of them. The world is built first and
knows everything. Then the state is written: half of the states say all that a state can say, the other half
leaves out numbers, projects, locations, whole clusters, node pools, accounts and workload pools, or writes null.

docs/compute-roles.md, Decisions 3, 4, 5, 8, 11, 12 and 13, are written out here a second time, on the world,
in two ways:

  - `truth`: what a permission that is granted and not denied lets each set do. A condition limits a grant to
    its cluster, and an identity of one cluster is of no other;
  - `rule`: the same, but a deny counts only when it covers every permission that gives the deed, a second
    permission and `actAs` are asked of the grants alone, a condition is not read, an identity of one cluster is
    read as of the pool, and an account that may be passed is held (P45).

Decision 13 is an exception, by the user: a set that can only connect to a cluster writes nothing, in either.

What `truth` reaches and the binary calls `met` fails the run. So does, in a state that says all, any
difference from `rule`. In a state that leaves something out an `unmet` that `rule` does not reach is counted
(`wide`). An import that `verify` refuses, or that has a `drift` against its own state, fails the run. So does
a run of 600 states or more in which one of BRANCHES never came up.

Not built, so this run says nothing of them:
  - a cluster that neither its own resource nor a node pool shows; a node pool that the state shows in no way;
  - an account of the state's silence that would be of another project than the cluster;
  - what the RBAC of a cluster gives, and a ComputeClass that names an account.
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
ROLES = {}
for line in open(os.path.join(HERE, "../templates/data/gcp-predefined-roles.tsv")):
    if not line.startswith("#"):
        f = line.rstrip("\n").split("\t")
        ROLES[f[0]] = set(f[4].split())
NUMBER = {"pa": "1001", "pb": "2002"}
PROJECTS, REGIONS, FOLDER, ORG = list(NUMBER), ["asia-northeast1", "us-central1"], "77", "99"


def of(kinds, *verbs):
    return [f"container.{k}.{v}" for k in kinds.split() for v in verbs]


# What puts code into a cluster: the permission, and those of which one is needed beside it.
WORKLOADS = "deployments daemonSets statefulSets cronJobs replicaSets replicationControllers petSets scheduledJobs"
INTO = {p: () for p in of(WORKLOADS, "create", "update") + of("jobs", "create") + of("pods", "create", "update", "exec", "attach")
        + of("mutatingWebhookConfigurations initializerConfigurations podPresets apiServices thirdPartyObjects", "create", "update")
        + of("configMaps secrets", "update") + of("nodes", "proxy") + of("serviceAccounts", "createToken")
        + of("clusters", "impersonate", "update", "getCredentials")}
INTO |= {p: ("container.clusterRoles.bind",) for p in of("clusterRoleBindings", "create", "update")}
INTO |= {p: ("container.roles.bind", "container.clusterRoles.bind") for p in of("roleBindings", "create", "update")}
INTO |= {f"container.{k}.update": (f"container.{k}.escalate",) for k in ("roles", "clusterRoles")}
INTO["container.certificateSigningRequests.approve"] = ("container.certificateSigningRequests.create",)
SECONDS = sorted({x for v in INTO.values() for x in v})
# What stops something that runs in it.
STOPS = (of(WORKLOADS + " namespaces jobs persistentVolumeClaims persistentVolumes thirdPartyObjects thirdPartyResources customResourceDefinitions clusters", "delete")
         + of("deployments statefulSets replicaSets replicationControllers", "updateScale"))
CREATE, CHANGE, DELETE = of("clusters", "create", "update", "delete")
ACT, NEW, USE = "iam.serviceAccounts.actAs", "compute.instanceTemplates.create", "compute.instanceTemplates.useReadOnly"
GROUP, UNGROUP = "compute.instanceGroupManagers.update", "compute.instanceGroupManagers.delete"
MACHINE = ["compute.instances.setMetadata", "compute.instances.setServiceAccount", "compute.projects.setCommonInstanceMetadata"]
TOKEN = ["iam.serviceAccounts." + x for x in ("getAccessToken", "implicitDelegation", "signBlob", "signJwt", "setIamPolicy")]
TOKEN.append("iam.serviceAccountKeys.create")
# Decision 13, and permissions that give nothing here.
LITTLE = of("clusters", "connect", "get") + of("pods", "get", "list") + of("events", "create")
# "container.googleapis.com" has these alone among what a deny policy may name (gcp_deny_permissions.tsv).
DENIABLE = {CREATE, CHANGE, DELETE, "container.clusters.getCredentials"}
FEW = [CREATE, CHANGE, DELETE, ACT, NEW, USE, GROUP, UNGROUP, *MACHINE, *TOKEN[:2], *SECONDS]
MANY = sorted({*INTO, *STOPS})
PREDEFINED = ["roles/container.developer", "roles/container.admin", "roles/container.clusterAdmin", "roles/container.clusterViewer",
              "roles/container.viewer", "roles/editor", "roles/viewer", "roles/compute.instanceAdmin.v1", "roles/iam.serviceAccountUser",
              "roles/container.defaultNodeServiceAccount"]
BRANCHES = ["Autopilot", "zonal", "node pool by the id of its cluster", "node pool by a short name", "node pool without its cluster",
            "node pool of a cluster that is not in the state", "listed node pool", "auto-provisioning", "auto-provisioning, not stated", "no node pool", "null account",
            "the word default", "account by its full name", "no node_config", "pool of the other project", "no pool, stated", "no pool, not stated",
            "member serviceAccount", "member principal", "member principalSet of a namespace", "member principalSet of a cluster",
            "grant to a workload identity", "grant on the organization", "grant on the folder", "grant on an account", "condition",
            "unstated project", "project by number, no google_project", "one of a pair", "deny of some", "deny of all", "location not stated",
            "default account without its number", "removed default node pool", "account outside the state"]


def email(who):
    p, n = who
    return f"{NUMBER[p]}-compute@developer.gserviceaccount.com" if n == "default" else f"{n}@{p}.iam.gserviceaccount.com"


# ---- the world ------------------------------------------------------------------------------------------
def make(rng):
    """accounts: (project, name). clusters: (project, region, name). A workload identity is
    ("wi", pool project, name), of one cluster or of every one of its pool."""
    pick = rng.choice
    w = {"accounts": [(p, n) for p in PROJECTS for n in ("run", "adm", "ext", "default", "agent", "poda", "podb")] + [("pa", "atk")]}

    def runs(p):
        q = p if rng.random() < 0.85 else pick(PROJECTS)
        return pick([(p, "default"), (q, "run"), (q, "adm"), (p, "run"), (q, "ext")])

    w["clusters"] = {}
    for c in [(p, r, n) for p in PROJECTS for r in REGIONS for n in ("main", "next") if rng.random() < 0.4]:
        p = c[0]
        auto = rng.random() < 0.15
        pools = {n: {"runs": runs(p), "own": not auto and rng.random() < 0.6} for n in rng.sample(["web", "job", "gpu"], pick([1, 1, 2]))}
        made = runs(p) if auto or rng.random() < 0.2 else None
        if auto:
            pools = {n: {"runs": made, "own": False} for n in pools}
        w["clusters"][c] = {"auto": auto, "pools": pools, "made": made, "zonal": rng.random() < 0.3,
                            "wi": p if auto else pick([p, p, p, next(q for q in PROJECTS if q != p), None, None])}
    w["ids"] = {}
    for q in PROJECTS:
        for n in ("a", "b"):
            if rng.random() < 0.6:
                mine = [c for c, v in w["clusters"].items() if v["wi"] == q]
                form = pick(["serviceAccount", "principal", "principalSet of a namespace", *["principalSet of a cluster"] * bool(mine)])
                w["ids"]["wi", q, n] = {"form": form, "of": pick(mine) if form.endswith("cluster") else None,
                                        "acts": [a for a in w["accounts"] if a[1] in ("poda", "podb") and rng.random() < 0.35]}
    w["grants"] = []
    where = [("project", p) for p in PROJECTS] * 2 + [("folder", FOLDER), ("organization", ORG)]
    # An account that is no resource of the state, that nothing runs as and that has rights: as in groups.py.
    ran = {a for v in w["clusters"].values() for a in nodes(v)}
    others = [a for a in w["accounts"] if a[1] not in ("atk", "agent", "poda", "podb") and (a[1] != "ext" or a in ran)] + list(w["ids"])
    for who in [("pa", "atk")] * rng.randint(1, 3) + [a for a in others if rng.random() < 0.12]:
        x = rng.random()
        if x < 0.2:
            role = pick(PREDEFINED)
        else:
            role = frozenset(rng.sample(FEW, rng.randint(0, 3)) + rng.sample(MANY, pick([0, 1, 1])) + rng.sample(LITTLE, pick([0, 1])))
            pairs = [p for p in INTO if INTO[p]]
            if x < 0.4:
                p = pick(pairs)
                role = frozenset({p, *([pick(INTO[p])] if rng.random() < 0.6 else [])})
            role = role or frozenset(LITTLE[:1])
        at, only = pick(where), None
        if rng.random() < 0.15:
            at = ("sa", *pick([a for a in w["accounts"] if a[1] not in ("ext", "agent")]))
        elif w["clusters"] and rng.random() < 0.15 and role != "roles/editor":
            only = pick(list(w["clusters"]))
        w["grants"].append((who, role, at, only))
    # Editor: Google's grant to the default account, or a binding that leaves it out.
    w["editor"] = {p: rng.random() < 0.5 for p in PROJECTS}
    w["denies"] = []
    for _ in range(pick([0, 0, 1, 1, 2])):
        gives = pick([[CREATE, CHANGE], [CHANGE, DELETE, GROUP, UNGROUP], [*INTO], [*INTO, *STOPS], MACHINE + [GROUP], TOKEN + [ACT, GROUP]])
        w["denies"].append({"at": pick(where), "whom": pick(["all", "atk", "but atk"]),
                            "of": sorted(set(gives)) if rng.random() < 0.6 else sorted(rng.sample(gives, rng.randint(1, len(gives))))})
    return w


def nodes(v):
    return [x["runs"] for x in v["pools"].values()] + [v["made"]] * (v["made"] is not None)


def inside(at, project):
    return at == ("project", project) or at == ("organization", ORG) or (at[0] == "folder" and project == "pa")


def reach(w, rule):
    """The sets that `atk` comes to hold, and the (deed, thing) that they do. A thing is a cluster, or one of
    its node pools."""
    def denied(who, permissions, project):
        """One rule denies `who` all of them there. A permission that no deny policy may name is denied by none."""
        may = lambda d: {p for p in d["of"] if not p.startswith("container.") or p in DENIABLE}
        binds = lambda d: {"all": True, "atk": who == ("pa", "atk"), "but atk": who != ("pa", "atk")}[d["whom"]]
        return any(inside(d["at"], project) and binds(d) and set(permissions) <= may(d) for d in w["denies"])

    def granted(who, permission, project, on=None):
        for g, role, at, only in grants:
            if g != who or permission not in (ROLES[role] if isinstance(role, str) else role):
                continue
            if at[0] == "sa":
                if at == on and permission.startswith("iam."):
                    return True
            elif inside(at, project) and (rule or only is None or only == on):
                return True
        return False

    def holds(who, permission, project, on=None):
        return granted(who, permission, project, on) and (rule or not denied(who, [permission], project))

    grants = w["grants"] + [(i, "roles/iam.workloadIdentityUser", ("sa", *a), None) for i, x in w["ids"].items() for a in x["acts"]]
    for p in PROJECTS:
        if w["editor"][p]:
            # The Google APIs Service Agent too (P48, Decision 12).
            grants += [((p, n), "roles/editor", ("project", p), None) for n in ("default", "agent")]
    groups = {c[0] for c, v in w["clusters"].items() if not v["auto"]}
    held, done, news = {("pa", "atk")}, set(), [("pa", "atk")]
    while news:
        who = news.pop()
        gains = set()
        acts = lambda a: holds(who, ACT, a[0], ("sa", *a))
        for c, v in w["clusters"].items():
            p = c[0]
            into = any(holds(who, x, p, c) and (not more or any(holds(who, y, p, c) for y in more)) for x, more in INTO.items())
            # A node is a machine of a group of the project. Nobody gets onto one of Autopilot.
            onto = not v["auto"] and (holds(who, GROUP, p) or any(holds(who, m, p) for m in MACHINE) and any(acts(a) for a in nodes(v)))
            own = [n for n, x in v["pools"].items() if x["own"]]
            if into or onto:
                done |= {("write", c)} | {("write", (*c, n)) for n in own}
                gains |= {*nodes(v)} | {i for i, x in w["ids"].items() if i[1] == v["wi"] and (rule or x["of"] in (None, c))}
            taken = not v["auto"] and any(holds(who, x, p) for x in (GROUP, UNGROUP))
            if any(holds(who, x, p, c) for x in [*STOPS, CHANGE]) or taken:
                done.add(("delete", c))
            if not (rule and denied(who, [CHANGE, DELETE, GROUP, UNGROUP], p)):
                if any(holds(who, x, p, c) for x in (CHANGE, DELETE)) or taken:
                    done |= {("delete", (*c, n)) for n in own}
        # A new cluster of a project is in its pool, and so may be each that is there. The import writes an
        # identity in its pool, where no deny policy over the project protects it.
        for i, x in w["ids"].items():
            q = i[1]
            there = [c for c in w["clusters"] if c[0] == q]
            new = holds(who, CREATE, q) and any(acts(a) for a in w["accounts"] if a[1] != "agent")
            on = [c for c in there if holds(who, CHANGE, q, c)]
            if new or on:
                # `truth` makes a cluster of whatever name.
                if rule or x["of"] is None or (new and x["of"] not in w["clusters"]) or x["of"] in on:
                    gains.add(i)
        template = any(holds(who, t, p) for p in PROJECTS for t in (NEW, USE)) if rule else any(holds(who, NEW, p) for p in PROJECTS)
        for a in w["accounts"]:
            if a[1] == "agent":
                if any(holds(who, f"deploymentmanager.deployments.{x}", a[0]) for x in ("create", "update")):
                    gains.add(a)
                continue
            if not (rule and denied(who, TOKEN, a[0])) and any(holds(who, t, a[0], ("sa", *a)) for t in TOKEN):
                gains.add(a)
            new = a[0] in groups and template and holds(who, GROUP, a[0])
            if new and not rule:
                gains.add(a)
            if rule and (new or acts(a)) and not denied(who, [ACT] + [GROUP] * (a[0] in groups), a[0]):
                gains.add(a)
        for a in gains - held:
            held.add(a)
            news.append(a)
    return held, done


# ---- the state ------------------------------------------------------------------------------------------
def res(tf_type, name, /, **values):
    return {"address": f"{tf_type}.{name}", "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values}


GONE = object()


def state_of(rng, w, whole, seen):
    out, address = [], {}
    lost = lambda p: not whole and rng.random() < p
    known = {}
    for p in PROJECTS:
        known[p] = whole or rng.random() < 0.55
        if known[p] or rng.random() < 0.7:
            place = {"folder_id": FOLDER, "org_id": ""} if p == "pa" else {"folder_id": "", "org_id": ORG}
            out.append(res("google_project", p, id=f"projects/{p}", project_id=p, name=p, number=NUMBER[p] if known[p] else None, **place))
    if whole or rng.random() < 0.6:
        out.append(res("google_folder", "f", id=f"folders/{FOLDER}", name=f"folders/{FOLDER}", folder_id=FOLDER, parent=f"organizations/{ORG}"))

    def project(p):
        if rng.random() < 0.2:
            seen["project by number, no google_project"] += not known[p]
            return NUMBER[p]
        return p

    for (p, n) in w["accounts"]:
        if n not in ("default", "ext", "agent"):
            e = email((p, n))
            name = f"projects/{p}/serviceAccounts/{e}"
            out.append(res("google_service_account", f"{n}_{p}", id=name, name=name, account_id=n, project=p, email=e))
            address["sa", p, n] = f"google_service_account.{n}_{p}"

    def config(p, account):
        """A `node_config`, or None for one that the state leaves out."""
        near = account[0] == p
        if near and lost(0.08):
            seen["no node_config"] += 1
            return None
        if account == (p, "default") and rng.random() < 0.7:
            seen["default account without its number"] += not known[p]
            said = rng.choice(["default", None, ""])
            seen["the word default"] += said == "default"
            seen["null account"] += said is None
            return {"machine_type": "e2-medium", "service_account": said}
        if near and lost(0.08):
            return {"machine_type": "e2-medium"}
        seen["account outside the state"] += account[1] == "ext"
        if rng.random() < 0.15:
            seen["account by its full name"] += 1
            return {"service_account": f"projects/-/serviceAccounts/{email(account)}"}
        return {"service_account": email(account)}

    for c, v in w["clusters"].items():
        p, r, n = c
        at = f"{r}-a" if v["zonal"] else r
        label = f"{n}_{p}_{r.replace('-', '_')}"
        full = f"projects/{p}/locations/{at}/clusters/{n}"
        seen["zonal"] += v["zonal"]
        seen["Autopilot"] += v["auto"]
        own = {x for x in v["pools"] if v["pools"][x]["own"]}
        # What the state would not show at all is not built, and so is an account of another project that it loses.
        near = all(a[0] == p for a in nodes(v))
        hidden = own and near and lost(0.2)
        shown = {}
        for x in own:
            m = config(p, v["pools"][x]["runs"])
            by = rng.choice(["id", "short", "short", "full"])
            text = {"id": full, "short": n, "full": f"projects/{project(p)}/{'zones' if v['zonal'] and rng.random() < 0.3 else 'locations'}/{at}/clusters/{n}"}[by]
            mine = {"project": project(p), "location": at, "cluster": text}
            seen["node pool by the id of its cluster"] += by == "id"
            seen["node pool by a short name"] += by == "short"
            seen["node pool of a cluster that is not in the state"] += hidden
            for key in ("project", "location", "cluster"):
                if lost(0.12):
                    mine[key] = None
                    seen["node pool without its cluster"] += key == "cluster"
                    seen["location not stated"] += key == "location"
            id_ = f"projects/{p}/locations/{at}/clusters/{n}/nodePools/{x}"
            if mine["project"] is None and lost(0.5):
                id_ = None
                seen["unstated project"] += 1
            shown[x] = res("google_container_node_pool", f"{x}_{label}", id=id_, name=None if lost(0.1) else x,
                           node_config=rng.choice([None, []]) if m is None else [m], **mine)
        for x in shown:
            address[(*c, x)] = shown[x]["address"]
            out.append(shown[x])
        if hidden:
            continue
        address[c] = f"google_container_cluster.{label}"
        listed, lists = [], not own or whole or rng.random() < 0.7
        # A list that is shorter than the truth would be a wrong state, not a silent one.
        for x, y in v["pools"].items():
            m = config(p, y["runs"])
            listed.append({"name": x, "node_config": [] if m is None else [m]})
            seen["listed node pool"] += not y["own"]
        loses = near and v["made"] is None and lost(0.15)
        seen["no node pool"] += loses and not own
        lists = lists and not loses or any(not y["own"] and not loses for y in v["pools"].values())
        values = {"node_pool": listed if lists else rng.choice([None, GONE])}
        # "For responses, this field will be populated with the node configuration of the first node pool".
        first = config(p, next(iter(v["pools"].values()))["runs"])
        values["node_config"] = [first] if first and lists and rng.random() < 0.7 else rng.choice([None, []])
        values["remove_default_node_pool"] = bool(own) and rng.random() < 0.5
        seen["removed default node pool"] += values["remove_default_node_pool"]
        if v["made"] is not None:
            seen["auto-provisioning"] += not v["auto"]
            m = config(p, v["made"])
            if m is None and not whole:
                m = {}
            made = [] if v["made"] == (p, "default") and rng.random() < 0.5 else [m]
            values["cluster_autoscaling"] = [{"enabled": rng.choice([False, None]) if v["auto"] else True, "auto_provisioning_defaults": made}]
        else:
            values["cluster_autoscaling"] = rng.choice([[], [{"enabled": False, "auto_provisioning_defaults": []}],
                                                        [{"enabled": False, "auto_provisioning_defaults": [{"service_account": "default"}]}]])
        if near and lost(0.1):
            values["cluster_autoscaling"] = rng.choice([None, GONE])
            seen["auto-provisioning, not stated"] += v["made"] is not None
        if v["wi"] is None:
            values["workload_identity_config"] = []
            seen["no pool, stated"] += 1
        else:
            seen["pool of the other project"] += v["wi"] != p
            values["workload_identity_config"] = [{"workload_pool": f"{v['wi']}.svc.id.goog"}]
        if lost(0.12):
            values["workload_identity_config"] = rng.choice([None, GONE, [{"workload_pool": None}]])
            seen["no pool, not stated"] += 1
        id_, there = full, {"project": project(p), "location": at, "name": n}
        for key in there:
            if lost(0.1):
                there[key] = None
                seen["location not stated"] += key == "location"
        if lost(0.15):
            id_ = None
            seen["unstated project"] += there["project"] is None
        link = None if lost(0.3) or id_ is None else f"https://container.googleapis.com/v1/{full}"
        out.append(res("google_container_cluster", label, id=id_, self_link=link, enable_autopilot=True if v["auto"] else rng.choice([False, None]),
                       **there, **values))

    # ---- grants
    def member(who):
        if who[0] != "wi":
            return f"serviceAccount:{email(who)}"
        _, q, n = who
        x = w["ids"][who]
        seen[f"member {x['form']}"] += 1
        front = f"iam.googleapis.com/projects/{NUMBER[q]}/locations/global/workloadIdentityPools/{q}.svc.id.goog"
        if x["form"] == "serviceAccount":
            return f"serviceAccount:{q}.svc.id.goog[prod/{n}]"
        if x["form"] == "principal":
            return f"principal://{front}/subject/ns/prod/sa/{n}"
        if x["form"] == "principalSet of a namespace":
            return f"principalSet://{front}/namespace/{n}"
        p, r, name = x["of"]
        at = f"{r}-a" if w["clusters"][x["of"]]["zonal"] else r
        return f"principalSet://{front}/kubernetes.cluster/https://container.googleapis.com/v1/projects/{p}/locations/{at}/clusters/{name}"

    for i, x in w["ids"].items():
        for a in x["acts"]:
            out.append(res("google_service_account_iam_member", f"wi_{i[1]}_{i[2]}_{a[0]}_{a[1]}", role="roles/iam.workloadIdentityUser", member=member(i),
                           service_account_id=f"projects/{a[0]}/serviceAccounts/{email(a)}", condition=[]))
    for i, (who, role, at, only) in enumerate(w["grants"]):
        if not isinstance(role, str):
            seen["one of a pair"] += any(INTO.get(p) and not {*INTO[p]} & role for p in role)
            name = f"projects/pa/roles/r{i}"
            out.append(res("google_project_iam_custom_role", f"r{i}", id=name, name=name, project="pa", role_id=f"r{i}", stage="GA", deleted=False,
                           permissions=sorted(role)))
            role = name
        seen["grant to a workload identity"] += who[0] == "wi"
        condition = []
        if only:
            seen["condition"] += 1
            condition = [{"title": "one", "expression": f'resource.name == "projects/{only[0]}/locations/{only[1]}/clusters/{only[2]}"'}]
        on, values = {"project": ("project", {"project": project(at[1]) if at[0] == "project" else ""}), "folder": ("folder", {"folder": f"folders/{at[1]}"}),
                      "organization": ("organization", {"org_id": at[1]}),
                      "sa": ("service_account", {"service_account_id": f"projects/{at[1]}/serviceAccounts/{email(at[1:]) if at[0] == 'sa' else ''}"})}[at[0]]
        seen["grant on the folder"] += on == "folder"
        seen["grant on the organization"] += on == "organization"
        seen["grant on an account"] += on == "service_account"
        form = "member" if role == "roles/editor" else rng.choice(["member", "binding"])
        out.append(res(f"google_{on}_iam_{form}", f"g{i}", role=role, condition=condition, **values,
                       **({"member": member(who)} if form == "member" else {"members": [member(who)]})))
    for p in PROJECTS:
        if not w["editor"][p]:
            # Of the project by its id: a binding that only may be of it takes nothing away.
            others = [member(g[0]) for g in w["grants"] if g[1] == "roles/editor" and g[2] == ("project", p)]
            out.append(res("google_project_iam_binding", f"e_{p}", project=p, role="roles/editor", members=["user:eve@example.com", *others], condition=[]))
    for i, d in enumerate(w["denies"]):
        kind, at = d["at"]
        seen["deny of all" if {CREATE, CHANGE} <= set(d["of"]) or {CHANGE, DELETE, GROUP, UNGROUP} <= set(d["of"]) else "deny of some"] += 1
        everyone, me = "principalSet://goog/public:all", f"principal://iam.googleapis.com/projects/-/serviceAccounts/{email(('pa', 'atk'))}"
        denies = {"all": ([everyone], []), "atk": ([me], []), "but atk": ([everyone], [me])}[d["whom"]]
        permissions = [f"{p.split('.', 1)[0]}.googleapis.com/{p.split('.', 1)[1]}" for p in d["of"]]
        out.append(res("google_iam_deny_policy", f"d{i}", name=f"d{i}", parent=f"cloudresourcemanager.googleapis.com%2F{kind}s%2F{at}",
                       rules=[{"description": "", "deny_rule": [{"denied_principals": denies[0], "exception_principals": denies[1],
                                                                 "denied_permissions": permissions, "exception_permissions": [], "denial_condition": []}]}]))
    if not whole:
        rng.shuffle(out)
    for r in out:
        r["values"] = {k: v for k, v in r["values"].items() if v is not GONE}
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}, address, member


# ---- running --------------------------------------------------------------------------------------------
def one(i):
    rng = random.Random(SEED * 100003 + i)
    whole = i % 2 == 0
    w = make(rng)
    count, bad, seen = Counter(), [], Counter()
    state, address, member = state_of(rng, w, whole, seen)
    # Nothing of the state shows it.
    w["clusters"] = {c: v for c, v in w["clusters"].items() if c in address or any((*c, n) in address for n in v["pools"])}
    with tempfile.TemporaryDirectory() as d:
        path, model = os.path.join(d, "state.json"), os.path.join(d, "m.infra")
        json.dump(state, open(path, "w"))
        run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
        if run.returncode:
            return count, [f"import: {run.stdout}{run.stderr}"], seen
        out = run.stdout
        names = {m[2]: m[1] for m in re.finditer(r'^const (\w+): .* terraform: "([^"]+)"', out, re.M)}
        labels = {m[2]: m[1] for m in re.finditer(r'^const (\w+): PermissionSet = \{ label: "([^"]+)"', out, re.M)}
        (true_held, true), (rule_held, rule) = reach(w, False), reach(w, True)
        atk = names[address["sa", "pa", "atk"]]
        checks = {}
        for a in w["accounts"] + list(w["ids"]):
            if a[1] in ("atk", "agent"):
                continue
            those = [labels.get(member(a))] if a[0] == "wi" else [names.get(address.get(("sa", *a))), labels.get(f"serviceAccount:{email(a)}")]
            if a[1] == "default":
                those.append(labels.get(f"the Compute Engine default service account of {a[0]}"))
            for name in filter(None, those):
                checks.setdefault((a in true_held, a in rule_held, ("hold", a)), []).append(f'cannot({atk}, "hold", {name})')
        things = [t for c, v in w["clusters"].items() for t in (c, *((*c, n) for n in v["pools"])) if t in address]
        for k in things:
            if address[k] not in names:
                bad.append(f"{address[k]} is no component")
                continue
            for deed in ("write", "delete"):
                checks[(deed, k) in true, (deed, k) in rule, (deed, k)] = [f'cannot({atk}, "{deed}", {names[address[k]]})']
        open(model, "w").write(out)
        run = subprocess.run([B, "drift", model, path], capture_output=True, text=True)
        if run.returncode:
            bad.append(f"drift: {run.stdout}")
        lines = [x for xs in checks.values() for x in xs]
        open(model, "w").write(out + "\n" + "\n".join(lines) + "\n")
        run = subprocess.run([B, "verify", model], capture_output=True, text=True)
        got = {x.rsplit(": ", 1)[0]: x.rsplit(": ", 1)[1] for x in run.stdout.splitlines() if x.startswith("cannot(") and ": " in x}
        for (t, r, what), those in checks.items():
            verdicts = [got.get(x) for x in those]
            count["checks"] += 1
            if any(v not in ("met", "unmet") for v in verdicts):
                bad.append(f"{those}: {verdicts} {run.stdout[-600:]}{run.stderr}")
            # The default account may have two names in the state, which does not say that they are one.
            elif "unmet" not in verdicts:
                count["met"] += 1
                if t:
                    bad.append(f"false met: {what} {those}")
                elif r and whole:
                    bad.append(f"met, and the rule reaches it: {what} {those}")
            else:
                count["unmet"] += 1
                if not r:
                    count["wide"] += 1
                    if whole:
                        bad.append(f"unmet, and the rule does not reach it: {what} {those}")
                elif not t:
                    count["by the rule"] += 1
        count["whole"] += whole
        if bad and os.environ.get("KEEP"):
            base = os.path.join(os.environ["KEEP"], f"{SEED}-{i}")
            json.dump(state, open(base + ".json", "w"), indent=1)
            open(base + ".infra", "w").write(out + "\n" + "\n".join(lines) + "\n")
            open(base + ".world", "w").write("\n".join(f"{k}: {v}" for k, v in w.items()))
    return count, bad, seen


def main():
    total, seen, failures, ran = Counter(), Counter(), 0, 0
    with ThreadPoolExecutor(int(os.environ.get("THREADS", 8))) as pool:
        for i, (count, bad, branches) in enumerate(pool.map(one, range(COUNT))):
            ran += 1
            total += count
            seen += +branches
            for b in bad:
                failures += 1
                if failures <= int(os.environ.get("SHOW", 40)):
                    print(f"  state {i}: {b}")
            # For mutants.py: one failure is enough.
            if failures and os.environ.get("FIRST"):
                pool.shutdown(cancel_futures=True)
                print(f"gke.py: stopped at the first failure of {COUNT} states (state {i})")
                sys.exit(1)
    never = [b for b in BRANCHES if not seen[b]] if COUNT >= 600 else []
    for b in never:
        failures += 1
        print(f"  never came up: {b}")
    print(f"gke.py: seed {SEED}, {ran} states ({total['whole']} that say all), {total['checks']} checks: {total['unmet']} unmet, "
          f"{total['met']} met; unmet by the rule and not in truth {total['by the rule']}, by the silence of the state {total['wide']}; "
          f"the rarest branch {min(BRANCHES, key=lambda b: seen[b])}: {min(seen[b] for b in BRANCHES)}; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
