#!/usr/bin/env python3
"""groups.py [path/to/infracle] [count] [seed]: who gets into the compute of Google Cloud, on random states.

Each world has two projects, one of them in a folder, whose templates, groups, Cloud Run jobs and services,
Composer environments and instances have the same names in each and in two regions, so that they collide.
A group has one or two versions, each with a template of its own; a template names an account of either
project, the default account, or none. One caller, `atk`, and some of the accounts hold custom and
predefined roles on a project, on the folder, on a job, on a service or on an account; an authoritative
binding or policy may leave the default accounts out of Editor; deny policies close some permissions for
some of them. The world is built first and knows everything. Then the state is written: half of the states
say all that a state can say, the other half leaves out numbers, projects, places, templates, versions and
blocks, or writes null.

docs/compute-roles.md, Decisions 3, 4, 8, 11 and 12, are written out here a second time, on the world, in two
ways:

  - `truth`: what a permission that is granted and not denied lets each account do;
  - `rule`: the same, but a deny counts only when it covers every permission that gives the deed, `actAs` is
    asked of the grants alone, and an account that may be passed is held (P45).

What `truth` reaches and the binary calls `met` fails the run. So does, in a state that says all, any
difference from `rule`. In a state that leaves something out an `unmet` that `rule` does not reach is counted
(`wide`). An import that `verify` refuses, or that has a `drift` against its own state, fails the run. So does
a run of 600 states or more in which one of BRANCHES never came up.

Not built, so this run says nothing of them; the first two are false `met` that docs/compute-roles.md lists:
  - an account that is no resource of the state, runs nothing here, and has rights of its own;
  - a lost template, or a lost account of a thing, that would be of another project than the thing;
  - a google_project whose folder_id and org_id are both null, which the provider writes of a project that has
    no parent (resource_google_project.go of v8.12.0), under a folder all the same.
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
PROJECTS, REGIONS, FOLDER = list(NUMBER), ["asia-northeast1", "us-central1"], "77"
URL = "https://www.googleapis.com/compute/v1/"
ACT, NEW, USE, UPDATE = "iam.serviceAccounts.actAs", "compute.instanceTemplates.create", "compute.instanceTemplates.useReadOnly", "compute.instanceGroupManagers.update"
TOKEN = ["iam.serviceAccounts." + x for x in ("getAccessToken", "implicitDelegation", "signBlob", "signJwt", "setIamPolicy")]
TOKEN.append("iam.serviceAccountKeys.create")
MACHINE = ["compute.instances.setMetadata", "compute.instances.setServiceAccount", "compute.projects.setCommonInstanceMetadata"]
# kind: ({permission: it needs actAs} that writes it, [permission that deletes it])
WAYS = {
    "group": ({UPDATE: False, **{p: True for p in MACHINE}}, [UPDATE, "compute.instanceGroupManagers.delete"]),
    "job": ({"run.jobs.runWithOverrides": False, "run.jobs.update": True, "run.jobs.setIamPolicy": False},
            ["run.jobs.delete", "run.jobs.setIamPolicy"]),
    "air": ({"composer.environments.executeAirflowCommand": False, "composer.environments.update": False},
            ["composer.environments.delete"]),
    "service": ({"run.services.update": True, "run.services.setIamPolicy": True}, ["run.services.delete", "run.services.setIamPolicy"]),
    "vm": ({p: True for p in MACHINE}, ["compute.instances.delete"]),
    "topic": ({}, ["pubsub.topics.delete"]),
}
ALL = sorted({p for w, d in WAYS.values() for p in [*w, *d]} | {ACT, NEW, USE, *TOKEN})
# What a permission of a grant on one resource of these kinds reaches.
ON = {"job": "run.jobs.", "service": "run.services.", "sa": "iam."}
PREDEFINED = ["roles/compute.instanceAdmin.v1", "roles/run.developer", "roles/run.admin", "roles/composer.admin", "roles/editor",
              "roles/compute.networkAdmin", "roles/iam.serviceAccountUser", "roles/run.jobsExecutorWithOverrides",
              "roles/iam.serviceAccountTokenCreator", "roles/compute.viewer"]
BRANCHES = ["project by number, no google_project", "template by its number", "template of the other project", "regional template",
            "template not in the state", "version without a template", "no block", "null block", "null email", "two versions",
            "binding on a project by number", "binding without the default account", "binding with it", "policy without it",
            "deny of some", "deny of all", "deny of the accounts of a folder", "deny but for the accounts of a folder", "deny but for a default account", "deny on the folder", "grant on the folder", "grant on a job", "grant on an account",
            "account outside the state", "default account by its email", "no project"]


def email(who):
    p, n = who
    return f"{NUMBER[p]}-compute@developer.gserviceaccount.com" if n == "default" else f"{n}@{p}.iam.gserviceaccount.com"


# ---- the world ------------------------------------------------------------------------------------------
def make(rng):
    """accounts: (project, name) with `default`, and `ext`, which is no resource of the state."""
    pick = rng.choice
    w = {"accounts": [(p, n) for p in PROJECTS for n in ("run", "adm", "ext", "default", "agent")] + [("pa", "atk")]}

    def runs(p):
        q = p if rng.random() < 0.8 else pick(PROJECTS)
        return pick([None, (p, "default"), (q, "run"), (q, "adm"), (q, "ext"), (p, "run"), (q, "default")])

    w["templates"] = {(p, at, n): runs(p) for p in PROJECTS for at in ("global", *REGIONS) for n in ("web", "next") if rng.random() < 0.5}
    w["things"] = {}
    for p in PROJECTS:
        for r in REGIONS:
            if w["templates"] and rng.random() < 0.45:
                own = [t for t in w["templates"] if t[0] == p and t[1] in ("global", r)] or list(w["templates"])
                of = lambda: pick(own) if rng.random() < 0.85 else pick(list(w["templates"]))
                w["things"]["group", p, r] = {"versions": [of() for _ in range(pick([1, 1, 2]))], "zonal": rng.random() < 0.5}
            for k in ("job", "air", "service", "vm"):
                if rng.random() < (0.35 if k in ("job", "air") else 0.15):
                    account = runs(p)
                    if account is None and k != "vm":
                        account = (p, "default")
                    w["things"][k, p, r] = {"account": account}
        w["things"]["topic", p, None] = {}
    # Not built: an account that is no resource of the state, that nothing runs as and that no new machine may
    # run as, with rights of its own. A right on the accounts of its project does not reach it, as before P51c.
    ran = {a for k in w["things"] for a in machines(w, k)}
    grouped = any(k[0] == "group" for k in w["things"])
    granted = [a for a in w["accounts"] if a[1] not in ("atk", "agent") and (a[1] != "ext" or grouped or a in ran)]
    # Grants: (who, permissions or the name of a role, where).
    w["grants"] = []
    where = [("project", p) for p in PROJECTS] + [("folder", FOLDER)]
    on = [k for k in w["things"] if k[0] in ("job", "service")]
    for who in [("pa", "atk")] * rng.randint(1, 3) + [a for a in granted if rng.random() < 0.2]:
        role = pick(PREDEFINED) if rng.random() < 0.2 else frozenset(rng.sample(ALL, rng.randint(1, 4)))
        at = pick(where) if rng.random() < 0.7 or not on else pick(on)
        if rng.random() < 0.2:
            at = ("sa", *pick([a for a in w["accounts"] if a[1] not in ("ext", "agent")]))
        w["grants"].append((who, role, at))
    # Editor of each project: `open` says nothing of it; the others are authoritative.
    w["editor"] = {p: pick(["open", "open", "open", "binding", "policy", "conditional"]) for p in PROJECTS}
    w["editors"] = {p: [a for a in [(q, "default") for q in PROJECTS] if rng.random() < 0.4] for p in PROJECTS}
    w["denies"] = []
    for _ in range(pick([0, 0, 1, 1, 2])):
        kind = pick(["group", "job", "air", "service", "account"])
        gives = TOKEN + [ACT, UPDATE] if kind == "account" else [*WAYS[kind][0], *WAYS[kind][1]]
        w["denies"].append({"at": pick(where), "whom": pick(["all", "atk", "but atk", "project", "folder", "but the folder", "but its default"]),
                            "of": sorted(set(gives)) if rng.random() < 0.6 else rng.sample(gives, rng.randint(1, len(gives)))})
    return w


def inside(at, project):
    return at == ("project", project) or (at[0] == "folder" and project == "pa")


def machines(w, k):
    """What each machine of a component runs as: an account, or None for nobody."""
    t = w["things"][k]
    return [w["templates"][v] for v in t["versions"]] if k[0] == "group" else [t["account"]] if k[0] != "topic" else []


def reach(w, rule):
    """The accounts that `atk` comes to hold, and the (deed, thing) that they do."""
    def holds(who, permission, project, thing=None):
        """A grant of `who` has the permission there, and, for `truth`, no deny takes it."""
        found = False
        for g, role, at in grants:
            has = ROLES[role] if isinstance(role, str) else role
            if g != who or permission not in has:
                continue
            if at[0] in ON:
                found |= at == thing and permission.startswith(ON[at[0]])
            else:
                found |= inside(at, project)
        return found and (rule or not denied(who, [permission], project))

    def denied(who, permissions, project):
        """One rule denies `who` all of them there."""
        def binds(d):
            of_pa = who[0] == "pa" and who[1] != "agent"
            return {"all": True, "atk": who[1] == "atk", "but atk": who[1] != "atk", "project": of_pa, "folder": of_pa,
                    "but the folder": not of_pa, "but its default": who != ("pa", "default")}[d["whom"]]
        return any(inside(d["at"], project) and binds(d) and set(permissions) <= set(d["of"]) for d in w["denies"])

    grants = list(w["grants"])
    for p in PROJECTS:
        if w["editor"][p] in ("open", "conditional"):
            grants.append(((p, "default"), "roles/editor", ("project", p)))
            # The Google APIs Service Agent (P48, Decision 12).
            grants.append(((p, "agent"), "roles/editor", ("project", p)))
        elif rule and w["editor"][p] == "policy" and not w["editors"][p] and not any(g[1:] == ("roles/editor", ("project", p)) for g in w["grants"]):
            # P48 takes the role from the agent by a binding of it, and not by a policy that has none.
            grants.append(((p, "agent"), "roles/editor", ("project", p)))
        for a in w["editors"][p] if w["editor"][p] != "open" else []:
            grants.append((a, "roles/editor", ("project", p)))
    grouped = {k[1] for k in w["things"] if k[0] == "group"}
    held, done, news = {("pa", "atk")}, set(), [("pa", "atk")]
    while news:
        who = news.pop()
        gains = set()
        template = any(holds(who, NEW, p) for p in PROJECTS)
        # One that exists: of the world, or for `rule`, which knows the state alone, any.
        uses = any(holds(who, USE, p) for p in PROJECTS)
        there = set(w["templates"].values())
        for k in w["things"]:
            kind, p, _ = k
            write, delete = WAYS[kind]
            run = machines(w, k)
            acts = lambda x: x is None or holds(who, ACT, x[0], ("sa", *x))
            shut = rule and write and denied(who, write, p)
            for permission, needs in write.items():
                if not shut and holds(who, permission, p, k):
                    into = [x for x in run if not needs or acts(x)]
                    if into:
                        done.add(("write", k))
                        gains |= set(run if rule else into)
            shut = rule and denied(who, delete, p)
            if not shut and any(holds(who, permission, p, k) for permission in delete):
                done.add(("delete", k))
        for a in w["accounts"]:
            me = ("sa", *a)
            if a[1] == "agent":
                if any(holds(who, f"deploymentmanager.deployments.{x}", a[0]) for x in ("create", "update")):
                    gains.add(a)
                continue
            if not (rule and denied(who, TOKEN, a[0])) and any(holds(who, t, a[0], me) for t in TOKEN):
                gains.add(a)
            new = a[0] in grouped and (template or uses and (rule or a in there)) and holds(who, UPDATE, a[0])
            if rule:
                ways = [ACT] + [UPDATE] * (a[0] in grouped)
                if (new or holds(who, ACT, a[0], me)) and not denied(who, ways, a[0]):
                    gains.add(a)
            elif new:
                gains.add(a)
        for a in gains - held - {None}:
            held.add(a)
            news.append(a)
    return held, done


# ---- the state ------------------------------------------------------------------------------------------
def res(tf_type, name, /, **values):
    return {"address": f"{tf_type}.{name}", "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values}


def state_of(rng, w, whole, seen):
    out, address = [], {}
    lost = lambda p: not whole and rng.random() < p
    # The numbers the state knows.
    known = {}
    for p in PROJECTS:
        known[p] = whole or rng.random() < 0.55
        if whole or rng.random() < 0.7 or known[p]:
            place = {"folder_id": FOLDER, "org_id": ""} if p == "pa" else {"folder_id": "", "org_id": "99"}
            out.append(res("google_project", p, id=f"projects/{p}", project_id=p, name=p, number=NUMBER[p] if known[p] else None, **place))

    def project(p):
        """A project as an attribute names it."""
        if rng.random() < 0.25:
            seen["project by number, no google_project"] += not known[p]
            return NUMBER[p]
        return p

    def put(tf_type, name, k, /, **values):
        address[k] = f"{tf_type}.{name}"
        out.append(res(tf_type, name, **values))

    def full(p, rest):
        return None if lost(0.15) else f"projects/{project(p)}/{rest}"

    def own(p, id_):
        if id_ is None and lost(0.4):
            seen["no project"] += 1
            return None
        return project(p)

    # Its project, or an account outside this project, has to be written: a lost one is read within the project.
    def near(p, a):
        return a is None or a[0] == p

    named = set()
    for (p, n) in w["accounts"]:
        if n not in ("default", "ext", "agent"):
            e = email((p, n))
            out.append(res("google_service_account", f"{n}_{p}", id=f"projects/{p}/serviceAccounts/{e}", name=f"projects/{p}/serviceAccounts/{e}",
                           account_id=n, project=p, email=e))
            address["sa", p, n] = f"google_service_account.{n}_{p}"

    users = lambda t: [k for k, v in w["things"].items() if k[0] == "group" and t in v["versions"]]
    templates = {}
    for i, (t, account) in enumerate(w["templates"].items()):
        p, at, n = t
        uid = str(7000 + i)
        may_lose = all(near(k[1], account) for k in users(t))
        rest = f"{'global' if at == 'global' else 'regions/' + at}/instanceTemplates/{n}"
        templates[t] = {"uid": uid, "rest": rest}
        if may_lose and lost(0.2):
            seen["template not in the state"] += bool(users(t))
            continue
        block = [] if account is None else [{"scopes": []}] if account[1] == "default" and account[0] == p and rng.random() < 0.7 else [{"email": email(account), "scopes": []}]
        # The block without an email is the default account of the project of the machines.
        if block and "email" not in block[0] and any(k[1] != p for k in users(t)):
            block = [{"email": email(account), "scopes": []}]
        if block and "email" not in block[0]:
            if rng.random() < 0.5:
                block[0]["email"] = rng.choice([None, ""])
            seen["null email"] += 1
        elif block and account[1] == "default":
            seen["default account by its email"] += 1
        values = {"service_account": block}
        if may_lose and lost(0.1):
            values = {"service_account": None} if rng.random() < 0.5 else {}
            seen["null block" if values else "no block"] += 1
        id_ = full(p, rest)
        numbered = {} if lost(0.2) else {"numeric_id": uid}
        if at == "global" and not lost(0.2):
            numbered["self_link_unique"] = f"{URL}projects/{p}/{rest}?uniqueId={uid}"
        if at != "global":
            values["region"] = None if lost(0.1) else at
            seen["regional template"] += 1
        out.append(res("google_compute_instance_template" if at == "global" else "google_compute_region_instance_template",
                       f"{n}_{at.replace('-', '_')}_{p}", id=id_, name=n, project=own(p, id_),
                       self_link=None if lost(0.3) else f"{URL}projects/{p}/{rest}", **numbered, **values))

    def link(k, t):
        p, at, n = t
        form = rng.choice(["id", "self_link", "unique", "number", "by number"])
        front = f"projects/{project(p)}/"
        seen["template of the other project"] += p != k[1]
        if form == "number":
            seen["template by its number"] += 1
            return f"{URL}{front}{templates[t]['rest'].rsplit('/', 1)[0]}/{templates[t]['uid']}"
        if form == "id" and p == k[1] and lost(0.3):
            return templates[t]["rest"] if rng.random() < 0.5 else n
        return {"id": "", "by number": ""}.get(form, URL) + front + templates[t]["rest"] + (f"?uniqueId={templates[t]['uid']}" if form == "unique" else "")

    def block_of(k, account, key):
        """The block that names the account, or None for a block that the state leaves out."""
        if near(k[1], account) and lost(0.12):
            seen["no block"] += 1
            return None
        if account is None or (account == (k[1], "default") and rng.random() < 0.7):
            seen["null email"] += account is not None
            return {key: rng.choice([None, ""])} if account else {}
        return {key: email(account)}

    for k, v in w["things"].items():
        kind, p, r = k
        label = f"{kind}_{p}_{(r or 'x').replace('-', '_')}"
        if kind == "topic":
            put("google_pubsub_topic", label, k, id=f"projects/{p}/topics/t", name="t", project=p)
        elif kind == "group":
            place = f"zones/{r}-a" if v["zonal"] else f"regions/{r}"
            id_ = full(p, f"{place}/instanceGroupManagers/web")
            versions = []
            for t in v["versions"]:
                if near(p, w["templates"][t]) and lost(0.08):
                    seen["version without a template"] += 1
                    # A list that is shorter than the versions would be a wrong state, not a silent one.
                    versions += [] if len(v["versions"]) == 1 and rng.random() < 0.5 else [{"instance_template": None}]
                else:
                    versions.append({"instance_template": link(k, t)})
            seen["two versions"] += len(v["versions"]) == 2
            put("google_compute_instance_group_manager" if v["zonal"] else "google_compute_region_instance_group_manager", label, k,
                id=id_, self_link=None if lost(0.3) else f"{URL}projects/{p}/{place}/instanceGroupManagers/web", name="web", project=own(p, id_),
                version=versions, **{"zone" if v["zonal"] else "region": None if lost(0.1) else f"{r}-a" if v["zonal"] else r})
        elif kind == "vm":
            b = block_of(k, v["account"], "email")
            sa = {} if b is None else {"service_account": [{**b, "scopes": []}] if b else []}
            put("google_compute_instance", label, k, id=f"projects/{p}/zones/{r}-a/instances/vm", name="vm", project=p, zone=f"{r}-a", machine_type="e2-small",
                network_interface=[], **sa)
        else:
            tf_type, rest, key = {"job": ("google_cloud_run_v2_job", f"locations/{r}/jobs/web", "service_account"),
                                  "service": ("google_cloud_run_v2_service", f"locations/{r}/services/web", "service_account"),
                                  "air": ("google_composer_environment", f"locations/{r}/environments/web", "service_account")}[kind]
            b = block_of(k, v["account"], key)
            blocks = {"job": {"template": [{"template": [b]}] if b is not None else rng.choice([[], [{"template": []}]])},
                      "service": {"template": [] if b is None else [b]},
                      "air": {"config": [{"node_config": [b]}] if b is not None else rng.choice([None, [{"node_config": []}]])}}[kind]
            id_ = f"projects/{p}/{rest}" if kind == "service" else full(p, rest)
            put(tf_type, label, k, id=id_, name="web", project=p if kind == "service" else own(p, id_),
                **{"region" if kind == "air" else "location": r if kind == "service" or not lost(0.1) else None}, **blocks)

    def member(who):
        named.add(who)
        return f"serviceAccount:{email(who)}"

    policies = {p: [] for p in PROJECTS}
    for i, (who, role, at) in enumerate(w["grants"]):
        if not isinstance(role, str):
            name = f"projects/pa/roles/r{i}"
            out.append(res("google_project_iam_custom_role", f"r{i}", id=name, name=name, project="pa", role_id=f"r{i}", stage="GA",
                           deleted=False, permissions=sorted(role)))
            role = name
        on = "project"
        if at[0] == "project":
            if w["editor"][at[1]] == "policy":
                policies[at[1]].append({"role": role, "members": [member(who)]})
                continue
            values = {"project": project(at[1])}
        elif at[0] == "folder":
            seen["grant on the folder"] += 1
            on, values = "folder", {"folder": f"folders/{FOLDER}"}
        elif at[0] == "sa":
            seen["grant on an account"] += 1
            on, values = "service_account", {"service_account_id": f"projects/{at[1]}/serviceAccounts/{email(at[1:])}"}
            named.add(at[1:])
        else:
            seen["grant on a job"] += at[0] == "job"
            on = "cloud_run_v2_job" if at[0] == "job" else "cloud_run_v2_service"
            collection = "jobs" if at[0] == "job" else "services"
            values = rng.choice([{"name": "web", "project": project(at[1]), "location": at[2]},
                                 {"name": f"projects/{at[1]}/locations/{at[2]}/{collection}/web", "project": at[1], "location": at[2]},
                                 {"name": f"projects/{at[1]}/locations/{at[2]}/{collection}/web"}])
            if lost(0.2):
                values[rng.choice(["project", "location"])] = None
        form = rng.choice(["member", "binding", "policy"]) if on not in ("project", "folder") else rng.choice(["member", "binding"])
        if on == "project" and role == "roles/editor":
            # A binding would be authoritative, and `editor` is what the world says of those.
            form = "member"
        if form == "policy":
            body = {"policy_data": json.dumps({"bindings": [{"role": role, "members": [member(who)]}]})}
        else:
            body = {"role": role, "condition": [], **({"member": member(who)} if form == "member" else {"members": [member(who)]})}
        out.append(res(f"google_{on}_iam_{form}", f"g{i}", **values, **body))
    for p in PROJECTS:
        editors = [member(a) for a in w["editors"][p]] if w["editor"][p] != "open" else []
        mine = (p, "default") in w["editors"][p]
        if w["editor"][p] == "policy":
            seen["policy without it"] += not mine
            bindings = policies[p] + ([{"role": "roles/editor", "members": editors}] if editors else [])
            out.append(res("google_project_iam_policy", f"p_{p}", project=project(p), policy_data=json.dumps({"bindings": bindings})))
        elif w["editor"][p] != "open":
            condition = [{"title": "t", "expression": "true"}] if w["editor"][p] == "conditional" else []
            at = project(p)
            seen["binding on a project by number"] += at != p
            seen["binding with it" if mine else "binding without the default account"] += 1
            out.append(res("google_project_iam_binding", f"e_{p}", project=at, role="roles/editor", members=editors or ["user:eve@example.com"],
                           condition=condition))
    for i, d in enumerate(w["denies"]):
        kind, at = d["at"]
        for whom, branch in {"folder": "deny of the accounts of a folder", "but the folder": "deny but for the accounts of a folder",
                             "but its default": "deny but for a default account"}.items():
            seen[branch] += d["whom"] == whom
        seen["deny on the folder"] += kind == "folder"
        gives = [WAYS[k][0] for k in ("group", "job", "air", "service")] + [TOKEN]
        seen["deny of all" if any(set(g) <= set(d["of"]) for g in gives) else "deny of some"] += 1
        everyone, me = "principalSet://goog/public:all", f"principal://iam.googleapis.com/projects/-/serviceAccounts/{email(('pa', 'atk'))}"
        denies = {"all": ([everyone], []), "atk": ([me], []), "but atk": ([everyone], [me]),
                  "folder": ([f"principalSet://cloudresourcemanager.googleapis.com/folders/{FOLDER}/type/ServiceAccount"], []),
                  "but the folder": ([everyone], [f"principalSet://cloudresourcemanager.googleapis.com/folders/{FOLDER}/type/ServiceAccount"]),
                  "but its default": ([everyone], [me.replace(email(("pa", "atk")), email(("pa", "default")))]),
                  "project": ([f"principalSet://cloudresourcemanager.googleapis.com/projects/{NUMBER['pa']}/type/ServiceAccount"], [])}[d["whom"]]
        permissions = [f"{p.split('.', 1)[0]}.googleapis.com/{p.split('.', 1)[1]}" for p in d["of"]]
        out.append(res("google_iam_deny_policy", f"d{i}", name=f"d{i}",
                       parent=f"cloudresourcemanager.googleapis.com%2F{kind}s%2F{project(at) if kind == 'project' else at}",
                       rules=[{"description": "", "deny_rule": [{"denied_principals": denies[0], "exception_principals": denies[1],
                                                                 "denied_permissions": permissions, "exception_permissions": [], "denial_condition": []}]}]))
    run_as = {a for k in w["things"] for a in machines(w, k)}
    seen["account outside the state"] += any(a and a[1] == "ext" for a in run_as)
    if not whole:
        rng.shuffle(out)
    for r in out:
        # A null is what the provider writes, or nothing at all.
        r["values"] = {k: v for k, v in r["values"].items() if v is not None or rng.random() < 0.5}
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}, address


# ---- running --------------------------------------------------------------------------------------------
def one(i):
    rng = random.Random(SEED * 100003 + i)
    whole = i % 2 == 0
    w = make(rng)
    count, bad = Counter(), []
    seen = Counter()
    state, address = state_of(rng, w, whole, seen)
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
        for a in w["accounts"]:
            if a[1] in ("atk", "agent"):
                continue
            those = [names.get(address.get(("sa", *a))), labels.get(f"serviceAccount:{email(a)}")]
            if a[1] == "default":
                those.append(labels.get(f"the Compute Engine default service account of {a[0]}"))
            for name in filter(None, those):
                checks.setdefault((a in true_held, a in rule_held, ("hold", a)), []).append(f'cannot({atk}, "hold", {name})')
        for k in w["things"]:
            if address[k] not in names:
                bad.append(f"{address[k]} is no component")
                continue
            for deed in ("write", "delete")[k[0] == "topic":]:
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
                if failures <= 40:
                    print(f"  state {i}: {b}")
            # For mutants.py: one failure is enough.
            if failures and os.environ.get("FIRST"):
                pool.shutdown(cancel_futures=True)
                print(f"groups.py: stopped at the first failure of {COUNT} states (state {i})")
                sys.exit(1)
    never = [b for b in BRANCHES if not seen[b]] if COUNT >= 600 else []
    for b in never:
        failures += 1
        print(f"  never came up: {b}")
    print(f"groups.py: seed {SEED}, {ran} states ({total['whole']} that say all), {total['checks']} checks: {total['unmet']} unmet, "
          f"{total['met']} met; unmet by the rule and not in truth {total['by the rule']}, by the silence of the state {total['wide']}; "
          f"the rarest branch {min(BRANCHES, key=lambda b: seen[b])}: {min(seen[b] for b in BRANCHES)}; failures {failures}")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
