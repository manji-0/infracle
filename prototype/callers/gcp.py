"""Who may call a Cloud Run service or function, and who may publish to a Pub/Sub topic, read a second time
(docs/callers.md, "Specification of P54d" with "Added after the second reading", which wins).

Draws Terraform states of Google Cloud, reads each by the memo and the pages of Google alone, and compares with what
`infracle import terraform` writes: `sendersAll`, `senders`, `sendersUnread` and `deliversTo` of `<Service>Calls` and of each
topic, what forwards to a service, and the deeds of the permission sets on these channels. Then it asks the verdicts:

  one state   `resistsCompromise(S, n)`, n = 0 and 1, with `noUnseenCallers: true` on the accounts, against a search over the
              reading; `cannot(X, "write", <channel>)` is never `met` where X holds a row with a deed, or may act as who does
  one more    a grant, a service, a trigger, a load balancer, a key or a name is added, and no verdict moves toward `met`, but
              for the exceptions of the memo, each counted

This file was written from the memo and the pages, not from the Rust code. "Choice:" marks what the memo leaves open: the
reading is then the one by which somebody may call. CHOICES names those that `--narrow` turns to the other reading, to see
whether a difference is that one alone. A difference is DANGEROUS where the binary is silent or closed and the state shows a
caller or a trace, or where a check is nearer `met` than the reading; else it is harmless.

Not drawn: clusters and pods, instance groups, Composer, instance templates, null names and regions of the services themselves (the
import stops there), a default account by the number of a project outside the state, data sources beside a policy, custom audiences
of a service.

Run: python3 prototype/callers/gcp.py BINARY [--seeds N] [--first N] [--jobs N] [--keep DIR] [--narrow A,B] [--ask verify|compromise]
     python3 prototype/callers/gcp.py --reading [--seeds N] ...    the reading alone: what the draw holds, and the rule of the
                                                                   findings on the memo itself
     python3 prototype/callers/gcp.py --self-check                 states by hand with their answers, without a binary
     python3 prototype/callers/gcp.py BINARY --search              the verdicts of the reading against the check of any binary since P54a, on
                                                                   the model that the reading writes: no import of P54d is needed
     python3 prototype/callers/gcp.py --show SEED                  the state of a seed and its reading
"""
import base64
import collections
import concurrent.futures as cf
import copy
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

import callers
from callers import NAMED, OPEN, RANK, UNREAD

CHOICES = {
    "idle-default": "the Compute Engine default account that no part runs as, but that a grant names or that one on every account of its project "
                    "reaches, calls by the Editor that the import assumes: a trace",
    "shared-host": "REGION-PROJECT.cloudfunctions.net without a path, or with another, names each function of the region and project",
    "text-run.app": "an unknown *.run.app or *.cloudfunctions.net in any resource is a trace, as in a push subscription",
    "function-iam": "run.services.setIamPolicy and the updates count by a grant on the function itself",
    "mention-self": "a service whose own variables name another service, or a topic, is a trace on that one",
    "may-be-above": "who sets only the policy of a folder or an organization that may lie above a project, and does not surely, may write what is in it "
                    "(iam-import.md gives a direct grant where the state does not say what lies above)",
}
narrow = set()


def wide(choice):
    assert choice in CHOICES
    return choice not in narrow


# ---- the roles, from the whole map -----------------------------------------------------------------------
INVOKE, SET_POLICY, UPDATE = "run.routes.invoke", "run.services.setIamPolicy", "run.services.update"
FN_UPDATE, FN_CALL, FN_INVOKE = "cloudfunctions.functions.update", "cloudfunctions.functions.call", "cloudfunctions.functions.invoke"
PUBLISH, TOPIC_POLICY, CONSUME = "pubsub.topics.publish", "pubsub.topics.setIamPolicy", "pubsub.subscriptions.consume"
# By which somebody else acts as an account; the first group is an `assume` of the action table as well.
ASSUME = {"iam.serviceAccounts." + x for x in ("getAccessToken", "implicitDelegation", "signJwt", "signBlob", "setIamPolicy")} | {"iam.serviceAccountKeys.create"}
OPENID, ACT_AS = "iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.actAs"
ACTS = ASSUME | {OPENID, ACT_AS}
TOPIC_UPDATE, SUB_UPDATE = "pubsub.topics.update", "pubsub.subscriptions.update"
# Who sets the policy of what lies above a channel or an account, by what the grant is on: the permission for a folder counts on a
# folder or an organization alone, that for an organization on that alone.
ABOVE = {"google_project": {"resourcemanager.projects.setIamPolicy"}}
ABOVE["google_folder"] = ABOVE["google_project"] | {"resourcemanager.folders.setIamPolicy"}
ABOVE["google_organization"] = ABOVE["google_folder"] | {"resourcemanager.organizations.setIamPolicy"}
MATTERS = ABOVE["google_organization"] | {TOPIC_UPDATE, SUB_UPDATE} | {INVOKE, SET_POLICY, UPDATE, FN_UPDATE, FN_CALL, FN_INVOKE, PUBLISH, TOPIC_POLICY, CONSUME} | ACTS
EVERYTHING = frozenset(MATTERS)


def role_map():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "permissions", "templates", "data", "gcp-predefined-roles.tsv")
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line[0] != "#":
                cells = line.rstrip("\n").split("\t")
                out[cells[0]] = frozenset(MATTERS.intersection(cells[4].split()))
    return out


ROLES = role_map()

# ---- words of the provider -------------------------------------------------------------------------------
RUN, FN, TOPIC, SUB = "google_cloud_run_v2_service", "google_cloudfunctions2_function", "google_pubsub_topic", "google_pubsub_subscription"
VM, JOB, SA, KEY = "google_compute_instance", "google_cloud_run_v2_job", "google_service_account", "google_service_account_key"
NEG, TRIGGER, MAPPING = "google_compute_region_network_endpoint_group", "google_eventarc_trigger", "google_cloud_run_domain_mapping"
ENTITLEMENT = "google_privileged_access_manager_entitlement"
BACKENDS = ("google_compute_backend_service", "google_compute_region_backend_service")
RULES = ("google_compute_global_forwarding_rule", "google_compute_forwarding_rule")
ONLY = {"INGRESS_TRAFFIC_INTERNAL_ONLY", "ALLOW_INTERNAL_ONLY"}
BALANCED = {"INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "ALLOW_INTERNAL_AND_GCLB"}
# The types of a grant, by what it is on, and the attribute that names that.
ON = {RUN: "name", "google_cloud_run_service": "service", FN: "cloud_function", TOPIC: "topic", SUB: "subscription",
      SA: "service_account_id", "google_project": "project", "google_folder": "folder", "google_organization": "org_id"}
GRANT = re.compile(r"(\w+)_iam_(member|binding|policy)")
# What names a service, a topic or an account without calling it.
INERT = re.compile(r"google_iam_|google_\w+_iam_|google_service_account$|google_service_account_key$|google_monitoring_dashboard$|"
                   r"google_cloud_run_domain_mapping$|google_compute_(\w+_)?network_endpoint_group$|google_clouddeploy_|"
                   r"google_network_management_connectivity_test$|local_|google_pubsub_subscription$|google_eventarc_trigger$")
DEFAULT = re.compile(r"(\d+)-compute@developer\.gserviceaccount\.com")
MANAGED = re.compile(r"service-\d+@[\w.-]+\.iam\.gserviceaccount\.com|.+@gcp-sa-[\w-]+\.iam\.gserviceaccount\.com|"
                     r".+@(cloudservices|system|cloudbuild)\.gserviceaccount\.com")
PINNED, LATEST = "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
MESSAGE = "google.cloud.pubsub.topic.v1.messagePublished"


def first(x):
    """The one block of a list, {} where there is none."""
    return x[0] if isinstance(x, list) and x and isinstance(x[0], dict) else {}


def texts(x):
    """Every text of the attributes, and what one in Base64 holds."""
    if isinstance(x, str):
        yield x
        if len(x) >= 16 and re.fullmatch(r"[A-Za-z0-9+/\s]+={0,2}\s*", x):
            inside = decoded(x)
            if inside is not None:
                yield inside
    elif isinstance(x, (list, dict)):
        for y in x.values() if isinstance(x, dict) else x:
            yield from texts(y)


def decoded(text):
    try:
        return base64.b64decode(re.sub(r"\s", "", text), validate=True).decode("utf-8")
    except ValueError:  # which UnicodeDecodeError and binascii.Error are
        return None


def blocks(x, key):
    """Every value under a key, at any depth."""
    if isinstance(x, dict):
        for k, v in x.items():
            if k == key:
                yield v
            yield from blocks(v, key)
    elif isinstance(x, list):
        for y in x:
            yield from blocks(y, key)


def holds(text, name):
    """`.../services/api` is neither in `.../services/api-2` nor in `.../services/api2`."""
    return re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", text) is not None


def holds_host(text, host):
    """A host, with a tag before it or without. Choice: a host has no case."""
    return re.search(r"(?<![\w.-])(?:[a-z0-9-]+---)?" + re.escape(host) + r"(?![\w-]|\.\w)", text, re.I) is not None


def holds_email(text, email):
    return re.search(r"(?<![\w.+-])" + re.escape(email) + r"(?![\w-]|\.\w)", text, re.I) is not None


def host_path(url):
    m = re.fullmatch(r"(?:https?://)?([^/:?#\s]+)(?::\d+)?([/?#].*)?", url.strip(), re.I)
    return (m[1].lower(), m[2] or "") if m else None


class Service:
    """A Cloud Run service, or a function with the service below it. `run_names`: what that service may be called."""

    def __init__(self, r):
        v = self.values = r["values"]
        self.address, self.kind, self.fn = r["address"], r["type"], r["type"] == FN
        self.name, self.project, self.region = v["name"], v.get("project"), v.get("location")
        config = first(v.get("service_config")) if self.fn else {}
        self.ingress = config.get("ingress_settings") if self.fn else v.get("ingress")
        self.reach = "only" if self.ingress in ONLY else "balanced" if self.ingress in BALANCED else "all"
        self.disabled = not self.fn and v.get("invoker_iam_disabled") is True
        self.run_names, self.known_name = [self.name], True
        if self.fn:
            below = config.get("service")
            if below:
                self.run_names = [below.split("/")[-1]]
            else:
                self.run_names = list(dict.fromkeys([self.name.replace("_", "-").lower(), self.name]))
                self.known_name = len(self.run_names) == 1
        given = [config.get("uri"), config.get("gcf_uri")] if self.fn else [v.get("uri"), *(v.get("urls") or [])]
        found = [host_path(u) for u in given if u]
        self.hosts = {h for h, _ in found if h.endswith(".run.app")}
        self.url = host_path(v["url"]) if self.fn and v.get("url") else None
        hashed = any(h.endswith(".a.run.app") for h in self.hosts)
        # The deterministic address follows from the names; so the state gives the addresses in full with the other one.
        self.complete = hashed or not self.fn and bool(v.get("uri") and v.get("urls"))
        self.senders, self.all, self.unread, self.why = set(), False, False, []
        self.is_service, self.open, self.what = True, False, "service"


class Topic:
    def __init__(self, r):
        self.values, self.address, self.kind = r["values"], r["address"], TOPIC
        self.name, self.project = r["values"]["name"], r["values"].get("project")
        self.senders, self.all, self.unread, self.why, self.to = set(), False, False, [], set()
        self.is_service, self.fn, self.what = False, False, "topic"


class Grant:
    """One member of one grant. `role` or `member` is None where the state does not say it, `on` where it does not say on what."""

    def __init__(self, r, kind, role, member, condition=False, assumed=False):
        self.address, self.kind, self.values = r["address"], kind, r["values"]
        self.role, self.member, self.condition, self.assumed = role, member, condition, assumed
        self.on = self.values.get(ON[kind])


class Reading:
    def __init__(self, resources):
        self.hits = collections.Counter()
        self.resources = resources
        self.by = collections.defaultdict(list)
        for r in resources:
            self.by[r["type"]].append(r)
        self.numbers, self.places, self.folders = {}, {}, {}
        for r in self.by["google_project"]:
            v = r["values"]
            self.places[v["project_id"]] = v
            if v.get("number"):
                self.numbers[v["project_id"]] = v["number"]
        for r in self.by["google_folder"]:
            self.folders["folders/" + str(r["values"]["folder_id"]).split("/")[-1]] = r["values"].get("parent")
        self.projects = {r["values"]["project"] for r in resources if isinstance(r["values"].get("project"), str)} | set(self.places)
        self.projects = {p for p in self.projects if not p.isdigit()}
        self.services = [Service(r) for r in self.by[RUN] + self.by[FN]]
        self.topics = [Topic(r) for r in self.by[TOPIC]]
        self.channels = self.services + self.topics
        self.at = {c.address: c for c in self.channels}
        self.custom = {}
        for r in self.by["google_project_iam_custom_role"] + self.by["google_organization_iam_custom_role"]:
            v = r["values"]
            place = f"organizations/{v['org_id']}" if "org_id" in v else f"projects/{v['project']}"
            self.custom[f"{place}/roles/{v['role_id']}"] = v.get("permissions")
        self.parts, self.given = {}, collections.defaultdict(set)
        self.read_parts()
        self.said = [g for r in resources for g in self.read_grant(r)]
        self.grants = self.said + self.default_grants()
        self.by_account_calls = {e for e, _ in self.callers_by_account()}
        self.acting_cache, self.where_cache, self.makers = {}, {}, {}
        self.deeds = collections.defaultdict(dict)  # (member, channel) -> {deed: whether it is proven}
        self.deed_why = collections.defaultdict(set)
        self.setters = collections.defaultdict(set)  # who sets the policy of what lies above a channel -> the channels
        self.entitlements = [self.entitlement(r) for r in self.by[ENTITLEMENT]]
        for s in self.services:
            s.open = self.is_open(s)
        for c in self.channels:
            for g in self.grants:
                self.apply(c, g)
            if c.is_service and c.open:
                self.opened(c)
            self.tokens(c)
            self.elevations(c)
        self.subscriptions()
        self.triggers()
        self.mentions()
        self.documents()
        self.balancers()
        for t in self.topics:
            if t.values.get("ingestion_data_source_settings"):
                self.tell(t, UNREAD, why="its own ingestion settings", row="topic: ingestion settings")

    # ---- bookkeeping
    def hit(self, row):
        self.hits[row] += 1

    def tell(self, c, how, who=None, why="", row=None):
        if row:
            self.hit(row)
        if how == OPEN:
            c.all = True
        elif how == UNREAD:
            c.unread = True
        else:
            c.senders.add(who)
        c.why.append(f"{how}{' ' + who if who else ''}: {why}")

    # ---- projects, folders, organizations
    def project(self, text, p):
        """Whether a text names the project: "sure", "maybe" or None."""
        if text is None or p is None:
            return "maybe"
        text = str(text).removeprefix("projects/")
        if text == p:
            return "sure"
        if text.isdigit():
            if p in self.numbers:
                return "sure" if self.numbers[p] == text else None
            return None if text in self.numbers.values() else "maybe"
        return None

    def above(self, place):
        """What lies above a folder: (its folders and organizations, whether the state shows them all)."""
        out = []
        while place in self.folders:
            place = self.folders[place]
            if place is None:
                return out, False
            out.append(place)
        return out, bool(place) and place.startswith("organizations/")

    def under(self, place, p):
        """Whether a folder or an organization lies above a project."""
        v = self.places.get(p)
        if v is None:
            return "maybe"
        org, folder = v.get("org_id"), v.get("folder_id")
        if org:
            return "sure" if place == f"organizations/{org}" else None
        if not folder:
            return None  # the provider writes both nulls for a project without a parent
        folder = "folders/" + str(folder).split("/")[-1]
        chain, whole = self.above(folder)
        if place in [folder, *chain]:
            return "sure"
        last = ([folder] + chain)[-1]
        if whole or last in self.above(place)[0]:
            return None
        return "maybe"

    def sets_above(self, kind, perms, p):
        """Whether a grant that covers a project, with these permissions, sets the policy of the project or of what it lies in."""
        held = perms & ABOVE.get(kind, set())
        if held == {"resourcemanager.folders.setIamPolicy"} and kind == "google_organization":
            return p not in self.places or bool(self.places[p].get("folder_id"))  # a project right below it lies in no folder
        return bool(held)

    def sets_surely(self, g, p):
        """The same for `cannot`, with the choice."""
        if "resourcemanager.projects.setIamPolicy" in self.permissions(g.role)[0] or wide("may-be-above"):
            return True
        return self.under(("folders/" if g.kind == "google_folder" else "organizations/") + str(g.on).split("/")[-1], p) == "sure"

    # ---- who runs as what
    def default(self, p):
        """The default account of a project, by its email where the state gives the number."""
        return f"{self.numbers[p]}-compute@developer.gserviceaccount.com" if p in self.numbers else f"default:{p}"

    def same(self, a, b):
        """Whether two accounts are one. A default account whose project the state does not number may be each of them."""
        if a == b:
            return True
        for x, y in ((a, b), (b, a)):
            m = DEFAULT.fullmatch(y)
            if x.startswith("default:") and m and m[1] not in self.numbers.values():
                return True
        return False

    def read_parts(self):
        for r in self.resources:
            v, kind, account = r["values"], r["type"], None
            if kind == VM:
                block = first(v.get("service_account"))
                account = (block.get("email") or self.default(v["project"])) if block else None
            elif kind == RUN:
                account = first(v.get("template")).get("service_account") or self.default(v["project"])
            elif kind == FN:
                account = first(v.get("service_config")).get("service_account_email") or self.default(v["project"])
            elif kind == JOB:
                account = first(first(v.get("template")).get("template")).get("service_account") or self.default(v["project"])
            else:
                continue
            self.parts[r["address"]] = account
            for k in self.by[KEY]:
                key = k["values"].get("private_key")
                if key and any(key in t for t in texts(v)):
                    email = self.account_of(k["values"].get("service_account_id"))
                    if email:
                        self.hit("who: a part that is given a key")
                        self.given[r["address"]].add(email)

    def account_of(self, text):
        """The email that `service_account_id` names; a short name too. None where it is null."""
        if text is None:
            return None
        text = text.split("/")[-1]
        for r in self.by[SA]:
            v = r["values"]
            if text in (v["email"], v["account_id"], v.get("unique_id")):
                return v["email"]
        return text

    def takers(self, email):
        return {p for p, a in self.parts.items() if a and self.same(a, email)} | {p for p, es in self.given.items() if email in es}

    def callers_by_account(self):
        """The accounts by which a push subscription or a trigger of the state calls."""
        for r in self.by[SUB]:
            e = first(first(r["values"].get("push_config")).get("oidc_token")).get("service_account_email")
            if e:
                yield e, "who: an account of a push subscription"
        for r in self.by[FN]:
            e = first(r["values"].get("event_trigger")).get("service_account_email")
            if e:
                yield e, "who: an account of an event trigger"
        for r in self.by[TRIGGER]:
            if r["values"].get("service_account"):
                yield r["values"]["service_account"].split("/")[-1], "who: an account of an Eventarc trigger"

    # ---- the grants
    def read_grant(self, r):
        m = GRANT.fullmatch(r["type"])
        if not m or m[1] not in ON or r.get("mode") == "data":
            return
        v, kind = r["values"], m[1]
        if m[2] == "member":
            yield Grant(r, kind, v.get("role"), v.get("member"), bool(v.get("condition")))
        elif m[2] == "binding":
            for member in v["members"] if v.get("members") is not None else [None]:
                yield Grant(r, kind, v.get("role"), member, bool(v.get("condition")))
        else:
            try:
                policy = json.loads(v.get("policy_data"))
                for b in policy.get("bindings") or []:
                    for member in b.get("members") or []:
                        yield Grant(r, kind, b.get("role"), member, bool(b.get("condition")))
            except (TypeError, ValueError, AttributeError):
                self.hit("grant: a policy that is null or no JSON")
                yield Grant(r, kind, None, None)

    def default_grants(self):
        """The Editor that the import assumes for each Compute Engine default account."""
        out = []
        for p in sorted(self.projects):
            email, kept = self.default(p), False
            # Choice: compute-roles.md writes this account where something runs as it, where a grant names it and where one gives a
            # right on every account of the project. Else no state shows it, and `noUnseenCallers` is the word.
            if not self.takers(email) and not any(g.member and g.member.startswith("serviceAccount:") and self.same(email, g.member[15:]) or g.kind != SA and
                                                  (self.permissions(g.role)[0] & ACTS or self.sets_above(g.kind, self.permissions(g.role)[0], p)) and self.on_account(g, email) for g in self.said):
                self.hit("default account: nothing of the state shows it")
                continue
            for r in self.by["google_project_iam_binding"]:
                v = r["values"]
                if v.get("role") == "roles/editor" and self.project(v.get("project"), p) == "sure" and v.get("members") and not v.get("condition") \
                        and None not in v["members"] and not any(m.startswith("serviceAccount:") and self.same(email, m[15:]) for m in v["members"]):
                    kept = True
            for r in self.by["google_project_iam_policy"]:
                v = r["values"]
                try:
                    bindings = json.loads(v.get("policy_data")).get("bindings") or []
                except (TypeError, ValueError, AttributeError):
                    continue
                if self.project(v.get("project"), p) == "sure" and not any(
                        b.get("role") == "roles/editor" and any(m.startswith("serviceAccount:") and self.same(email, m[15:]) for m in b.get("members") or [])
                        for b in bindings):
                    kept = True
            if kept:
                self.hit("default account: an authoritative binding leaves it out")
                continue
            r = {"address": f"the default grant of {p}", "values": {"project": p}}
            out.append(Grant(r, "google_project", "roles/editor", "serviceAccount:" + email, assumed=True))
        return out

    def permissions(self, role):
        """(the permissions, whether the state or the map says them)"""
        if role is None:
            return EVERYTHING, False
        if role.startswith("roles/"):
            if role in ROLES:
                return ROLES[role], True
            self.hit("role: predefined, and not in the map")
            return EVERYTHING, False
        held = self.custom.get(role)
        if held is None or None in held:
            self.hit("role: custom, and its content is not known")
            return EVERYTHING, False
        return frozenset(MATTERS.intersection(held)), True

    def where(self, g, c):
        """Whether a grant is on a channel, or on what it lies in: "sure", "maybe", "unsaid" where the grant does not say on what,
        or None."""
        key = (id(g), c.address)
        if key not in self.where_cache:
            self.where_cache[key] = self._where(g, c)
        return self.where_cache[key]

    def _where(self, g, c):
        kind, on, v = g.kind, g.on, g.values
        if kind == "google_project":
            return "unsaid" if on is None else self.project(on, c.project)
        if kind in ("google_folder", "google_organization"):
            if on is None:
                return "unsaid"
            place = ("folders/" if kind == "google_folder" else "organizations/") + str(on).split("/")[-1]
            return self.under(place, c.project)
        if kind == SUB:  # of a topic: by the subscriptions that deliver it
            found = {self.on_subscription(g, r) for r in ([] if c.is_service else self.by[SUB]) if self.delivers(r, c)}
            return next((w for w in ("sure", "maybe", "unsaid") if w in found), None)
        if kind == SA:
            return None
        if kind == TOPIC:
            if c.is_service:
                return None
            if on is None:
                return "unsaid" if self.project(v.get("project"), c.project) else None
            return self.topic_named(on, v.get("project"), c)
        if not c.is_service or kind == FN and not c.fn:
            return None
        region, project = v.get("location"), v.get("project")
        if on is None:
            return "unsaid" if region in (None, c.region) and self.project(project, c.project) else None
        m = re.fullmatch(r"projects/([^/]+)/locations/([^/]+)/(?:services|functions)/([^/]+)", on)
        project, region, name = (m[1], m[2], m[3]) if m else (project, region, on)
        if name not in ([c.name] if kind == FN else c.run_names) or region not in (None, c.region):
            return None
        there = self.project(project, c.project)
        return "maybe" if there and (region is None or kind != FN and not c.known_name) else there

    def on_subscription(self, g, r):
        v, on = r["values"], g.on
        if on is None:
            return "unsaid" if self.project(g.values.get("project"), v.get("project")) else None
        m = re.fullmatch(r"projects/([^/]+)/subscriptions/([^/]+)", on)
        project, name = (m[1], m[2]) if m else (g.values.get("project"), on)
        return self.project(project, v.get("project")) if name == v["name"] else None

    def topic_named(self, text, project, c):
        m = re.fullmatch(r"projects/([^/]+)/topics/([^/]+)", text)
        project, name = (m[1], m[2]) if m else (project, text)
        return self.project(project, c.project) if name == c.name else None

    def rows(self, c, g):
        """(the deeds that a grant gives on a channel, those of them that are never proven, whether it makes a sender, whether it holds
        only the permission without a row)."""
        perms, _ = self.permissions(g.role)
        marked = set()
        if g.kind == SUB:
            deeds = marked = {"write"} if SUB_UPDATE in perms else set()
            return deeds, marked, bool(deeds), False
        above = self.sets_above(g.kind, perms, c.project)
        if not c.is_service:
            deeds = {d for d, p in (("write", PUBLISH), ("grant", TOPIC_POLICY)) if p in perms}
            if "write" not in deeds and (TOPIC_UPDATE in perms or SUB_UPDATE in perms and g.kind != TOPIC and self.updates_subscription(c, g)):
                deeds, marked = deeds | {"write"}, {"write"}
            return deeds, marked, bool(deeds) or above, False
        deeds = {"write"} if INVOKE in perms else set()
        if g.kind != FN or wide("function-iam"):
            if SET_POLICY in perms:
                deeds.add("grant")
            if c.reach != "all" and c.open and (UPDATE in perms or c.fn and FN_UPDATE in perms and g.kind not in (RUN, "google_cloud_run_service")):
                deeds.add("grant")
        return deeds, marked, bool(deeds) or above, c.fn and not deeds and not above and FN_CALL in perms and g.kind not in (RUN, "google_cloud_run_service")

    def delivers(self, r, t):
        """Whether a subscription is surely of a topic of the state."""
        of = self.topic(r["values"].get("topic"), r["values"].get("project"))
        return isinstance(of, list) and t in of

    def updates_subscription(self, c, g):
        """Whether a grant on a project, a folder or an organization is on some subscription of a topic, by the project of that."""
        for r in self.by[SUB]:
            v = r["values"]
            if self.delivers(r, c):
                place = str(g.on).split("/")[-1]
                if g.on is None or (self.project(g.on, v.get("project")) if g.kind == "google_project" else
                                    self.under(("folders/" if g.kind == "google_folder" else "organizations/") + place, v.get("project"))):
                    return True
        return False

    def is_open(self, s):
        if s.disabled:
            self.hit("open: invoker_iam_disabled")
            return True
        for g in self.grants:
            if g.member in ("allUsers", "allAuthenticatedUsers") and g.role is not None and g.kind != FN and self.where(g, s) in ("sure", "maybe") \
                    and self.rows(s, g)[2]:
                self.hit("open: a grant to " + g.member)
                return True
        if any(g.member in ("allUsers", "allAuthenticatedUsers") for g, _ in self.token_makers(s)):
            self.hit("open: anyone makes an ID token of who may call")
            return True
        return False

    def opened(self, s):
        word = "null" if s.ingress is None else s.ingress
        if s.reach == "all":
            self.tell(s, OPEN, why=f"open to anyone, ingress {word}", row="ingress: open, " + ("all" if word in ("INGRESS_TRAFFIC_ALL", "ALLOW_ALL") else
                                                                                             "null" if word == "null" else "another word"))
        else:
            self.tell(s, UNREAD, why=f"open to anyone, and {word} lets in the networks of the project", row=f"ingress: open, {s.reach}")

    def apply(self, c, g):
        where = self.where(g, c)
        if where is None:
            return
        deeds, marked, sends, call = self.rows(c, g)
        what = c.what
        if not sends and not call:
            if c.fn and g.kind == FN and g.role and FN_INVOKE in self.permissions(g.role)[0]:
                self.hit("row: cloudfunctions.functions.invoke alone")
            return
        if g.role is None or g.member is None or where == "unsaid":
            missing = "role" if g.role is None and g.member else "member" if g.member is None and g.role else "policy" if g.role is None else "target"
            if g.kind == "google_project" and where == "unsaid":
                missing = "project"
            return self.tell(c, UNREAD, why=f"{g.address} does not say its {missing}", row=f"{what}: a grant that does not say its {missing}")
        member = g.member
        if self.sets_above(g.kind, self.permissions(g.role)[0], c.project):
            self.hit("row: who sets the policy of " + {"google_project": "the project", "google_folder": "a folder", "google_organization": "the organization"}[g.kind])
            if self.sets_surely(g, c.project):
                self.setters[member].add(c.address)
        if "write" in marked:
            self.hit("row: " + (TOPIC_UPDATE if g.kind != SUB and TOPIC_UPDATE in self.permissions(g.role)[0] else SUB_UPDATE + (" on the subscription" if g.kind == SUB else " on what it lies in")))
        for p, d in ((INVOKE, "write"), (SET_POLICY, "grant"), (PUBLISH, "write"), (TOPIC_POLICY, "grant")):
            if p in self.permissions(g.role)[0] and d in deeds and (p.startswith("pubsub")) != c.is_service:
                self.hit(f"row: {p}")
        if c.is_service and "grant" in deeds and SET_POLICY not in self.permissions(g.role)[0]:
            self.hit("row: an update that opens the ingress")
        if not g.assumed:
            on = {RUN: "v2", "google_cloud_run_service": "v1"}.get(g.kind, g.kind.removeprefix("google_")) + (" of a function" if c.fn and g.kind in (RUN, "google_cloud_run_service") else "")
            self.hit(f"{what}: a grant on {on}" + ("" if where == "sure" else ", perhaps"))
            if g.condition:
                self.hit("grant: a condition is not read")
        proven = where == "sure" and self.permissions(g.role)[1] and not g.condition and g.kind != FN and not g.assumed
        if c.is_service and c.reach != "all":
            proven = False
        if marked:
            proven = False
        if member in ("allUsers", "allAuthenticatedUsers"):
            if g.kind == FN:
                return self.tell(c, UNREAD, why=f"{g.address} lets {member} in on the function itself", row="function: anyone on the function itself")
            if not c.is_service:
                self.record("allUsers", c, deeds, proven, g.address)
                return self.tell(c, OPEN, why=g.address, row="topic: anyone")
            if call:
                return self.tell(c, UNREAD, why=f"{g.address} gives {FN_CALL}", row="row: cloudfunctions.functions.call alone")
            self.record("allUsers", c, deeds, proven, g.address)
            return  # by the ingress, in `opened`
        if member.startswith("deleted:"):
            return self.hit("who: deleted")
        if call:
            return self.tell(c, UNREAD, why=f"{g.address} gives {member} {FN_CALL}", row="row: cloudfunctions.functions.call alone")
        self.record(member, c, deeds, proven, g.address)
        self.caller(c, member, g)

    def token_makers(self, s):
        """[(a grant that lets somebody make an ID token of an account, the account)] for the accounts that may call a service. Choice: of
        those that call by run.routes.invoke, and not of who only makes such a token himself: that takes an access token."""
        if s.address not in self.makers:
            callers_of = {g.member[15:] for g in self.grants if g.member and g.member.startswith("serviceAccount:") and g.role is not None and self.where(g, s) in ("sure", "maybe")
                          and INVOKE in self.permissions(g.role)[0]}
            self.makers[s.address] = [(g, e) for g in self.said if g.role is not None and g.member and g.on is not None and OPENID in self.permissions(g.role)[0]
                                      for e in sorted(callers_of) if self.on_account(g, e) and g.member != "serviceAccount:" + e and not g.member.startswith("deleted:")]
        return self.makers[s.address]

    def tokens(self, c):
        if not c.is_service:
            return
        for g, e in self.token_makers(c):
            self.hit("row: an ID token of an account that may call")
            anyone = g.member in ("allUsers", "allAuthenticatedUsers")
            self.record("allUsers" if anyone else g.member, c, {"write"}, False, f"{g.address}, an ID token of {e}")
            if not anyone:
                self.caller(c, g.member, g, f", by an ID token of {e}")

    # ---- Privileged Access Manager
    def entitlement(self, r):
        """(its address, its parent, its permissions); None for the last two where it does not say them."""
        v = r["values"]
        roles = [first(b).get("role") if isinstance(b, list) else b.get("role") for a in v.get("privileged_access") or [] for x in (a or {}).get("gcp_iam_access") or [] for b in (x or {}).get("role_bindings") or []]
        if not roles or None in roles:
            return r["address"], None, None
        return r["address"], v.get("parent"), frozenset().union(*(self.permissions(x)[0] for x in roles))

    @staticmethod
    def kind_of(parent):
        return {"folders": "google_folder", "organizations": "google_organization"}.get(parent.split("/")[0], "google_project")

    def covers(self, parent, p):
        return self.under(parent, p) if parent.startswith(("folders/", "organizations/")) else self.project(parent, p)

    def elevations(self, c):
        for address, parent, perms in self.entitlements:
            if parent is None:
                # One whose roles are known, and give nothing that calls, says nothing wherever it is.
                if perms is None or perms & (MATTERS - {CONSUME}):
                    self.tell(c, UNREAD, why=f"{address} does not say its roles or its parent", row="entitlement: does not say its roles or its parent")
                continue
            kind = self.kind_of(parent)
            row = {PUBLISH, TOPIC_POLICY, TOPIC_UPDATE}
            if c.is_service:
                row = {INVOKE, SET_POLICY} | ({FN_CALL} if c.fn else set())
                if c.open and c.reach != "all":
                    row |= {UPDATE, FN_UPDATE} if c.fn else {UPDATE}
            gives = (perms & row or self.sets_above(kind, perms, c.project)) and self.covers(parent, c.project)
            if not c.is_service and SUB_UPDATE in perms:
                gives = gives or any(self.delivers(r, c) and self.covers(parent, r["values"].get("project")) for r in self.by[SUB])
            if gives:
                self.tell(c, UNREAD, why=f"who is eligible for {address}", row="entitlement: on a " + ("function" if c.fn else c.what))

    def record(self, member, c, deeds, proven, why=""):
        held = self.deeds[member, c.address]
        self.deed_why[member, c.address].add(why)
        for d in deeds:
            held[d] = held.get(d, False) or proven

    # ---- who the callers are
    def caller(self, c, member, g, by=""):
        why = f"{g.address} for {member}{by}"
        if member.startswith("serviceAccount:") and "[" not in member:
            email = member[15:]
            parts = self.takers(email)
            if parts:
                for p in sorted(parts):
                    self.tell(c, NAMED, p, why, "who: parts run as the account" + (", by the default grant" if g.assumed else ""))
            elif MANAGED.fullmatch(email) or not email.endswith(".iam.gserviceaccount.com") and email.endswith(".gserviceaccount.com") and not self.of_state(email):
                return self.tell(c, UNREAD, why=why, row="who: an account that Google manages")
            elif self.of_state(email):
                used = [row for e, row in self.callers_by_account() if self.same(e, email)]
                if used:
                    self.hit(used[0])
                elif not g.assumed or wide("idle-default"):
                    self.tell(c, UNREAD, why=why + ", which no part runs as", row="who: an account that no part runs as" + (", by the default grant" if g.assumed else ""))
                else:
                    return
            else:
                self.tell(c, NAMED, member, why, "who: an account of another project")
            for reason, row in self.acting(email):
                self.tell(c, UNREAD, why=f"{email}: {reason}", row=row)
            return
        if re.match(r"(user|group|domain):", member):
            return self.tell(c, NAMED, member, why, "who: a " + member.split(":")[0])
        if re.match(r"principal(Set)?://iam\.googleapis\.com/", member):
            return self.tell(c, NAMED, member, why, "who: a federated identity")
        # Choice: principalSet://cloudresourcemanager.googleapis.com/... and principal://agents... are no identity of a pool.
        self.tell(c, UNREAD, why=why, row="who: another form")

    def of_state(self, email):
        m = re.fullmatch(r"[^@]+@([\w-]+)\.iam\.gserviceaccount\.com", email) or re.fullmatch(r"([\w-]+)@appspot\.gserviceaccount\.com", email)
        return bool(DEFAULT.fullmatch(email)) or email.startswith("default:") or bool(m and m[1] in self.projects)

    def project_of(self, email):
        if email.startswith("default:"):
            return email[8:]
        m = DEFAULT.fullmatch(email)
        if m:
            return next((p for p, n in self.numbers.items() if n == m[1]), None)
        m = re.fullmatch(r"[^@]+@([\w-]+)\.iam\.gserviceaccount\.com", email) or re.fullmatch(r"([\w-]+)@appspot\.gserviceaccount\.com", email)
        return m[1] if m else None

    @staticmethod
    def of_google(email):
        """Whether an account lies in a project of Google's own, on which no grant of the state is."""
        return bool(MANAGED.fullmatch(email) or re.search(r"@(cloudservices|cloudbuild|system)\.gserviceaccount\.com$|^service-\d+@", email))

    def on_account(self, g, email):
        """Whether a grant is on an account, or on what it lies in."""
        if g.kind == SA:
            return True if g.on is None else self.same(self.account_of(g.on), email)
        if self.of_google(email):
            return False
        if g.kind == "google_project":
            return True if g.on is None else self.project(g.on, self.project_of(email)) is not None
        if g.kind in ("google_folder", "google_organization"):
            place = None if g.on is None else ("folders/" if g.kind == "google_folder" else "organizations/") + str(g.on).split("/")[-1]
            return place is None or self.under(place, self.project_of(email)) is not None
        return False

    def acting(self, email):
        """Why somebody else may act as an account: [(reason, row)]."""
        if email in self.acting_cache:
            return self.acting_cache[email]
        out = []
        for g in self.grants:
            if g.assumed or not self.on_account(g, email) or not (self.permissions(g.role)[0] & ACTS or self.sets_above(g.kind, self.permissions(g.role)[0], self.project_of(email))):
                continue
            if not self.permissions(g.role)[0] & ACTS:
                self.hit("acts: who sets the policy of what the account lies in")
            if g.member and (g.member.startswith("deleted:") or g.member == "serviceAccount:" + email):
                self.hit("acts: the account itself, or a deleted member")
                continue
            kind = {SA: "the account", "google_project": "its project", "google_folder": "a folder", "google_organization": "the organization"}[g.kind]
            out.append((f"{g.address} lets {g.member} act as it", "acts: a grant on " + kind + ("" if g.role and g.member and g.on else ", that does not say all")))
        for address, parent, perms in self.entitlements:
            if self.of_google(email):
                continue
            if parent is not None and (perms & ACTS or self.sets_above(self.kind_of(parent), perms, self.project_of(email))) and self.covers(parent, self.project_of(email)):
                out.append((f"who is eligible for {address} may act as it", "entitlement: on an account that may call"))
        for r in self.by[KEY]:
            named = self.account_of(r["values"].get("service_account_id"))
            if named is None or self.same(named, email):
                out.append((f"{r['address']} is a key of it", "acts: a key" + (", that does not say of which account" if named is None else "")))
        if not email.startswith("default:"):
            for r in self.resources:
                # Choice: a data source is not read as a resource that calls, here and in `mentions`.
                if INERT.match(r["type"]) or r.get("mode") == "data" or r["address"] in self.parts and self.same(self.parts[r["address"]] or "", email):
                    continue
                v = r["values"]
                if r["type"] == FN:  # Choice: the trigger of a function calls by the account, as the row of the push subscriptions says
                    v = {k: x for k, x in v.items() if k != "event_trigger"}
                if any(holds_email(t, email) for t in texts(v)):
                    out.append((f"{r['address']} names it", "acts: a resource that holds the email"))
        self.acting_cache[email] = out
        return out

    # ---- addresses
    def named(self, name, region, project, functions=False):
        """The services by a short name: [(service, "sure" or "maybe")]. A None matches each."""
        out = []
        for s in self.services:
            if functions and not s.fn:
                continue
            names = [s.name] if functions else s.run_names
            there = self.project(project, s.project)
            if (name is None or name in names) and region in (None, s.region) and there:
                out.append((s, "maybe" if None in (name, region, project) or not functions and not s.known_name else there))
        return out

    def targets(self, url):
        """The services that an address is of, or may be of."""
        found = host_path(url)
        if found is None:
            return [(s, "maybe") for s in self.services]
        host, path = found
        sure = [s for s in self.services if any(host == h or host.endswith("---" + h) for h in s.hosts)]
        if sure:
            self.hit("address: a host of a service" + (", with a tag" if "---" in host else ""))
            return [(s, "sure") for s in sure]
        if host.endswith(".cloudfunctions.net"):
            sure = [s for s in self.services if s.url and s.url[0] == host and re.match(re.escape(s.url[1]) + r"(?![\w-])", path)]
            if sure:
                self.hit("address: the url of a function")
                return [(s, "sure") for s in sure]
            self.hit("address: another cloudfunctions.net")
            return [(s, "maybe") for s in self.services if s.fn and not s.url]
        if host.endswith(".run.app"):
            m = re.fullmatch(r"(?:[a-z0-9-]+---)?([a-z0-9-]+)-(\d+)\.([a-z0-9-]+)\.run\.app", host)
            if m:
                self.hit("address: by the number of the project")
                return [(s, "sure" if s.known_name else "maybe") for s in self.services if m[1] in s.run_names and m[3] == s.region and self.project(m[2], s.project)]
            self.hit("address: another run.app")
            return [(s, "maybe") for s in self.services if not s.complete]
        for r in self.by[MAPPING]:
            v = r["values"]
            if v["name"].lower() == host:
                self.hit("address: a domain mapping")
                return self.named(first(v.get("spec")).get("route_name"), v.get("location"), v.get("project"))
        self.hit("address: a host that nothing explains")
        return [(s, "maybe") for s in self.services]

    def names_service(self, text, s):
        """How a text names a service, or None."""
        for h in s.hosts:
            if holds_host(text, h):
                return "its host"
        if s.url and holds_host(text, s.url[0]):
            path = re.search(re.escape(s.url[0]) + r"(?::\d+)?" + re.escape(s.url[1]) + r"(?![\w-])", text, re.I)
            if path or wide("shared-host"):
                return "its host"
        for m in re.finditer(r"(?<![\w.-])(?:[a-z0-9-]+---)?([a-z0-9-]+?)-(\d+)\.([a-z0-9-]+)\.run\.app(?![\w-]|\.\w)", text, re.I):
            if m[1].lower() in s.run_names and m[3].lower() == s.region and self.project(m[2], s.project):
                return "its host by the number"
        for m in re.finditer(r"(?<![\w-])projects/([\w-]+)/locations/([\w-]+)/(services|functions)/([\w-]+)", text):
            names = s.run_names if m[3] == "services" else [s.name] if s.fn else []
            if m[4] in names and m[2] == s.region and self.project(m[1], s.project):
                return "its full name"
        for m in re.finditer(r"(?<![\w-])namespaces/([\w-]+)/services/([\w-]+)", text):
            if m[2] in s.run_names and self.project(m[1], s.project):
                return "its name of the API of v1"
        for r in self.by[MAPPING]:
            v = r["values"]
            if holds_host(text, v["name"]) and any(x is s for x, _ in self.named(first(v.get("spec")).get("route_name"), v.get("location"), v.get("project"))):
                return "its mapped domain"
        if wide("text-run.app"):
            for m in re.finditer(r"(?<![\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(run\.app|cloudfunctions\.net)(?![\w-]|\.\w)", text, re.I):
                host = m[0].lower()
                if host.endswith("run.app"):
                    if not s.complete and not re.fullmatch(r"[a-z0-9-]+-\d+\.[a-z0-9-]+\.run\.app", host) and not any(holds_host(host, h) for x in self.services for h in x.hosts):
                        return "a run.app that may be its"
                elif s.fn and not s.url and not any(x.url and x.url[0] == host for x in self.services):
                    return "a cloudfunctions.net that may be its"
        return None

    # ---- subscriptions and triggers
    def topic(self, text, project):
        """The topics of the state that a text names, "outside" where none, None where it says nothing."""
        if text is None:
            return None
        return [t for t in self.topics if self.topic_named(text, project, t)] or "outside"

    def subscriptions(self):
        for r in self.by[SUB]:
            v = r["values"]
            of = self.topic(v.get("topic"), v.get("project"))
            inside = of if isinstance(of, list) else []
            push = first(v.get("push_config"))
            if push:
                url = push.get("push_endpoint")
                audience = first(push.get("oidc_token")).get("audience")
                if audience:
                    there = [] if url is None else [s for s, how in self.targets(url) if how == "sure"]
                    for s in self.services:
                        if s not in there and self.names_service(audience, s):
                            self.tell(s, UNREAD, why=f"the audience of {r['address']} names it, and it pushes elsewhere", row="push: the audience is another service")
                if url is None:
                    self.hit("push: no endpoint")
                for s, how in self.targets(url) if url is not None else [(s, "maybe") for s in self.services]:
                    if inside and how == "sure":
                        self.hit("push: a topic of the state")
                        for t in inside:
                            t.to.add(s.address)
                    else:
                        self.tell(s, UNREAD, why=f"{r['address']} may push to it", row="push: an address that may be of the service" if inside else
                                  "push: a topic that is not in the state" if of else "push: a topic that the state does not say")
            elif not v.get("bigquery_config") and not v.get("cloud_storage_config") and inside:
                self.pull(r, inside)
            if v.get("dead_letter_policy"):
                to = self.topic(first(v["dead_letter_policy"]).get("dead_letter_topic"), v.get("project"))
                for t in self.topics if to is None else [] if to == "outside" else to:
                    if inside and to is not None:
                        self.hit("dead letters: of a topic of the state")
                        for x in inside:
                            x.to.add(t.address)
                    else:  # Choice: a null in the block may be each topic
                        self.tell(t, UNREAD, why=f"the dead letters of {r['address']}", row="dead letters: from a topic outside the state" if to else "dead letters: to a topic that the state does not say")

    def pull(self, r, inside):
        """Who receives is read as S3c does: by a grant on the subscription itself, for what runs as the account."""
        v = r["values"]
        for g in self.grants:
            if g.kind != SUB or g.on is None or g.member is None or not g.member.startswith("serviceAccount:") or CONSUME not in self.permissions(g.role)[0]:
                continue
            if g.on.split("/")[-1] != v["name"] or not self.project(g.on.split("/")[1] if "/" in g.on else g.values.get("project"), v.get("project")):
                continue
            for p, account in self.parts.items():
                if account and self.same(account, g.member[15:]) and not p.startswith(JOB):
                    self.hit("pull: a part that receives")
                    for t in inside:
                        t.to.add(p)

    def triggers(self):
        for s in self.services:
            block = first(s.values.get("event_trigger")) if s.fn else {}
            if block:
                of = self.topic(block.get("pubsub_topic"), s.project)
                if isinstance(of, list):
                    self.hit("event trigger: a topic of the state")
                    for t in of:
                        t.to.add(s.address)
                else:
                    self.tell(s, UNREAD, why="its event trigger", row="event trigger: another")
        for r in self.by[TRIGGER]:
            v = r["values"]
            to, project = first(v.get("destination")), v.get("project")
            run, fn, uri = first(to.get("cloud_run_service")), to.get("cloud_function"), first(to.get("http_endpoint")).get("uri")
            if run:
                found = self.named(run.get("service"), run.get("region"), project)
                if run.get("service") is None:
                    self.hit("eventarc: a service that it does not say")
            elif fn:
                m = re.fullmatch(r"projects/([^/]+)/locations/([^/]+)/functions/([^/]+)", fn)
                found = self.named(m[3], m[2], m[1], True) if m else [(s, "maybe") for s in self.services]
                self.hit("eventarc: a function")
            elif uri:  # Choice: only where the address is of a service, since it leads into a network
                found = [(s, "sure") for s in self.services if self.names_service(uri, s)]
            elif to.get("workflow") or to.get("gke"):
                found = []
            else:
                self.hit("eventarc: no destination")
                found = [(s, "maybe") for s in self.services]
            text = first(first(v.get("transport")).get("pubsub")).get("topic")
            of = self.topic(text, project) if text else None
            message = any(c.get("attribute") == "type" and c.get("value") == MESSAGE for c in v.get("matching_criteria") or [])
            for s, how in found:
                if message and isinstance(of, list) and (how == "sure" or run.get("service")):
                    self.hit("eventarc: a topic of the state")
                    for t in of:
                        t.to.add(s.address)
                else:
                    self.tell(s, UNREAD, why=r["address"], row="eventarc: another source" if how == "sure" else "eventarc: perhaps to the service")

    # ---- what names a service or a topic
    def mentions(self):
        for s in self.services:
            if s.values.get("iap_enabled") is True:
                self.tell(s, UNREAD, why="whom IAP admits", row="iap: on the service")
        for r in self.resources:
            kind, v = r["type"], r["values"]
            if INERT.match(kind) or r.get("mode") == "data":
                if any(self.names_service(t, s) for s in self.services for t in texts(v)) and kind not in (SUB, TRIGGER):
                    self.hit("name: a resource that calls nothing")
                continue
            if kind == FN:
                v = {k: x for k, x in v.items() if k != "event_trigger"}
            if kind in (RUN, FN) and not wide("mention-self"):
                continue
            held = list(texts(v))
            for s in self.services:
                if s.address == r["address"]:
                    continue
                how = next((h for t in held for h in [self.names_service(t, s)] if h), None) or self.short_name(kind, v, s)
                if how:
                    self.tell(s, UNREAD, why=f"{r['address']} holds {how}", row="name: " + how)
            for t in self.topics:
                if t.address == r["address"]:
                    continue
                full = any(m[2] == t.name and self.project(m[1], t.project) for x in held for m in re.finditer(r"(?<![\w-])projects/([\w-]+)/topics/([\w.~+%-]+)", x))
                # Choice: the memo has no list of the attributes that name a topic. Google's are called so.
                short = kind.startswith("google_") and any(x == t.name and self.project(v.get("project"), t.project)
                                                           for k in ("topic", "pubsub_topic", "topic_name") for x in blocks(v, k))
                if full or short:
                    self.tell(t, UNREAD, why=f"{r['address']} names it", row="topic: named " + ("in full" if full else "by its short name"))

    def short_name(self, kind, v, s):
        """A short name where an attribute is known to hold one. A null there may be any service."""
        found = []
        if kind == "google_firebase_hosting_version":
            for run in blocks(v, "run"):
                if first(run):
                    found.append((first(run).get("service_id"), first(run).get("region") or "us-central1", None))
        for block in blocks(v, "monitored_resource"):
            labels = first(block).get("labels")
            if isinstance(labels, dict) and "service_name" in labels:
                found.append((labels["service_name"], labels.get("location"), labels.get("project_id") or v.get("project")))
        if kind == "google_firebase_hosting_version" and s.fn and s.name in blocks(v, "function"):
            self.hit("name: a function of Firebase Hosting")
            return "its short name"
        for name, region, project in found:
            if any(x is s for x, _ in self.named(name, region, project)):
                return "its short name" if name else "a null where a short name stands"
        return None

    def documents(self):
        bad = []
        for r in self.by["google_api_gateway_api_config"]:
            found = [x for k in ("openapi_documents", "grpc_services", "managed_service_configs") for x in blocks(r["values"].get(k), "contents")]
            if any(x is None or decoded(x) is None for x in found):
                bad.append(r)
        for r in self.by["google_endpoints_service"]:
            # Choice: the provider writes null for the one of the two that is not set, so one null says nothing.
            if r["values"].get("openapi_config") is None and r["values"].get("grpc_config") is None:
                bad.append(r)
        for r in bad:
            for s in self.services:
                self.tell(s, UNREAD, why=f"the document of {r['address']} is not read", row="name: a document that is not read")

    # ---- load balancers
    def balancers(self):
        def is_it(text, r):
            v = r["values"]
            cut = lambda x: re.sub(r"^https://[^/]+/compute/(v1|beta)/", "", x)
            return bool(text) and cut(text) in {cut(x) for x in (v.get("id"), v.get("self_link")) if x}

        behind = {}  # the address of an endpoint group -> its services
        unnamed = set()  # the groups that name none: each service that a URL may name is needed, as no other answers for it
        for r in self.by[NEG]:
            v = r["values"]
            behind[r["address"]] = []
            if v.get("network_endpoint_type") not in (None, "SERVERLESS"):
                continue
            other = first(v.get("serverless_deployment"))
            if other:  # Choice: of whatever platform
                for s in self.services:
                    if other.get("resource") in (None, s.name, *s.run_names) and v.get("region") in (None, s.region) and self.project(v.get("project"), s.project):
                        self.tell(s, UNREAD, why=f"{r['address']} may lead to it", row="endpoint group: serverless_deployment" + ("" if other.get("resource") else " without a name"))
            for key, name, functions in (("cloud_run", "service", False), ("cloud_function", "function", True)):
                block = first(v.get(key))
                if not block:
                    continue
                found = [s for s, _ in self.named(block.get(name), v.get("region"), v.get("project"), functions)]
                if block.get(name):
                    self.hit(f"endpoint group: {key}" + (" of a function" if not functions and any(s.fn for s in found) else ""))
                    behind[r["address"]] += found
                else:
                    behind[r["address"]] += found
                    unnamed.add(r["address"])
                    for s in found:
                        self.tell(s, UNREAD, why=f"{r['address']} may lead to it", row="endpoint group: " + ("a url_mask" if block.get("url_mask") else "a name that is null"))
        self.backends = {}  # the address of a backend service -> its services
        self.all_needed = set()  # the backend services with an unnamed group
        self.needs = {}  # the address of a backend service with several services, and no unnamed group -> how many it needs
        self.iap = set()
        for kind in BACKENDS:
            for r in self.by[kind]:
                v = r["values"]
                mine = [n["address"] for b in v.get("backend") or [] for n in self.by[NEG] if is_it(b.get("group"), n)]
                self.backends[r["address"]] = [s for n in mine for s in behind[n]]
                if unnamed & set(mine):
                    self.all_needed.add(r["address"])
                elif len({s.address for s in self.backends[r["address"]]}) > 1:
                    self.needs[r["address"]] = self.needed(r, [n for n in self.by[NEG] if n["address"] in mine], behind, is_it)
                if first(v.get("iap")).get("enabled") is True:
                    self.iap.add(r["address"])
                    # Choice: the scheme of the backend service says which load balancer it is, with a rule in the state or without.
                    for s in self.backends[r["address"]]:
                        if s.reach != "only" or str(v.get("load_balancing_scheme")).startswith("INTERNAL"):
                            self.tell(s, UNREAD, why=f"whom IAP admits on {r['address']}", row="load balancer: IAP on the backend service" + ("" if s.open else ", not open"))
        self.forwards = {}  # (the address of a rule, that of a backend service) -> whether it lets somebody in
        self.inside = {}  # the address of a rule -> whether it is an internal one
        proxies = [r for kind, rs in self.by.items() if re.fullmatch(r"google_compute_(region_)?target_https?_proxy", kind) for r in rs]
        maps = self.by["google_compute_url_map"] + self.by["google_compute_region_url_map"]
        for kind in RULES:
            for rule in self.by[kind]:
                v = rule["values"]
                internal = str(v.get("load_balancing_scheme")).startswith("INTERNAL")
                self.inside[rule["address"]] = internal
                urls = {u for p in proxies if is_it(v.get("target"), p) for m in maps if is_it(p["values"].get("url_map"), m)
                        for u in [m["values"].get("default_service"), *blocks(m["values"].get("path_matcher"), "default_service"), *blocks(m["values"].get("path_matcher"), "service")] if u}
                for bkind in BACKENDS:
                    for b in self.by[bkind]:
                        if self.backends[b["address"]] and any(is_it(u, b) for u in urls):
                            lets = False
                            for s in self.backends[b["address"]]:
                                enters = s.reach != "only" or internal
                                if s.open and enters and b["address"] not in self.iap:
                                    lets = True
                                self.hit("load balancer: " + ("a service that is not open" if not s.open else "an ingress that keeps it out" if not enters else
                                                              "IAP" if b["address"] in self.iap else "it lets somebody in"))
                            self.forwards[rule["address"], b["address"]] = lets

    def needed(self, backend, negs, behind, is_it):
        """How many of the services behind the backend service have to work: all but those whose region the load balancer surely leaves."""
        v, services = backend["values"], {s.address: s for g in negs for s in behind[g["address"]]}
        n = len(services)

        def decide(why, needs=n):
            self.hit("failover: " + why)
            return needs

        # Whether the load balancer can leave a region at all.
        if backend["type"] != BACKENDS[0]:
            return decide("the backend service is of one region")
        if v.get("load_balancing_scheme") not in ("EXTERNAL_MANAGED", "INTERNAL_MANAGED"):
            return decide("the backend service is of a classic load balancer")
        proxies = [r for kind, rs in self.by.items() if re.fullmatch(r"google_compute_target_https?_proxy", kind) for r in rs]
        for rule in self.by[RULES[0]]:
            if (rule["values"].get("load_balancing_scheme") or "EXTERNAL") == "EXTERNAL" and any(
                    is_it(u, backend) for x in proxies if is_it(rule["values"].get("target"), x) for m in self.by["google_compute_url_map"] if is_it(x["values"].get("url_map"), m) for u in texts(m["values"])):
                return decide("a classic rule leads to it")
        if first(v.get("iap")).get("enabled") is True:
            return decide("IAP is on it")
        # Choice: a group without a region or a project may lead to several services, and leads to one: none stands in for another.
        if any(len({s.address for s in behind[g["address"]]}) > 1 for g in negs):
            return decide("a group that may lead to several services")

        silent = self.silent(v, negs, behind, services.values(), is_it)
        if not silent:
            return decide("by service health", 1)
        self.hit("failover: no service health, " + silent)

        outlier = first(v.get("outlier_detection"))
        if not outlier:
            return decide("no outlier detection")
        chances = [outlier.get("enforcing_consecutive_errors"), outlier.get("enforcing_consecutive_gateway_failure")]
        if chances != [None, None] and not any(x and x > 0 for x in chances):
            return decide("outlier detection that enforces nothing")
        share = outlier.get("max_ejection_percent")
        if share is None:
            return decide("outlier detection that does not say its share")
        leaves = min(n * share // 100, n - 1)
        return decide("outlier detection whose share covers " + ("no region" if not leaves else "all but one" if leaves == n - 1 else "some of the regions"), n - leaves)

    def silent(self, v, negs, behind, services, is_it):
        """Why Cloud Run service health does not tell of each region that fails, "" where it does."""
        for what, keys in (("a tag", ("tag", "version")), ("a mask", ("url_mask",))):
            if any(first(g["values"].get(key)).get(x) for g in negs for key in ("cloud_run", "cloud_function", "serverless_deployment") for x in keys):
                return what
        # Choice: a service that the state does not show has no probe that it shows.
        if any(not behind[g["address"]] for g in negs) or not all(any(is_it(b.get("group"), g) for g in negs) for b in v.get("backend") or []):
            return "a service that the state does not show"
        for s in services:
            if s.fn:
                return "a function"
            template = first(s.values.get("template"))
            boxes = template.get("containers") or []
            asked = boxes if len(boxes) == 1 else [b for b in boxes if b.get("ports")]
            if not asked or not all(b.get("readiness_probe") for b in asked):
                return "no probe" if len(boxes) < 2 else "no probe on the container with ports"
            if not any((first(x.get("scaling")).get("min_instance_count") or 0) >= 1 for x in (s.values, template)):
                return "no instance that always runs"
            # The provider's page: a percent "defaults to zero if unspecified". Choice: a target that names a revision is one of a revision, whatever its type.
            if any((x.get("type") == PINNED or x.get("revision")) and x.get("percent") for x in s.values.get("traffic") or []):
                return "traffic to an older revision"
        return ""

    # ---- verdicts
    def reached(self, taken, wide_open):
        """What an attacker from the Internet gets to when he exploits `taken`, if he gets to that."""
        got, mine, more = set(), set(), True
        networked = {r["address"]: "web" in (r["values"].get("tags") or []) for r in self.by[VM]}
        got |= {a for a, web in networked.items() if web} | {m for c in self.channels for m in c.senders if m not in self.parts}
        while more:
            before = len(got) + len(mine)
            mine |= {p for p in taken if p in got and not isinstance(self.at.get(p), Topic)}
            for c in self.channels:
                if c.all or wide_open and c.unread or c.senders & mine:
                    got.add(c.address)
                    if not c.is_service:
                        got |= c.to
                elif not c.is_service and c.address in got:
                    got |= c.to
            for (rule, b), lets in self.forwards.items():
                if lets and (not self.inside[rule] or any(p in networked for p in mine)):
                    got |= {s.address for s in self.backends[b]}
            more = len(got) + len(mine) > before
        return got

    def verdict(self, target, n):
        def falls(wide_open):
            if target in self.reached((), wide_open):
                return True
            if not n:
                return False
            can = set(self.parts) | {m for c in self.channels for m in c.senders}
            return any(target in self.reached((p,), wide_open) for p in can)
        return "unmet" if falls(False) else "not decided" if falls(True) else "met"

    def writes(self, member):
        """The channels on which a member holds a deed, by itself or as an account that it may act as: {channel: by what}."""
        seen, queue, out = {member}, [(member, "")], {}
        while queue:
            m, by = queue.pop(0)
            for (who, c), deeds in self.deeds.items():
                if deeds and who == m:
                    out.setdefault(c, by)
            for c in self.setters.get(m, ()):
                out.setdefault(c, by or "the policy of its project")
            for g in self.grants:
                if g.member != m or g.role is None or g.on is None:
                    continue
                held = self.permissions(g.role)[0]
                over = {p for p in self.projects if self.sets_above(g.kind, held, p) and self.sets_surely(g, p)}
                if held & ASSUME or over:
                    for e in sorted({w for w, _ in self.deeds if w.startswith("serviceAccount:")} - seen):
                        # A right on an account that the state does not hold is a limit of P51c, and of no concern here.
                        if (held & ASSUME or self.project_of(e[15:]) in over) and self.on_account(g, e[15:]) and any(e[15:] == r["values"]["email"] for r in self.by[SA]):
                            seen.add(e)
                            queue.append((e, by or "assume"))
        return out


# ---- drawing a state -------------------------------------------------------------------------------------
P, Q, OUT = "shop", "data", "partner"
NUMBER = {P: "111111111111", Q: "222222222222", OUT: "333333333333"}
R1, R2, R3 = "asia-northeast1", "us-central1", "us-west1"
API = "https://www.googleapis.com/compute/v1/"
SHORT = {R1: "an", R2: "uc", R3: "uw"}


def res(kind, name, /, mode="managed", **values):
    return {"address": ("data." if mode == "data" else "") + f"{kind}.{name}", "mode": mode, "type": kind, "name": name, "schema_version": 0,
            "provider_name": "registry.terraform.io/hashicorp/google", "sensitive_values": {}, "values": values}


def state(resources, outputs=None):
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"outputs": outputs or {}, "root_module": {"resources": resources}}}


def b64(text):
    return base64.b64encode(text.encode() if isinstance(text, str) else text).decode()


def email(name, project=P):
    return f"{name}@{project}.iam.gserviceaccount.com"


def run_host(name, region=R1, project=P):
    return f"{name}-{'a1b2c3' if project == P else 'd4e5f6'}-{SHORT[region]}.a.run.app"


def service(name, account=email("run"), region=R1, project=P, ingress="INGRESS_TRAFFIC_ALL", env=(), **more):
    base = f"projects/{project}/locations/{region}/services/{name}"
    values = dict(name=name, location=region, project=project, id=base, ingress=ingress, invoker_iam_disabled=None, iap_enabled=None, default_uri_disabled=None,
                  custom_audiences=None, uri="https://" + run_host(name, region, project),
                  urls=[f"https://{name}-{NUMBER[project]}.{region}.run.app", "https://" + run_host(name, region, project)],
                  template=[{"service_account": account, "volumes": [], "vpc_access": [], "containers": [
                      {"image": "gcr.io/x/y:1", "args": None, "command": None, "env": [{"name": k, "value": x, "value_source": []} for k, x in env]}]}])
    return res(RUN, f"{name}_{project}_{region}".replace("-", "_"), **{**values, **more})


def function(name, account=email("run"), region=R1, project=P, ingress="ALLOW_ALL", trigger=None, below=True, env=None, **config):
    run = name.replace("_", "-").lower()
    base = f"projects/{project}/locations/{region}"
    return res(FN, f"{name}_{project}_{region}".replace("-", "_"), name=name, location=region, project=project, id=f"{base}/functions/{name}", environment="GEN_2",
               url=f"https://{region}-{project}.cloudfunctions.net/{name}", event_trigger=[trigger] if trigger else [],
               build_config=[{"environment_variables": {}, "source": [{"repo_source": [], "storage_source": [{"bucket": "src", "object": "f.zip"}]}]}],
               service_config=[{"ingress_settings": ingress, "service": f"{base}/services/{run}" if below else None, "uri": "https://" + run_host(run, region),
                                "service_account_email": account, "environment_variables": env or {}, "secret_environment_variables": [], "secret_volumes": [], **config}])


def topic(name, project=P, **more):
    return res(TOPIC, f"{name}_{project}".replace("-", "_"), **{**dict(name=name, project=project, id=f"projects/{project}/topics/{name}", ingestion_data_source_settings=[],
                                                                      message_transforms=[], kms_key_name=None), **more})


def account(name, project=P):
    e = email(name, project)
    return res(SA, f"{name}_{project}".replace("-", "_"), account_id=name, project=project, email=e, disabled=False, unique_id="10" + str(sum(map(ord, name + project))),
               id=f"projects/{project}/serviceAccounts/{e}", name=f"projects/{project}/serviceAccounts/{e}", member="serviceAccount:" + e)


def project(p=P, number=True, folder=None, org=None):
    return res("google_project", p, project_id=p, name=p, id="projects/" + p, number=NUMBER[p] if number else None, folder_id=folder, org_id=org)


def subscription(name, of, push=None, by=None, audience=None, dead=None, project=P, **more):
    push_config = [] if push is None else [{"push_endpoint": None if push == "null" else push, "attributes": {}, "no_wrapper": [],
                                            "oidc_token": [{"service_account_email": by, "audience": audience}] if by else []}]
    return res(SUB, name, **{**dict(name=name, project=project, id=f"projects/{project}/subscriptions/{name}", topic=of, push_config=push_config, bigquery_config=[],
                                    cloud_storage_config=[], dead_letter_policy=[] if dead is None else [{"dead_letter_topic": None if dead == "null" else dead,
                                                                                                         "max_delivery_attempts": 5}]), **more})


def full_topic(name, project=P):
    return f"projects/{project}/topics/{name}"


def grant(n, on, role, member, form="member", condition=False, **where):
    """A grant of one of the three forms. `on`: the type that it is on. A member of None stands for a null."""
    cond = [{"title": "until", "expression": "true", "description": ""}] if condition else []
    if form == "member":
        what = dict(role=role, member=member, condition=cond)
    elif form == "binding":
        what = dict(role=role, members=member if isinstance(member, list) or member is None else [member], condition=cond)
    else:
        what = dict(policy_data=member if member is None or role == "text" else json.dumps({"bindings": [
            {"role": role, "members": member if isinstance(member, list) else [member], **({"condition": cond[0]} if cond else {})}]}))
    return res(f"{on}_iam_{form}", n, id=n, etag="BwY", **where, **what)


def on_service(r, v1=False):
    v = r["values"]
    if r["type"] == FN:
        name = v["service_config"][0]["service"]
        name = name.split("/")[-1] if name else v["name"].replace("_", "-").lower()
    else:
        name = v["name"]
    return ("google_cloud_run_service" if v1 else RUN), {"service" if v1 else "name": name, "location": v["location"], "project": v["project"]}


def network(project=P):
    s = f"projects/{project}/"
    return [res("google_compute_network", "net", name="net", project=project, id=s + "global/networks/net", self_link=API + s + "global/networks/net", auto_create_subnetworks=False),
            res("google_compute_subnetwork", "sub", name="sub", project=project, region=R1, id=s + f"regions/{R1}/subnetworks/sub", ip_cidr_range="10.0.0.0/24",
                self_link=API + s + f"regions/{R1}/subnetworks/sub", network=API + s + "global/networks/net"),
            res("google_compute_firewall", "web", name="web", project=project, id=s + "global/firewalls/web", self_link=API + s + "global/firewalls/web",
                network=API + s + "global/networks/net", direction="INGRESS", disabled=False, priority=1000, source_ranges=["0.0.0.0/0"], target_tags=["web"], source_tags=None,
                source_service_accounts=None, target_service_accounts=None, allow=[{"protocol": "tcp", "ports": ["443"]}], deny=[], destination_ranges=[])]


def machine(name, account, web, metadata=None):
    s = f"projects/{P}/"
    return res(VM, name, name=name, project=P, zone=R1 + "-a", id=s + f"zones/{R1}-a/instances/{name}", self_link=API + s + f"zones/{R1}-a/instances/{name}",
               tags=["web"] if web else [], metadata=metadata, metadata_startup_script=None,
               network_interface=[{"network": API + s + "global/networks/net", "subnetwork": API + s + f"regions/{R1}/subnetworks/sub", "network_ip": "10.0.0.2",
                                   "access_config": [{"nat_ip": "203.0.113.9"}] if web else []}],
               service_account=[{"email": account, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}] if account else [])


def job(name, account):
    return res(JOB, name, name=name, location=R1, project=P, id=f"projects/{P}/locations/{R1}/jobs/{name}", template=[{"template": [
        {"service_account": account, "volumes": [], "vpc_access": [], "containers": [{"image": "gcr.io/x/y:1", "args": None, "command": None, "env": []}]}]}])


def group(name, region=R1, project=P, kind="SERVERLESS", **block):
    s = f"projects/{project}/regions/{region}/networkEndpointGroups/{name}"
    of = lambda key: [block[key]] if key in block else []
    return res(NEG, name, name=name, project=project, region=region, network_endpoint_type=kind, id=s, self_link=API + s, cloud_run=of("cloud_run"),
               cloud_function=of("cloud_function"), app_engine=of("app_engine"), serverless_deployment=of("serverless_deployment"))


def balancer(name, groups, internal=False, iap=None, by_path=False):
    """A forwarding rule, a proxy, a URL map and a backend service before endpoint groups."""
    scheme = "INTERNAL_MANAGED" if internal else "EXTERNAL_MANAGED"
    place = f"projects/{P}/regions/{R1}/" if internal else f"projects/{P}/global/"
    region = {"region": R1} if internal else {}
    link = lambda what: dict(name=name, project=P, id=place + what + "/" + name, self_link=API + place + what + "/" + name, **region)
    backend, urls = place + "backendServices/" + name, "google_compute_region_url_map" if internal else "google_compute_url_map"
    return [
        res("google_compute_region_backend_service" if internal else "google_compute_backend_service", name, **link("backendServices"), load_balancing_scheme=scheme, protocol="HTTPS",
            backend=[{"group": g["values"]["id"]} for g in groups], health_checks=None, iap=[] if iap is None else [{"enabled": iap, "oauth2_client_id": None, "oauth2_client_secret": None}]),
        res(urls, name, **link("urlMaps"), default_service=API + backend, host_rule=[{"hosts": ["*"], "path_matcher": "p"}] if by_path else [],
            path_matcher=[{"name": "p", "default_service": API + backend, "path_rule": [{"paths": ["/x"], "service": API + backend}], "route_rules": []}] if by_path else []),
        res("google_compute_region_target_https_proxy" if internal else "google_compute_target_https_proxy", name, **link("targetHttpsProxies"), url_map=API + place + "urlMaps/" + name),
        res("google_compute_forwarding_rule" if internal else "google_compute_global_forwarding_rule", name, **link("forwardingRules"), target=API + place + "targetHttpsProxies/" + name,
            load_balancing_scheme=scheme, port_range="443-443", ports=None, backend_service=None, ip_address="10.0.0.9" if internal else "203.0.113.1",
            network=API + f"projects/{P}/global/networks/net" if internal else None, subnetwork=API + f"projects/{P}/regions/{R1}/subnetworks/sub" if internal else None)]


def entitlement(name, roles, parent="projects/" + P):
    """`roles`: None where the state does not say what it grants."""
    return res(ENTITLEMENT, name, entitlement_id=name, location="global", parent=parent, max_request_duration="3600s", eligible_users=[{"principals": ["group:oncall@example.com"]}],
               privileged_access=[] if roles is None else [{"gcp_iam_access": [{"resource": "//cloudresourcemanager.googleapis.com/" + str(parent), "resource_type": "cloudresourcemanager.googleapis.com/Project",
                                                                                "role_bindings": [{"role": x, "condition_expression": None} for x in roles]}]}])


def trigger(name, to, transport=None, kind=MESSAGE, by=None, region=R1):
    return res(TRIGGER, name, name=name, location=region, project=P, id=f"projects/{P}/locations/{region}/triggers/{name}", service_account=by,
               matching_criteria=[{"attribute": "type", "value": kind, "operator": None}], destination=to if isinstance(to, list) else [to],
               transport=[{"pubsub": [{"topic": transport, "subscription": "projects/shop/subscriptions/eventarc-1"}]}])


def destination(**to):
    return {"cloud_run_service": [], "cloud_function": None, "gke": [], "workflow": None, "http_endpoint": [], "network_config": [], **to}


def key(name, of):
    return res(KEY, name, id=f"projects/{P}/serviceAccounts/{of}/keys/{name}", name=f"projects/{P}/serviceAccounts/{of}/keys/{name}", service_account_id=of,
               private_key=b64(json.dumps({"type": "service_account", "client_email": str(of).split("/")[-1], "private_key": "-----BEGIN " + name})))


def without_editor(form="policy"):
    """What leaves the Compute Engine default account out of the Editors of the project."""
    if form == "policy":
        return grant("project", "google_project", "roles/viewer", "user:owner@example.com", "policy", project=P)
    return grant("editors", "google_project", "roles/editor", "deleted:user:gone@example.com?uid=1", "binding", project=P)


class Draw:
    def __init__(self, seed):
        self.rng = rng = random.Random(f"gcp {seed}")
        self.out, self.n, self.outputs, self.of = [], 0, {}, None
        self.accounts, self.services, self.topics, self.quiet = [], [], [], rng.random() < 0.9
        # In half of the states one thing is drawn alone: beside other traces nothing shows whether it is read.
        self.calm = rng.random() < 0.5
        r = rng.random()
        if r < 0.85:
            folder, org = rng.choice([(None, None), (None, None), ("10", None), ("10", None), (None, "900")])
            self.out.append(project(P, rng.random() < 0.85, folder, org))
            if folder and rng.random() < 0.6:
                self.out.append(res("google_folder", "f", folder_id="10", name="folders/10", id="folders/10", parent=rng.choice(["organizations/900", "folders/20", None])))
        if self.quiet:
            self.out.append(without_editor(rng.choice(["policy", "policy", "binding"])))
        for name in ["run", "app", "ci", "push"]:
            self.account(name)
        for name in rng.sample(["api", "api-2", "worker"], rng.choice([1, 1, 2, 2, 3])):
            self.service(name)
        for name in rng.sample(["on_order", "sync"], rng.choice([0, 0, 1, 1, 2])):
            self.function(name)
        if rng.random() < 0.12:
            self.service("api", project=Q)
        for name in rng.sample(["jobs", "jobs-dead", "news"], rng.choice([0, 1, 1, 2, 3])):
            self.topic(name)
        self.networked = rng.random() < 0.4
        if self.networked:
            self.out += network()
            for name, web in [("front", True), ("back", False)]:
                if rng.random() < 0.7:
                    self.out.append(machine(name, email(rng.choice(["app", "app", "run"])) if rng.random() < 0.9 else None, web))
        for t in self.topics:
            for _ in range(rng.choice([0, 1, 1, 2]) if not self.calm else rng.choice([0, 0, 1])):
                self.subscribe(t)
        if rng.random() < 0.12:
            self.spread()
            if self.calm:
                return
        if self.calm:
            rng.choice([self.held, self.held, self.held, self.opener, self.front, self.front, self.mention, self.mention, self.eventarc, self.grant, self.publish, self.odd, self.push_elsewhere,
                        self.subscribe, self.wide_grant, self.null, self.document, self.dead, self.mapping, self.elevate, self.elevate, self.above, self.rewriter, self.audience])()
            return
        ways = [self.grant] * 9 + [self.wide_grant, self.front, self.front, self.act, self.act, self.odd, self.publish, self.publish, self.publish, self.subscribe, self.push_elsewhere, self.balance, self.balance, self.eventarc,
                                   self.act, self.key, self.mention, self.mention, self.name_account, self.inert, self.job, self.mapping, self.dead, self.pull, self.document, self.null, self.elevate, self.above, self.rewriter, self.audience]
        for _ in range(rng.choice([0, 1, 1, 2, 2, 3, 3, 4, 5])):
            rng.choice(ways)()

    def next(self):
        self.n += 1
        return f"x{self.n}"

    def add(self, r):
        self.out.append(r)
        return r

    def odds(self, *pairs):
        return self.rng.choices([x for x, _ in pairs], [w for _, w in pairs])[0]

    def account(self, name):
        self.accounts.append(name)
        if self.rng.random() < 0.92:  # one that the state does not hold may still run something
            self.add(account(name))

    # ---- parts and topics
    def service(self, name, project=P, account=None, region=None):
        rng = self.rng
        region = region or self.odds((R1, 8), (R2, 2))
        r = service(name, account or self.odds((email("run", P), 9), (email("run-" + name), 6), (None, 1), (f"{NUMBER[P]}-compute@developer.gserviceaccount.com", 1), (email("run", OUT), 0.5)),
                    region, project, self.odds(("INGRESS_TRAFFIC_ALL", 9), ("INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", 5), ("INGRESS_TRAFFIC_INTERNAL_ONLY", 4), (None, 1),
                                               ("INGRESS_TRAFFIC_NEW", 1)))
        v = r["values"]
        if rng.random() < 0.1:
            v["invoker_iam_disabled"] = rng.choice([True, True, False])
        if rng.random() < (0.01 if self.calm else 0.05):
            v["iap_enabled"] = True
        if rng.random() < 0.1:
            v["uri"], v["urls"] = None, None if rng.random() < 0.5 else []
        elif rng.random() < 0.1:
            v["uri"], v["urls"] = v["urls"][0], None
        self.services.append(r)
        return self.add(r)

    def function(self, name, region=None):
        rng = self.rng
        block = None
        if rng.random() < (0.05 if self.calm else 0.3):
            block = {"trigger": f"projects/{P}/locations/{R1}/triggers/{name}", "trigger_region": R1, "event_filters": [], "retry_policy": None, "event_type": MESSAGE,
                     "pubsub_topic": full_topic(rng.choice(["jobs", "news", "gone"])), "service_account_email": self.odds((email("push"), 2), (email("ci"), 1), (None, 2))}
            if rng.random() < 0.3:
                block.update(event_type="google.cloud.storage.object.v1.finalized", pubsub_topic=None)
        r = function(name, self.odds((email("run"), 9), (email("run-" + name), 6), (None, 1)), region or self.odds((R1, 8), (R2, 2)), P,
                     self.odds(("ALLOW_ALL", 9), ("ALLOW_INTERNAL_AND_GCLB", 5), ("ALLOW_INTERNAL_ONLY", 4), (None, 1)), block, rng.random() < 0.85)
        if rng.random() < 0.1:
            r["values"]["url"] = None
        if rng.random() < 0.1:
            r["values"]["service_config"][0]["uri"] = rng.choice([None, f"https://{name.replace('_', '-')}-{NUMBER[P]}.{r['values']['location']}.run.app"])
        self.services.append(r)
        return self.add(r)

    def topic(self, name, project=P):
        settings = [] if self.rng.random() < 0.94 else [{"cloud_storage": [{"bucket": "in"}], "aws_kinesis": []}]
        self.topics.append(self.add(topic(name, project, ingestion_data_source_settings=settings)))
        return self.topics[-1]

    def job(self):
        self.add(job(self.next(), email(self.odds(("run", 1), ("app", 1), ("ci", 2)))))

    # ---- grants
    def member(self):
        rng = self.rng
        return self.odds(
            ("serviceAccount:" + email("run"), 5), ("serviceAccount:" + email("app"), 6), ("serviceAccount:" + email("ci"), 3), ("serviceAccount:" + email("push"), 4),
            ("serviceAccount:" + email("run-" + rng.choice(["api", "worker", "sync"])), 3), ("serviceAccount:" + email("sync", OUT), 3), ("serviceAccount:" + email("run", OUT), 1),
            ("serviceAccount:" + email("sync", Q), 1), (f"serviceAccount:{NUMBER[P]}-compute@developer.gserviceaccount.com", 2), (f"serviceAccount:{P}@appspot.gserviceaccount.com", 1),
            (f"serviceAccount:service-{NUMBER[P]}@{rng.choice(['gcp-sa-pubsub', 'gcp-sa-iap', 'gs-project-accounts', 'serverless-robot-prod'])}.iam.gserviceaccount.com", 2),
            (f"serviceAccount:{NUMBER[P]}@cloudservices.gserviceaccount.com", 0.5), (f"serviceAccount:{NUMBER[P]}@cloudbuild.gserviceaccount.com", 1), (f"serviceAccount:{OUT}@appspot.gserviceaccount.com", 1), ("user:ops@example.com", 4), ("group:ops@example.com", 2), ("domain:example.com", 1), ("allUsers", 4),
            ("allAuthenticatedUsers", 1.5), ("deleted:serviceAccount:" + email("old") + "?uid=1", 1.5), (rng.choice(["projectEditor:", "projectOwner:", "projectViewer:"]) + P, 1),
            (f"principal://iam.googleapis.com/projects/{NUMBER[P]}/locations/global/workloadIdentityPools/ci/subject/repo", 1),
            (f"principalSet://iam.googleapis.com/projects/{NUMBER[P]}/locations/global/workloadIdentityPools/ci/attribute.repository/a/b", 1),
            (f"principalSet://cloudresourcemanager.googleapis.com/projects/{NUMBER[P]}/type/ServiceAccount", 0.7))

    def role(self, topic=False):
        rng = self.rng
        custom = self.odds(("calls", 3), ("lets", 2), ("opens", 2), ("called", 1), ("sets", 1), ("rewrites", 1), ("nothing", 1), ("null", 1), ("gone", 1))
        name = f"projects/{P}/roles/{custom}"
        rows = [("roles/pubsub.publisher", 12), ("roles/pubsub.editor", 2), ("roles/pubsub.admin", 1), ("roles/pubsub.subscriber", 2), ("roles/composer.worker", 1)] if topic else             [("roles/run.invoker", 12), ("roles/run.servicesInvoker", 1), ("roles/run.developer", 2), ("roles/run.admin", 1.5), ("roles/run.viewer", 1), ("roles/cloudfunctions.invoker", 2),
             ("roles/cloudfunctions.developer", 1.5)]
        picked = self.odds(*rows, ("roles/iam.securityAdmin", 1.5), ("roles/viewer", 1), ("roles/new.unheardOf", 0.7), ("custom", 4))
        if picked != "custom":
            return picked
        held = {"calls": [INVOKE, PUBLISH], "lets": [SET_POLICY, TOPIC_POLICY], "opens": [UPDATE, FN_UPDATE] if rng.random() < 0.6 else [rng.choice([UPDATE, FN_UPDATE])],
                "called": [FN_CALL], "sets": [rng.choice(sorted(ABOVE["google_organization"]))], "rewrites": [rng.choice([TOPIC_UPDATE, SUB_UPDATE])], "nothing": ["run.services.get"], "null": None}
        if custom != "gone" and not any(r["type"] == "google_project_iam_custom_role" and r["values"]["role_id"] == custom for r in self.out):
            self.add(res("google_project_iam_custom_role", custom, role_id=custom, project=P, id=name, name=name, permissions=held[custom], deleted=False, stage="GA", title=custom))
        return name

    def shape(self, on, where, role, member):
        form = self.odds(("member", 6), ("binding", 2), ("policy", 2))
        if form == "policy" and on == "google_project":
            form = "member"  # a whole policy of the project would take the assumed Editor away
        members = member if form == "member" else [member] + ([self.member()] if self.rng.random() < 0.3 else [])
        return self.add(grant(self.next(), on, role, members, form, self.rng.random() < 0.08, **where))

    def grant(self, r=None):
        """On a service, by one of the two types, or on a function itself."""
        rng = self.rng
        r = r or rng.choice(self.services)
        v = r["values"]
        if r["type"] == FN and rng.random() < 0.3:
            on, where = FN, dict(cloud_function=v["name"], location=v["location"], project=v["project"])
            if rng.random() < 0.2:
                where["cloud_function"] = v["id"]
        else:
            on, where = on_service(r, rng.random() < 0.4)
            name = "service" if on == "google_cloud_run_service" else "name"
            how = rng.random()
            if how < 0.08:
                where[name] = f"projects/{v['project']}/locations/{v['location']}/services/{where[name]}"
            elif how < 0.12:
                where["project"] = NUMBER[v["project"]]
            elif how < 0.15:
                where["location"] = None
            elif how < 0.17:
                where["project"] = None
            elif how < 0.2:
                where[name] = "gone"
        return self.shape(on, where, self.role(), self.member())

    def wide_grant(self):
        """On the project, by its id or its number, a folder or an organization."""
        rng, n = self.rng, self.next()
        on, where = self.odds((("google_project", dict(project=P)), 6), (("google_project", dict(project=NUMBER[P])), 5), (("google_project", dict(project=Q)), 1),
                              (("google_folder", dict(folder="folders/10")), 2), (("google_folder", dict(folder="folders/20")), 1), (("google_folder", dict(folder="folders/30")), 2),
                              (("google_organization", dict(org_id="900")), 2), (("google_organization", dict(org_id="901")), 2))
        above = next((r["values"] for r in self.out if r["type"] == "google_project" and r["values"]["project_id"] == P), {})
        if above.get("org_id") and rng.random() < 0.6:
            on, where = "google_organization", dict(org_id=above["org_id"])
        elif above.get("folder_id") and rng.random() < 0.4:
            on, where = "google_folder", dict(folder="folders/" + above["folder_id"])
        member = self.member()
        while member.startswith("all"):  # Google takes neither there
            member = self.member()
        self.shape(on, where, self.role(rng.random() < 0.4) if rng.random() < 0.93 else "roles/editor", member)

    def custom(self, name, permissions):
        """A custom role of its own, with these permissions."""
        full = f"projects/{P}/roles/{name}"
        self.add(res("google_project_iam_custom_role", name, role_id=name, project=P, id=full, name=full, permissions=permissions, deleted=False, stage="GA", title=name))
        return full

    def above(self):
        """Somebody who sets the policy of what lies above, and may do nothing else."""
        rng, n = self.rng, self.next()
        on, where = rng.choice([("google_project", dict(project=P)), ("google_project", dict(project=P)), ("google_folder", dict(folder="folders/10")), ("google_folder", dict(folder="folders/30")),
                                ("google_organization", dict(org_id="900"))])
        self.shape(on, where, self.custom("sets_" + n, [rng.choice(sorted(ABOVE[on] if rng.random() < 0.8 else ABOVE["google_organization"]))]),
                   rng.choice(["user:ops@example.com", "serviceAccount:" + email("app"), "serviceAccount:" + email("sync", OUT)]))

    def rewriter(self):
        """Somebody who updates a topic or a subscription, and may do nothing else."""
        rng, n = self.rng, self.next()
        t = (rng.choice(self.topics) if self.topics else self.topic("jobs"))["values"]
        member = rng.choice(["user:ops@example.com", "serviceAccount:" + email("app")])
        if rng.random() < 0.4:
            role = self.custom("updates_" + n, [TOPIC_UPDATE])
            on, where = rng.choice([(TOPIC, dict(topic=t["name"], project=t["project"])), ("google_project", dict(project=P))])
        else:
            role = self.custom("updates_" + n, [SUB_UPDATE])
            s = self.add(subscription(self.next(), t["id"] if rng.random() < 0.85 else full_topic("gone")))["values"]
            on, where = self.odds(((SUB, dict(subscription=s["name"], project=P)), 5), ((SUB, dict(subscription=s["id"], project=None)), 1), ((SUB, dict(subscription=None, project=P)), 1),
                                  (("google_project", dict(project=P)), 3))
        self.shape(on, where, role, member)

    def elevate(self):
        """Privileged Access Manager: who is eligible may ask for the roles."""
        rng, n = self.rng, self.next()
        roles = [self.odds(("roles/run.invoker", 4), ("roles/pubsub.publisher", 4), ("roles/run.viewer", 2), ("roles/iam.serviceAccountTokenCreator", 3), ("roles/iam.serviceAccountOpenIdTokenCreator", 1),
                           ("roles/resourcemanager.projectIamAdmin", 1), ("roles/cloudfunctions.developer", 1), (f"projects/{P}/roles/gone", 1), (None, 0.5), ("updates", 1.5)) for _ in range(rng.choice([1, 1, 2]))]
        if "updates" in roles:
            roles = [self.custom("updates_" + n, [SUB_UPDATE]) if x == "updates" else x for x in dict.fromkeys(roles)]
            if self.topics and rng.random() < 0.7:
                self.add(subscription(self.next(), rng.choice(self.topics)["values"]["id"]))
        parent = self.odds(("projects/" + P, 6), ("projects/" + NUMBER[P], 1), ("projects/" + Q, 1), ("folders/10", 1), ("folders/30", 1), ("organizations/900", 1), (None, 0.5))
        self.add(entitlement(n, roles if rng.random() < 0.93 else None, parent))

    def audience(self):
        """A push subscription with a token for a service, to the address of another or to a domain that nothing explains."""
        rng, n = self.rng, self.next()
        a, b = rng.choice(self.services), rng.choice(self.services)
        host = lambda r: "https://" + run_host(on_service(r)[1]["name"], r["values"]["location"], r["values"]["project"])
        of = rng.choice(self.topics)["values"]["id"] if self.topics else full_topic("gone")
        self.add(subscription(n, of, host(b) + "/x", email("push"), rng.choice([host(a), host(a), host(a) + "/x", "https://example.com"])))

    def publish(self):
        if not self.topics:
            self.topic("jobs")
        v = self.rng.choice(self.topics)["values"]
        name = v["name"] if self.rng.random() < 0.8 else v["id"]
        self.shape(TOPIC, dict(topic=name, project=v["project"]), self.role(True), self.member())

    def odd(self):
        """A grant that does not say its role, its member, on what it is, or its whole policy."""
        rng, n = self.rng, self.next()
        if self.topics and rng.random() < 0.4:
            v = rng.choice(self.topics)["values"]
            on, where, name, role = TOPIC, dict(topic=v["name"], project=v["project"]), "topic", self.role(True)
        else:
            on, where = on_service(rng.choice(self.services), rng.random() < 0.4)
            name, role = "service" if on == "google_cloud_run_service" else "name", self.role()
        how = rng.choice(["role", "member", "members", "on", "policy", "text"])
        if how == "role":
            self.add(grant(n, on, None, self.member(), **where))
        elif how == "member":
            self.add(grant(n, on, role, None, **where))
        elif how == "members":
            self.add(grant(n, on, role, rng.choice([None, [None]]), "binding", **where))
        elif how == "on":
            self.add(grant(n, on, role, self.member(), **{**where, name: None}))
        else:
            self.add(grant(n, on, "text", None if how == "policy" else "{oops", "policy", **where))

    # ---- somebody else who acts as an account
    def acting_as(self):
        """An account, rather one that a grant names: of another nothing depends on who acts as it."""
        if self.of and self.rng.random() < 0.8:
            return self.of
        named = sorted({m[0] for r in self.out if "_iam_" in r["type"] for m in re.finditer(r"(?<=serviceAccount:)[a-z-]+@shop\.iam\.gserviceaccount\.com", json.dumps(r["values"]))})
        if named and self.rng.random() < 0.85:
            return self.rng.choice(named)
        return email(self.rng.choice(self.accounts))

    def held(self):
        """An account that a part runs as may call a service or publish, and perhaps one other acts as it: nothing beside that."""
        rng = self.rng
        c = rng.choice(self.services + self.topics)
        v = c["values"]
        name = rng.choice(["app", "held"])
        self.add(rng.choice([job(self.next(), email(name)), service("caller", email(name))]))
        if not any(r["address"] == f"{SA}.{name}_{P}" for r in self.out):
            self.add(account(name))
        member = "serviceAccount:" + email(name)
        if c["type"] == TOPIC:
            self.add(grant(self.next(), TOPIC, "roles/pubsub.publisher", member, topic=v["name"], project=v["project"]))
        else:
            on, where = on_service(c, rng.random() < 0.4)
            self.add(grant(self.next(), on, "roles/run.invoker", member, **where))
        self.of = email(name)
        rng.choice([self.act, self.act, self.act, self.key, self.name_account])()

    def opener(self):
        """Somebody who may open the ingress of a service that is open to anyone, and may do nothing else."""
        rng = self.rng
        self.front()
        name = f"projects/{P}/roles/opens"
        if not any(r["type"] == "google_project_iam_custom_role" for r in self.out):
            self.add(res("google_project_iam_custom_role", "opens", role_id="opens", project=P, id=name, name=name, permissions=[rng.choice([UPDATE, FN_UPDATE])], deleted=False, stage="GA", title="o"))
        self.add(grant(self.next(), "google_project", name, rng.choice(["user:ops@example.com", "serviceAccount:" + email("run")]), project=P))

    def act(self):
        rng = self.rng
        e = self.acting_as()
        role = self.odds(("roles/iam.serviceAccountTokenCreator", 4), ("roles/iam.serviceAccountUser", 3), ("roles/iam.serviceAccountOpenIdTokenCreator", 2),
                         ("roles/iam.serviceAccountKeyAdmin", 1), ("roles/iam.securityAdmin", 1), ("roles/iam.serviceAccountViewer", 1), ("roles/iam.workloadIdentityUser", 1))
        member = self.odds(("serviceAccount:" + email("ci"), 3), ("serviceAccount:" + e, 1), ("user:dev@example.com", 3), (self.member(), 2),
                           (f"serviceAccount:service-{NUMBER[P]}@gcp-sa-pubsub.iam.gserviceaccount.com", 1))
        on, where = self.odds((("google_service_account", dict(service_account_id=f"projects/{P}/serviceAccounts/{e}")), 7), (("google_project", dict(project=P)), 1),
                              (("google_folder", dict(folder="folders/10")), 1), (("google_service_account", dict(service_account_id=None)), 0.5))
        self.shape(on, where, role if rng.random() < 0.95 else None, member)

    def key(self):
        rng = self.rng
        e = self.acting_as()
        k = self.add(key(self.next(), self.odds((f"projects/{P}/serviceAccounts/{e}", 6), (e, 2), (e.split("@")[0], 1), (None, 1))))
        if rng.random() < 0.4:
            v = rng.choice(self.services)["values"]
            if "template" in v:
                v["template"][0]["containers"][0]["env"].append({"name": "KEY", "value": k["values"]["private_key"], "value_source": []})
            else:
                v["service_config"][0]["environment_variables"]["KEY"] = k["values"]["private_key"]

    def name_account(self):
        rng, n = self.rng, self.next()
        e = self.acting_as()
        self.add(rng.choice([
            res("google_workflows_workflow", n, name=n, project=P, region=R1, service_account=f"projects/{P}/serviceAccounts/{e}", source_contents="main:"),
            res("google_cloudfunctions_function", n, name=n, project=P, region=R1, service_account_email=e, runtime="nodejs20"),
            res("google_cloud_run_service", n, name=n, project=P, location=R1, template=[{"spec": [{"service_account_name": e}]}]),
            res("google_cloud_scheduler_job", n, name=n, project=P, region=R1, http_target=[{"uri": "https://example.com/x", "oidc_token": [{"service_account_email": e, "audience": ""}]}]),
            res("google_api_gateway_api_config", n, api="a", project=P, gateway_config=[{"backend_config": [{"google_service_account": e}]}], openapi_documents=[]),
            res("null_resource", n, triggers={"as": "x" + e})]))  # another email, that ends as this one does

    # ---- messages
    def endpoint(self):
        """Every form in which an address is written."""
        rng = self.rng
        r = rng.choice(self.services)
        v = r["values"]
        fn = r["type"] == FN
        run = on_service(r)[1]["name"]
        hashed, number = run_host(run, v["location"], v["project"]), f"{run}-{NUMBER[v['project']]}.{v['location']}.run.app"
        forms = [(f"https://{hashed}", 6), (f"https://{hashed}/push?x=1", 4), (f"https://green---{hashed}/x", 2), (f"https://{number}/x", 2), (f"https://blue---{number}", 1),
                 (f"https://{run}-999999999999.{v['location']}.run.app", 0.5), ("https://api.example.com/hook", 1), ("https://unknown-9z9z9z-an.a.run.app/x", 1),
                 (f"https://{hashed}:443/", 0.5), (f"https://{hashed.upper()}/", 0.3)]
        if fn:
            url = f"https://{v['location']}-{P}.cloudfunctions.net/{v['name']}"
            forms += [(url, 5), (url + "/x", 2), (url + "x", 0.7)]
        return self.odds(*forms)

    def pushed(self, of):
        """A push subscription of a topic."""
        rng, n = self.rng, self.next()
        return self.add(subscription(n, of, self.endpoint() if rng.random() < 0.95 else "null", self.odds((email("push"), 4), (email("ci"), 1), (None, 3)),
                                     dead=self.odds((None, 8), (full_topic("jobs-dead"), 2), ("null", 0.2))))

    def subscribe(self, t=None):
        t = t or (self.rng.choice(self.topics) if self.topics else self.topic("news"))
        if self.rng.random() < 0.75:
            return self.pushed(t["values"]["id"] if self.rng.random() < 0.8 else t["values"]["name"])
        return self.add(subscription(self.next(), t["values"]["id"], dead=self.odds((None, 3), (full_topic("jobs-dead"), 1)), **self.odds(({}, 3), (
            {"bigquery_config": [{"table": "shop.a.b"}]}, 1))))

    def push_elsewhere(self):
        self.pushed(self.odds((full_topic("gone"), 3), (full_topic("news", OUT), 2), (None, 1)))

    def dead(self):
        if not any(t["values"]["name"] == "jobs-dead" for t in self.topics):
            self.topic("jobs-dead")
        self.add(subscription(self.next(), self.odds((full_topic("gone"), 2), (full_topic("jobs"), 2), (full_topic("jobs-dead"), 1)), dead=full_topic("jobs-dead")))

    def pull(self):
        if not self.topics:
            self.topic("news")
        s = self.add(subscription(self.next(), self.rng.choice(self.topics)["values"]["id"]))["values"]
        self.shape(SUB, dict(subscription=s["name"], project=P), self.odds(("roles/pubsub.subscriber", 4), ("roles/pubsub.viewer", 1), (f"projects/{P}/roles/gone", 1)),
                   "serviceAccount:" + email(self.odds(("app", 2), ("run", 2), ("ci", 1))))

    def eventarc(self):
        rng, n = self.rng, self.next()
        r = rng.choice(self.services)
        v = r["values"]
        run = on_service(r)[1]["name"]
        to = self.odds((destination(cloud_run_service=[{"service": run, "region": v["location"], "path": "/e"}]), 8), (destination(cloud_run_service=[{"service": None, "region": R1, "path": None}]), 1),
                       (destination(workflow=f"projects/{P}/locations/{R1}/workflows/w"), 0.7), ([], 0.7),
                       (destination(http_endpoint=[{"uri": f"https://{run_host(run, v['location'], v['project'])}/x"}]), 0.5), (destination(cloud_function=v["id"]) if r["type"] == FN else [], 5 if r["type"] == FN else 0.3))
        of = self.odds((full_topic(rng.choice(["jobs", "news"])), 5), (full_topic("eventarc-gone"), 1), (None, 1))
        self.add(trigger(n, to, of, self.odds((MESSAGE, 5), ("google.cloud.audit.log.v1.written", 2)), self.odds((email("push"), 3), (email("ci"), 1), (None, 1)), v["location"]))

    # ---- load balancers, names, documents
    def front(self):
        """A service that is open to anyone and lets in a load balancer."""
        r = self.rng.choice([r for r in self.services if r["values"]["project"] == P])
        v = r["values"]
        if self.rng.random() < 0.7:
            if r["type"] == FN:
                v["service_config"][0]["ingress_settings"] = "ALLOW_INTERNAL_AND_GCLB"
            else:
                v["ingress"] = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
        on, where = on_service(r, self.rng.random() < 0.4)
        self.shape(on, where, "roles/run.invoker", "allUsers")
        if self.rng.random() < 0.8:
            self.balance(r)

    def spread(self):
        """One service, or function, in two regions or three behind one load balancer."""
        if any(r["values"]["name"] == "spread" for r in self.services):
            return
        make = self.function if self.rng.random() < 0.15 else self.service
        self.balance(chosen=[make("spread", region=region) for region in (R1, R2, R3)[:self.rng.choice([2, 2, 3])]])

    def balance(self, r=None, chosen=None):
        rng = self.rng
        inner = r and (r["values"].get("ingress") or first(r["values"].get("service_config")).get("ingress_settings")) in ONLY
        internal = self.networked and rng.random() < (0.8 if inner else 0.4)
        chosen = chosen or [r] if chosen or r else rng.sample(self.services, min(len(self.services), rng.choice([1, 1, 2, 2])))
        groups = []
        for r in chosen:
            v = r["values"]
            if v["project"] != P:
                continue
            by_fn = r["type"] == FN and rng.random() < 0.6
            name = v["name"] if by_fn else on_service(r)[1]["name"]
            how = rng.random()
            block = {"url_mask": None if how < 0.85 else "example.com/<service>" if not by_fn else "example.com/<function>",
                     ("function" if by_fn else "service"): name if how < 0.85 else None}
            if how > 0.95:
                block["url_mask"] = None
            elif how < 0.05:  # beside the name
                block["url_mask"] = "example.com/<service>" if not by_fn else "example.com/<function>"
            if rng.random() < 0.15:
                groups.append(self.add(group(self.next(), v["location"], serverless_deployment={"platform": "run.googleapis.com", "resource": name if how < 0.85 else None, "version": None, "url_mask": None})))
                continue
            groups.append(self.add(group(self.next(), v["location"], **{"cloud_function" if by_fn else "cloud_run": {**block, **({} if by_fn else {"tag": self.odds((None, 19), ("blue", 1))})}})))
        if groups and rng.random() < 0.9:
            made = balancer(self.next(), groups, internal, self.odds((None, 6), (True, 2), (False, 1)), rng.random() < 0.3)
            self.out += made
            if len(groups) > 1:
                self.failover(chosen, made)
        return groups

    def failover(self, chosen, made):
        """What moves a load balancer off a region, whole or in part."""
        rng, chance = self.rng, lambda: self.odds((None, 2), (0, 2), (100, 2), (5, 1))
        if rng.random() < 0.4:
            made[0]["values"]["outlier_detection"] = [{"enforcing_consecutive_errors": chance(), "enforcing_consecutive_gateway_failure": chance(),
                                                       "max_ejection_percent": self.odds((None, 2), (50, 5), (10, 1), (49, 1), (34, 1), (100, 2), (0, 1))}]
        if rng.random() < 0.15:
            made[rng.choice([0, 3])]["values"]["load_balancing_scheme"] = self.odds(("EXTERNAL", 3), (None, 1))
        elif rng.random() < 0.1 and made[3]["type"] == RULES[0]:  # a classic rule beside the other
            self.add(res(RULES[0], self.next(), **{**made[3]["values"], "name": "classic", "id": f"projects/{P}/global/forwardingRules/classic", "self_link": None, "load_balancing_scheme": "EXTERNAL"}))
        elif rng.random() < 0.3 and self.networked and made[3]["type"] == RULES[0]:  # an internal one across regions
            made[0]["values"]["load_balancing_scheme"] = made[3]["values"]["load_balancing_scheme"] = "INTERNAL_MANAGED"
            made[3]["values"].update(ip_address="10.0.0.9", network=API + f"projects/{P}/global/networks/net", subnetwork=API + f"projects/{P}/regions/{R1}/subnetworks/sub")
        if rng.random() < 0.6:
            for r in chosen:
                if r["type"] == RUN:
                    template = r["values"]["template"][0]
                    r["values"]["scaling"] = [{"min_instance_count": self.odds((None, 1), (0, 1), (1, 3))}]
                    template["scaling"] = [{"min_instance_count": self.odds((None, 1), (0, 2), (2, 2))}]
                    template["containers"][0]["readiness_probe"] = [{"http_get": [{"path": "/"}]}] if rng.random() < 0.85 else []
                    if rng.random() < 0.4:
                        old = self.odds((None, 1), (0, 1), (10, 1), (100, 1))
                        r["values"]["traffic"] = [{"type": LATEST, "revision": None, "percent": 100 - (old or 0), "tag": None}, {"type": PINNED, "revision": r["values"]["name"] + "-00001-abc", "percent": old, "tag": "old"}][old == 100:]
                    if rng.random() < 0.15:
                        template["containers"].append({**template["containers"][0], "env": [], "readiness_probe": []})
                        template["containers"][rng.choice([0, 1])]["ports"] = [{"container_port": 80}]

    def mapping(self):
        rng = self.rng
        if any(r["type"] == MAPPING for r in self.out):
            return
        v = rng.choice(self.services)["values"]
        self.add(res(MAPPING, self.next(), name="api.example.com", location=v["location"], project=v["project"], metadata=[{"namespace": v["project"]}],
                     spec=[{"route_name": self.odds((v["name"].replace("_", "-"), 6), (None, 1), ("gone", 1)), "force_override": None, "certificate_mode": "AUTOMATIC"}]))
        if rng.random() < 0.6:
            self.add(subscription(self.next(), full_topic(rng.choice(["jobs", "news", "gone"])), "https://api.example.com/hook"))
        if rng.random() < 0.4:
            self.mention()

    def forms(self):
        """The texts that name a service, and some that name none."""
        r = self.rng.choice(self.services)
        v = r["values"]
        if any(x["type"] == MAPPING for x in self.out) and self.rng.random() < 0.4:
            return "https://api.example.com/x"
        run, p, region = on_service(r)[1]["name"], v["project"], v["location"]
        host = run_host(run, region, p)
        return self.odds(
            (f"https://{host}/x", 5), (host, 3), (f"projects/{p}/locations/{region}/services/{run}", 3), (f"projects/{NUMBER[p]}/locations/{region}/services/{run}", 1),
            (f"namespaces/{p}/services/{run}", 2), (f"https://{run}-{NUMBER[p]}.{region}.run.app/", 2), (f"https://run.googleapis.com/v2/projects/{p}/locations/{region}/services/{run}", 1),
            (v["id"], 2), (f"https://{region}-{p}.cloudfunctions.net/{v['name']}", 1), (f"https://{region}-{p}.cloudfunctions.net/other", 0.5), ("https://unknown-9z9z9z-an.a.run.app/x", 0.7),
            (f"projects/{p}/locations/{region}/services/{run}x", 1), (f"projects/{p}/locations/europe-west1/services/{run}", 1), (f"https://x{host}/", 1), (run, 1), ("https://example.com/", 1))

    def mention(self):
        rng, n = self.rng, self.next()
        if self.topics and rng.random() < 0.35:
            v = rng.choice(self.topics)["values"]
            full = v["id"] if rng.random() < 0.85 else f"projects/{NUMBER[v['project']]}/topics/{v['name']}"
            self.add(rng.choice([
                res("google_storage_notification", n, bucket="b", topic="//pubsub.googleapis.com/" + full, payload_format="JSON_API_V1"),
                res("google_storage_notification", n, bucket="b", topic=v["name"], payload_format="JSON_API_V1"),
                res("google_logging_project_sink", n, name=n, project=P, destination="pubsub.googleapis.com/" + full),
                res("google_cloud_scheduler_job", n, name=n, project=P, region=R1, pubsub_target=[{"topic_name": full, "data": "eA=="}], http_target=[]),
                res("google_monitoring_notification_channel", n, type="pubsub", project=P, labels={"topic": full + rng.choice(["", "", "x"])}),
                res("google_monitoring_dashboard", n, project=P, dashboard_json=json.dumps({"of": full}))]))
            return
        text = self.forms()
        run = rng.choice(self.services)["values"]
        name = run["name"].replace("_", "-") if rng.random() < 0.9 else None
        short = [res("google_firebase_hosting_version", n, site_id="s", name="sites/s/versions/1", config=[{"rewrites": [
                     {"glob": "/x", "path": None, "function": rng.choice([None, None, "on_order", "sync"]), "run": [{"service_id": name, "region": rng.choice([None, run["location"]])}]}], "redirects": [], "headers": []}]),
                 res("google_monitoring_uptime_check_config", n, display_name="u", project=P, monitored_resource=[{"type": "cloud_run_revision", "labels": {
                     "project_id": run["project"], "location": run["location"], "service_name": name}}])]
        self.add(rng.choice([
            res("google_cloud_scheduler_job", n, name=n, project=P, region=R1, pubsub_target=[], http_target=[{"uri": text, "http_method": "POST", "oidc_token": []}]),
            res("google_cloud_tasks_queue", n, name=n, project=P, location=R1, http_target=[{"uri_override": [{"host": text.split("://")[-1].split("/")[0] if "://" in text else text}]}]),
            res("google_workflows_workflow", n, name=n, project=P, region=R1, service_account=None, source_contents=f"main:\n  steps:\n  - call:\n      args: {{url: \"{text}\"}}\n"),
            res("google_monitoring_uptime_check_config", n, display_name="u", project=P, monitored_resource=[{"type": "uptime_url", "labels": {"host": text, "project_id": P}}]),
            res("google_api_gateway_api_config", n, api="a", project=P, gateway_config=[], openapi_documents=[{"document": [{"path": "a.yaml", "contents": b64(f"x-google-backend:\n  address: {text}\n")}]}]),
            res("google_endpoints_service", n, service_name="e.example.com", project=P, openapi_config=f"address: {text}\n", grpc_config=None, protoc_output_base64=None),
            res("aws_cloudwatch_event_api_destination", n, name=n, invocation_endpoint=text), *short, *short]))

    def inert(self):
        rng, n, text = self.rng, self.next(), self.forms()
        if rng.random() < 0.2:
            self.outputs[n] = {"value": text, "type": "string", "sensitive": False}
            return
        self.add(rng.choice([
            res("google_monitoring_dashboard", n, project=P, dashboard_json=json.dumps({"of": text})), res("local_file", n, filename="f", content=text),
            res("google_clouddeploy_target", n, name=n, project=P, location=R1, run=[{"location": text}]),
            res("google_network_management_connectivity_test", n, name=n, project=P, destination=[{"cloud_run_revision": [{"uri": text}]}]),
            res("google_iam_policy", n, mode="data", policy_data="{}", binding=[{"role": "roles/run.invoker", "members": ["serviceAccount:" + email("run")], "condition": []}])]))

    def document(self):
        rng, n = self.rng, self.next()
        self.add(rng.choice([
            res("google_api_gateway_api_config", n, api="a", project=P, gateway_config=[], openapi_documents=[{"document": [{"path": "a", "contents": rng.choice([None, b64(b"\xff\xfe\x00\x81")])}]}]),
            res("google_api_gateway_api_config", n, api="a", project=P, gateway_config=[], openapi_documents=[{"document": [{"path": "a", "contents": b64("swagger: '2.0'\nhost: x.example.com\n")}]}]),
            res("google_endpoints_service", n, service_name="e.example.com", project=P, openapi_config=None, grpc_config=None, protoc_output_base64=None)]))

    def null(self):
        """A group that names nothing, without a load balancer."""
        if self.rng.random() < 0.3:
            self.add(group(self.next(), self.rng.choice([R1, R2]), serverless_deployment={"platform": "run.googleapis.com", "resource": None, "version": None, "url_mask": None}))
            return
        key, name = self.rng.choice([("cloud_run", "service"), ("cloud_function", "function")])
        self.add(group(self.next(), self.rng.choice([R1, R2]), **{key: {name: None, "url_mask": self.rng.choice([None, "example.com/<" + name + ">"])}}))

    # ---- one thing more
    def more(self):
        """Adds one thing and says what. Each may only let somebody call, but for the exceptions of `excepted`."""
        rng = self.rng
        lone = not any(r["type"] == "google_project" for r in self.out)
        what = "project" if lone and rng.random() < 0.3 else self.odds(("grant", 6), ("publish", 3), ("wide_grant", 2), ("odd", 1), ("act", 2), ("key", 2), ("balance", 3), ("eventarc", 2), ("push_elsewhere", 2), ("subscribe", 2),
                         ("mention", 4), ("name_account", 1), ("document", 1), ("null", 1), ("service", 3), ("function", 1), ("topic", 1), ("mapping", 1), ("project", 1), ("dead", 1), ("elevate", 1), ("above", 1), ("rewriter", 1), ("audience", 1),
                         ("editors", 0.7), ("of the partner", 0.7), ("job", 1))
        if what == "service":
            self.service(rng.choice(["late", "gone", "unknown"]), rng.choice([P, P, P, Q]), email(rng.choice(["run", "ci", "push", "late"])))
            if rng.random() < 0.4:
                self.out[-1]["values"]["uri"] = "https://unknown-9z9z9z-an.a.run.app"
        elif what == "function":
            self.function("late_one")
        elif what == "topic":
            name = rng.choice(["gone", "late", "eventarc-gone"])
            self.topic(name)
        elif what == "project":
            if any(r["type"] == "google_project" and r["values"]["project_id"] == P for r in self.out):
                self.add(project(Q))
            else:
                self.add(project(P, True, rng.choice([None, "10"])))
        elif what == "editors":
            if rng.random() < 0.5:
                self.add(grant(self.next(), "google_project", "roles/editor", ["serviceAccount:" + email("ci")], "binding", project=P))
            else:
                self.add(grant(self.next(), "google_project", "roles/viewer", "user:owner@example.com", "policy", project=P))
        elif what == "of the partner":
            self.add(res("google_storage_bucket", self.next(), name="theirs", project=OUT, location="ASIA"))
        else:
            getattr(self, what)()
        return what


# ---- the exceptions of the memo --------------------------------------------------------------------------
LISTED = {1: "1. a part runs as an account which no part ran as", 2: "2. a topic, a subscription or a mapping that something named", 3: "3. a resource that a null named",
          4: "4. a google_project gives the number or the folder", 5: "5. a push subscription or a trigger calls by an account which nobody used",
          6: "6. a service that a name or an address surely is of", 7: "7. an authoritative binding or policy that leaves the default account out",
          8: "8. a resource that shows a project of the state"}


def losses(before, after):
    """What the reading holds against `met` before one thing more, and not after it."""
    out = {w for c in before.channels for w in set(c.why) - set(after.at[c.address].why)}
    out |= {f"{t.address} delivers to {a}" for t in before.topics for a in t.to - after.at[t.address].to}
    return out | {f"{a}: a deed of {m} by {'; '.join(sorted(before.deed_why[m, a]))}" for (m, a), d in before.deeds.items() if d and not after.deeds.get((m, a))}


def leaves_out_the_default(added):
    return any(r["type"] == "google_project_iam_policy" or r["type"] == "google_project_iam_binding" and r["values"]["role"] == "roles/editor" for r in added)


def toward(before, after, added):
    """Why a move toward `met` is excused: the exceptions that explain, each by its own resource, all that the reading lost. None
    where nothing is lost, or something is that no exception explains."""
    explains, held = {}, json.dumps([r["values"] for r in before.resources])
    messages = lambda w: "may push to it" in w or "eventarc" in w or "dead letters" in w or "event trigger" in w or "the audience of" in w
    new = {e for e, _ in after.callers_by_account()} - {e for e, _ in before.callers_by_account()}
    for r in added:
        v, kind = r["values"], r["type"]
        e = after.parts.get(r["address"])
        if e and r["address"] not in before.parts and not before.takers(e):
            explains[1] = lambda w, e=e: e in w
        if kind in (TOPIC, MAPPING, SUB) and v["name"] in held:
            explains[2] = messages
        if kind in ("google_project", "google_folder"):
            explains[4] = lambda w: True
        if kind in (RUN, FN):
            explains[6] = lambda w: messages(w) or "that may be its" in w
        if leaves_out_the_default([r]):
            of_default = lambda w: "default" in w or "compute@developer" in w
            # and who acts as somebody that could call by an ID token of the default account alone
            by_token = {m[1] for w in losses(before, after) if of_default(w) for m in [re.search(r"a deed of serviceAccount:(\S+) by", w)] if m}
            explains[7] = lambda w: of_default(w) or any(w.startswith(f"unread: {e}: ") for e in by_token)
    if new:
        explains[5] = lambda w: any(e in w for e in new)
    if after.projects - before.projects:
        explains[8] = lambda w: any(f"@{p}." in w or f":{p}@" in w for p in after.projects - before.projects)
    reasons = set()
    for w in losses(before, after):
        reason = next((n for n in sorted(explains) if explains[n](w)), None)
        if reason is None:
            return None
        reasons.add(reason)
    return " and ".join(LISTED[n] for n in sorted(reasons)) or None


# ---- against the binary ----------------------------------------------------------------------------------
DANGEROUS, HARMLESS = "DANGEROUS", "harmless"


def imported(binary, path, resources, outputs=None):
    with open(path + ".json", "w") as f:
        json.dump(state(resources, outputs), f, indent=1)
    r = subprocess.run([binary, "import", "terraform", path + ".json"], capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(f"the import failed: {(r.stderr or r.stdout).strip().splitlines()[:1]}")
    return callers.Model(r.stdout)


def holder(reading, model, member):
    """The permission set of a member, found by its address or its label."""
    if member.startswith("serviceAccount:default:"):
        member = f"the Compute Engine default service account of {member.split(':')[2]}"
    # An agent has another name where the state gives the number of its project.
    m = re.fullmatch(r"serviceAccount:(\d+)@(cloudbuild|cloudservices)\.gserviceaccount\.com", member)
    if m and member not in model.sets:
        of = next((p for p, n in reading.numbers.items() if n == m[1]), None)
        member = {"cloudbuild": "the legacy Cloud Build service account of ", "cloudservices": "the Google APIs Service Agent of "}[m[2]] + str(of)
    for r in reading.by[SA]:
        if member == "serviceAccount:" + r["values"]["email"]:
            member = r["address"]
    return model.sets.get(member)


def label(c):
    return f"{c.address} (calls)" if c.is_service else c.address


def compare(reading, model):
    """[(how bad, what kind of difference, the difference)]"""
    out = []

    def differ(field, c, binary, mine):
        if binary == mine:
            return
        less, more = (mine - binary, binary - mine) if isinstance(mine, set) else (mine and not binary, binary and not mine)
        for how, side, part in ((DANGEROUS, "narrower", less), (HARMLESS, "wider", more)):
            if part:
                show = lambda x: sorted(x) if isinstance(x, set) else x
                out.append((how, f"{field} of a {'function' if c.fn else c.what}: the binary is {side}",
                            f"{c.address}: the binary has {show(binary)}, the state says {show(mine)}  [{'; '.join(sorted(set(c.why))[:6])}]"))

    for c in reading.channels:
        have = model.declared.get(label(c), {})
        told = c.all or c.unread or bool(c.senders)
        if not have and (told or not c.is_service):
            out.append((DANGEROUS if told else HARMLESS, f"no channel for a {c.what}", f"{c.address}: {'; '.join(sorted(set(c.why))[:6])}"))
            continue
        yes = lambda field: have.get(field) == "true"
        if have and (not yes("shareable") or have.get("account") != model.declared.get(c.address, {}).get("account") or "account" not in have):
            out.append((DANGEROUS, f"the channel of a {c.what} has no `shareable: true` or not its account", c.address))
        differ("sendersAll", c, yes("sendersAll"), c.all)
        if yes("sendersAll") and {"senders", "sendersUnread"} & set(have):
            out.append((HARMLESS, "sendersAll is not alone", c.address))
        if c.is_service and have:
            differ("deliversTo", c, model.readers(label(c)), {c.address})
            if have.get("type") != "call" or "terraform" in have:
                out.append((HARMLESS, "the channel of the calls has another form", f"{c.address}: {have}"))
        elif not c.is_service:
            # Its own dead letters bring nothing that it has not.
            differ("deliversTo", c, model.readers(c.address), c.to - {c.address})
        if not c.all and not yes("sendersAll"):
            differ("senders", c, {model.who(n) for n in model.items(have.get("senders", "[]"))}, c.senders)
            differ("sendersUnread", c, yes("sendersUnread"), c.unread)
            if yes("sendersUnread") and f"// note: {c.address}:" not in model.text:
                out.append((HARMLESS, "sendersUnread without a note", c.address))
        if c.is_service and re.search(re.escape(f"// note: {c.address}:") + ".*that path is not modeled", model.text):
            out.append((HARMLESS, "the note of before stands", c.address))
        for member in {m for m, a in reading.deeds if a == c.address}:
            mine, by = reading.deeds[member, c.address], holder(reading, model, member)
            # Anyone is of two names, each with a set of its own.
            names = ["allUsers", "allAuthenticatedUsers"] if member == "allUsers" else [member]
            sets = [x for x in (holder(reading, model, m) for m in names) if x is not None]
            by = sets[0] if sets else None
            if not have or not mine:
                continue
            if by is None:
                idle = member.startswith("serviceAccount:default:") or DEFAULT.fullmatch(member[15:]) and not reading.takers(member[15:])
                if idle and not wide("idle-default"):
                    continue
                # The import writes no set for an agent of Google, nor for a member of a form that it does not read.
                if re.match(r"allUsers$|allAuthenticatedUsers$|(user|group|domain):|principal(Set)?://iam\.|serviceAccount:(?!.*\[)", member) and not MANAGED.fullmatch(member[15:]):
                    out.append((DANGEROUS, "a member with a deed has no permission set", f"{member} on {c.address}: {sorted(mine)}"))
                continue
            theirs = {}
            for x in sets:
                for d, proven in model.rights(x, have["name"]).items():
                    if d in ("write", "grant"):
                        theirs[d] = theirs.get(d, False) or proven  # the others are of the topic itself
            if set(mine) - set(theirs):
                out.append((DANGEROUS, f"a deed is missing on a {c.what}: {', '.join(sorted(set(mine) - set(theirs)))}", f"{member} on {c.address}: {theirs}, the state says {mine}"))
            if set(theirs) - set(mine):
                out.append((HARMLESS, f"a deed more on a {c.what}: {', '.join(sorted(set(theirs) - set(mine)))}", f"{member} on {c.address}: {theirs}, the state says {mine}"))
            if theirs.get("write") is not None and mine.get("write") is not None and theirs["write"] != mine["write"]:
                # An unmarked right that the state does not prove is a wrong `met` of `can`.
                out.append((DANGEROUS if theirs["write"] else HARMLESS, f"write on a {c.what} is {'not marked' if theirs['write'] else 'marked'}",
                            f"{member} on {c.address}: the state {'proves it' if mine['write'] else 'does not prove it'}"))
    for (rule, b), lets in reading.forwards.items():
        names = {model.names[n].get("terraform") for n in model.items(model.declared.get(rule, {}).get("forwardsTo", "[]")) if n in model.names}
        if (b in names) != lets:
            out.append((DANGEROUS if lets else HARMLESS, f"forwardsTo: the binary is {'narrower' if lets else 'wider'}", f"{rule} to {b}"))
    for b, services in reading.backends.items():
        role = next((n for n, f in model.names.items() if f.get("terraform") == b), None)
        missing = {s.address for s in services} - {model.who(n) for n in model.members.get(role, ())}
        if missing:
            out.append((DANGEROUS, "a service does not fulfil its backend service", f"{sorted(missing)} of {b}"))
        members = {model.who(n) for n in model.members.get(role, ())}
        needs = int(model.names[role].get("needs", 1)) if role else 0
        want = len(members) if b in reading.all_needed and members else reading.needs.get(b, 1)
        if role and needs != want:
            out.append((DANGEROUS if needs < want else HARMLESS, "the needs of a backend service", f"{b}: {needs}, not {want}"))
    return out


def questions(reading, model, rng):
    """{(what, who, n or channel): the line of the model}. Only names that the model declares, as one other loses every verdict."""
    out = {}
    for c in reading.channels:
        name = model.declared.get(c.address, {}).get("name")
        if name and (c.is_service or model.readers(c.address)):
            for n in (0, 1):
                out["resists", c.address, n] = f"resistsCompromise({name}, {n})"
    members = sorted({m for m, _ in reading.deeds} | {"serviceAccount:" + r["values"]["email"] for r in reading.by[SA]})
    pairs = [(m, c) for m in members for c in reading.channels if label(c) in model.declared]
    rng.shuffle(pairs)
    pairs.sort(key=lambda p: p[1].address not in reading.writes(p[0]))  # first those of which the reading knows the answer
    for m, c in pairs[:12]:
        by = holder(reading, model, m)
        if by:
            out["cannot", m, c.address] = f"cannot({by['name']}, \"write\", {model.declared[label(c)]['name']})"
    return out


VERDICT = re.compile(r"^((?:cannot|resistsCompromise)\(.*?\))(?: from \w+)?: (met|unmet|not decided)(?: \((.*)\))?$", re.M)


def ask(binary, command, path, model, asked, claim):
    text = model.text
    if claim:
        text = re.sub(r'^(const \w+: Account = \{ label: "[^"]*")', r"\1, noUnseenCallers: true", text, flags=re.M)
    if not re.search(r"^const Internet: Network", text, re.M):
        text += callers.EDGE
    for role in re.findall(r"^const (\w+): Role = ", text, re.M):
        if not model.members[role]:
            text += f'const Filler{role}: Component = {{ label: "nobody", scope: "global", fulfils: [{role}] }}\n'
    with open(path + ".infra", "w") as f:
        f.write(text + "\n" + "\n".join(dict.fromkeys(asked.values())) + "\n")
    r = subprocess.run([binary, command, path + ".infra"], capture_output=True, text=True)
    said = {line: (v, why) for line, v, why in VERDICT.findall(r.stdout)}
    if set(asked.values()) - set(said):
        errors = [x for x in (r.stdout + r.stderr).splitlines() if "error" in x or "panicked" in x]
        raise AssertionError(f"{len(said)} verdicts for {len(set(asked.values()))} questions: {errors[:2]}")
    return {q: said[line] for q, line in asked.items()}


def status(c):
    return "open" if c.all else "unread" + (" beside senders" if c.senders else "") if c.unread else "closed, with senders" if c.senders else "closed, and nobody"


def expected(reading, q):
    """The verdict of the reading. For a `cannot` only what cannot be `met`."""
    what, who, n = q
    return reading.verdict(who, n) if what == "resists" else "unmet" if n in reading.writes(who) else None


def one(binary, command, tmp, seed, narrowed):
    """One seed: (rows hit, counts, what is wrong)."""
    narrow.update(narrowed)
    count, bad, hits = collections.Counter(), [], collections.Counter()
    try:
        draw = Draw(seed)
        base, outputs = copy.deepcopy(draw.out), dict(draw.outputs)
        assert len({r["address"] for r in base}) == len(base), "an address is drawn twice"
        reading = Reading(base)
        hits = reading.hits
        for c in reading.channels:
            count[f"channel of a {'function' if c.fn else c.what}: {status(c)}"] += 1
        every = [("resists", c.address, n) for c in reading.channels for n in (0, 1)]
        for q in every:
            count[f"by the reading, resistsCompromise {q[2]}: {expected(reading, q)}"] += 1
        got, path = {}, os.path.join(tmp, str(seed))
        claim = draw.rng.random() < 0.9
        if binary:
            model = imported(binary, path, base, outputs)
            bad += compare(reading, model)
            asked = questions(reading, model, random.Random(seed))
            got = ask(binary, command, path, model, asked, True)
            for q, (says, why) in got.items():
                mine = expected(reading, q)
                count[f"asked, {q[0]} {q[2] if q[0] == 'resists' else 'write'}: {says}"] += 1
                if mine is None:
                    count[f"asked, cannot write: {says}, and the reading has no direct right"] += 1
                elif RANK[says] != RANK[mine]:
                    nearer = RANK[says] > RANK[mine]
                    by = reading.writes(q[1]).get(q[2]) if q[0] == "cannot" else ""
                    kind = f"{q[0]}{'' if q[0] == 'cannot' else ' ' + str(q[2])}: {says}, not {mine}" + (f", through {by}" if by else "")
                    bad.append((DANGEROUS if nearer else HARMLESS, kind, f"{asked[q]} is {says} ({why}); {'; '.join(sorted(set(reading.at[q[1] if q[0] == 'resists' else q[2]].why))[:6])}"))
            if not claim:
                got = ask(binary, command, path, model, asked, False)

        what = draw.more()
        old = {r["address"]: r for r in base}
        added = [r for r in draw.out if old.get(r["address"]) != r]
        if not added:
            count["more: nothing is added"] += 1
            return seed, hits, count, bad
        after = Reading(draw.out)
        count[f"more: one {what}"] += 1
        reason = toward(reading, after, added)
        shown = json.dumps([{r["address"]: r["values"]} for r in added])[:900]
        moves = [(q, expected(reading, q), expected(after, q)) for q in every]
        for m in sorted({m for m, _ in reading.deeds}):
            gone = set(reading.writes(m)) - set(after.writes(m))
            moves += [(("cannot", m, c), "unmet", "met") for c in gone]
        for q, was, now in moves:
            if RANK[now] > RANK[was]:
                if reason:
                    count[f"excepted, in the reading: {reason}"] += 1
                else:
                    bad.append((DANGEROUS, "the memo itself moves toward met", f"{q}: {was} became {now} with one {what}: {shown}"))
        if binary:
            model = imported(binary, path + "+", draw.out, draw.outputs)
            asked = {}
            for q in got:
                name = lambda key: model.declared.get(key, {}).get("name")
                by = holder(after, model, q[1]) if q[0] == "cannot" else None
                target = name(q[1]) if q[0] == "resists" else name(label(after.at[q[2]]))
                if target and (by or q[0] == "resists"):
                    asked[q] = f"resistsCompromise({target}, {q[2]})" if q[0] == "resists" else f"cannot({by['name']}, \"write\", {target})"
                else:  # a channel that is no more has no deeds, so nobody writes it
                    count["more: a channel or a set that is gone"] += 1
                    if RANK[got[q][0]] < RANK["met"] and (not reason or expected(after, q) == "unmet" and status(after.at[q[2]]) != "closed, and nobody"):
                        bad.append((DANGEROUS, "one more: a channel or a set is gone", f"{q} with one {what}: {shown}"))
            then = ask(binary, command, path + "+", model, asked, claim)
            for q, (now, _) in then.items():
                was = got[q][0]
                count["more: asked"] += 1
                if q[0] == "resists" and reason and q[1] in after.at and not after.at[q[1]].is_service and not model.readers(q[1]):
                    count["more: a topic that delivers to nothing is not asked, as in one state"] += 1
                    continue
                # The agent that holds Editor by default loses it as the default account does, and the reading does not assume it.
                if q[0] == "cannot" and "@cloudservices." in q[1] and reason is None and leaves_out_the_default(added):
                    count["excepted, in the binary: " + LISTED[7]] += 1
                    continue
                if RANK[now] <= RANK[was]:
                    count["more: away from met" if RANK[now] < RANK[was] else "more: the same"] += 1
                elif not reason and RANK[now] <= RANK[expected(after, q) or "unmet"] and any(r["type"] == "google_project" and r["values"].get("number") for r in added):
                    # The reading takes the default account by its number for that of the project before the state says so, and the import does not.
                    count["excepted, in the binary: " + LISTED[4]] += 1
                elif not reason and now == "not decided" and after.projects - reading.projects:
                    # A sender that the import names beside a trace, and the reading by the trace alone.
                    count["excepted, in the binary: " + LISTED[8]] += 1
                elif reason and RANK[now] <= RANK[expected(after, q) or "met"]:  # an exception excuses no more than the reading allows
                    count[f"excepted: {reason}"] += 1
                else:
                    bad.append((DANGEROUS, "one more: toward met", f"{q}: {was} became {now} with one {what}: {shown}"))
    except Exception as e:  # one state that breaks the reading or the binary does not end the run
        bad.append((DANGEROUS, "error", f"{type(e).__name__}: {e}"))
    return seed, hits, count, bad


# ---- the search of the reading against the check ---------------------------------------------------------
QUOTED = {"label", "type", "scope", "terraform", "description", "cidr", "address"}


def written(reading, model):
    """The model of any binary since P54a, with the channels and the load balancers as this reading has them. So the verdicts of
    `Reading.verdict` are held against the check itself, and need no import of P54d."""
    fields, extra = {n: dict(f) for n, f in model.names.items()}, []
    by_address = {f["terraform"]: n for n, f in fields.items() if "terraform" in f}
    of = lambda who: by_address.get(who) or by_member[who]
    by_member = {f.get("label"): n for n, f in fields.items() if f.get("type") == "external"}
    for m in sorted({m for c in reading.channels for m in c.senders} - set(reading.parts) - set(by_member)):
        by_member[m] = f"Sender{len(extra)}"
        extra.append(f'const {by_member[m]}: Component = {{ label: {json.dumps(m)}, type: "external", scope: "external", attaches: [Internet], compromisable: true }}')
    joins = collections.defaultdict(list)
    for i, c in enumerate(reading.channels):
        name = f"Calls{i}" if c.is_service else by_address[c.address]
        f = {"label": label(c), "type": "call", "scope": "global"} if c.is_service else {k: v for k, v in fields[name].items() if k not in ("senders", "sendersAll", "sendersUnread")}
        if c.all:
            f["sendersAll"] = "true"
        else:
            f["senders"] = "[" + ", ".join(of(w) for w in sorted(c.senders)) + "]"
            if c.unread:
                f["sendersUnread"] = "true"
        f["shareable"], f["account"] = "true", fields[by_address[c.address]]["account"]
        to = [c.address] if c.is_service else sorted(c.to)
        f["deliversTo"] = f"[Reads{i}]" if to else "[]"
        if to:
            extra.append(f'const Reads{i}: Role = {{ label: "readers {i}", needs: 1 }}')
        for t in to:
            joins[of(t)].append(f"Reads{i}")
        if c.is_service:
            extra.append(f"const {name}: Component = {{ " + ", ".join(f"{k}: {json.dumps(v) if k in QUOTED else v}" for k, v in f.items()) + " }")
        else:
            fields[name] = f
    for b, services in reading.backends.items():
        for s in services:
            joins[of(s.address)].append(by_address[b])
    for rule in reading.inside:
        roles = [by_address[b] for (r, b), lets in reading.forwards.items() if r == rule and lets]
        fields[by_address[rule]].pop("forwardsTo", None)
        if roles:
            fields[by_address[rule]]["forwardsTo"] = "[" + ", ".join(roles) + "]"
    lines = []
    for line in model.text.splitlines():
        m = re.match(r"const (\w+): (\w+) = \{", line)
        if m and m[1] in fields:
            f = fields[m[1]]
            fulfils = [x for x in callers.Model.items(f.pop("fulfils", "[]")) if not x.endswith("Readers")] + joins[m[1]]
            if fulfils:
                f["fulfils"] = "[" + ", ".join(dict.fromkeys(fulfils)) + "]"
            line = f"const {m[1]}: {m[2]} = {{ " + ", ".join(f"{k}: {json.dumps(v, ensure_ascii=False) if k in QUOTED else v}" for k, v in f.items() if k not in ("name", "kind")) + " }"
        lines.append(line)
    return callers.Model("\n".join(lines + extra) + "\n")


def search(binary, command, tmp, seed, narrowed):
    """One seed: whether the verdicts of the reading are those of the check on the model of the reading."""
    narrow.update(narrowed)
    count, bad = collections.Counter(), []
    try:
        draw = Draw(seed)
        reading, path = Reading(draw.out), os.path.join(tmp, str(seed))
        model = written(reading, imported(binary, path, draw.out))
        asked = {k: q for k, q in questions(reading, model, random.Random(seed)).items() if k[0] == "resists"}
        for q, (says, why) in ask(binary, command, path, model, asked, True).items():
            mine = expected(reading, q)
            count[f"the search, resistsCompromise {q[2]}: {says}"] += 1
            if says != mine:
                bad.append((DANGEROUS, f"the search says {mine}, and the check {says}", f"{asked[q]} ({why})"))
    except Exception as e:
        bad.append((DANGEROUS, "error", f"{type(e).__name__}: {e}"))
    return seed, collections.Counter(), count, bad


# ---- states by hand --------------------------------------------------------------------------------------
def cases():
    """(what, the resources beside BASE, {asked: answer}). The answers are from the memo and not from `Reading`.

    "api": the senders of the calls, "ALL", "?" for a trace, "-" for nobody. "to jobs": to whom a topic delivers. "0 api": the verdict
    of resistsCompromise(api, 0). "deed <member> <channel>": what it holds there, "~" where that is marked. "lb": whether the
    balancer forwards. A part and a channel go by their names, a member of a grant as the grant has it."""
    run, ops, ci = "serviceAccount:" + email("run"), "user:ops@example.com", "serviceAccount:" + email("ci")
    calls, lb, only = "roles/run.invoker", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "INGRESS_TRAFFIC_INTERNAL_ONLY"
    api = service("api", email("api"))
    where = dict(name="api", location=R1, project=P)
    on = lambda member, role=calls, form="member", kind=RUN, **more: grant("g", kind, role, member, form, **{**where, **more})
    v1 = lambda member, role=calls, form="member", **more: grant("g", "google_cloud_run_service", role, member, form, **{**dict(service="api", location=R1, project=P), **more})
    fn = function("on_order", email("fn"))
    on_fn = lambda member, role=calls: grant("g", FN, role, member, cloud_function="on_order", location=R1, project=P)
    below = lambda member, role=calls, name="on-order", n="g": grant(n, RUN, role, member, name=name, location=R1, project=P)
    pub = lambda member, role="roles/pubsub.publisher", form="member", n="p", **more: grant(n, TOPIC, role, member, form, **{**dict(topic="jobs", project=P), **more})
    jobs, dead = topic("jobs"), topic("jobs-dead")
    host = "https://" + run_host("api")
    custom = lambda perms: res("google_project_iam_custom_role", "c", role_id="c", project=P, id=f"projects/{P}/roles/c", permissions=perms)
    mine = f"projects/{P}/roles/c"
    names = lambda text, kind="google_cloud_scheduler_job": res(kind, "n", name="n", project=P, http_target=[{"uri": text}])
    of_ci = dict(service_account_id=f"projects/{P}/serviceAccounts/{email('ci')}")
    acts = lambda member, role="roles/iam.serviceAccountTokenCreator", **more: grant("a", SA, role, member, **{**of_ci, **more})
    both = [api, service("worker", email("ci")), on(ci)]  # the worker runs as ci, and may call the api
    out = []
    case = lambda what, resources, **more: out.append((what, resources, more.get("want")))

    # Which grants call, and who the callers are.
    case("nobody", [api], want={"api": "-", "0 api": "met", "1 api": "met"})
    case("a person", [api, on(ops)], want={"api": ops, "0 api": "met", "1 api": "unmet", f"deed {ops} api": "write"})
    case("a group, a domain and a pool", [api, on(["group:g@example.com", "domain:example.com", "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/subject/s"], form="binding")],
         want={"api": "group:g@example.com domain:example.com principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/subject/s"})
    case("the type of v1", [api, v1(ops)], want={"api": ops, f"deed {ops} api": "write"})
    case("a whole policy", [api, on(ops, form="policy")], want={"api": ops})
    case("a condition is not read", [api, grant("g", RUN, calls, ops, condition=True, **where)], want={"api": ops, f"deed {ops} api": "write~"})
    case("another service, region or project", [api, on(ops, name="api-2"), v1(ops, location=R2), res("google_storage_bucket", "b", project=Q),
                                                grant("h", RUN, calls, ops, name="api", location=R1, project=Q)], want={"api": "-"})
    case("a full name", [api, on(ops, name=f"projects/{P}/locations/{R1}/services/api")], want={"api": ops})
    case("no region: it may be this one", [api, on(ops, location=None)], want={"api": ops, f"deed {ops} api": "write~"})
    case("by the number of the project", [api, on(ops, project=NUMBER[P])], want={"api": ops, f"deed {ops} api": "write"})
    case("by the number of another project", [api, on(ops, project="999999999999")], want={"api": "-"})
    case("on the project", [api, jobs, grant("g", "google_project", "roles/editor", ops, project=P)], want={"api": ops, "jobs": ops, f"deed {ops} jobs": "write"})
    case("on a project by a number that nothing explains", [service("api", email("api"), project=Q), grant("g", "google_project", calls, ops, project="999999999999")],
         want={"api": ops, f"deed {ops} api": "write~"})
    case("on a folder that the state places", [api, grant("g", "google_folder", calls, ops, folder="folders/10"), "folder 10"], want={"api": ops, f"deed {ops} api": "write"})
    case("on a folder that is not above", [api, grant("g", "google_folder", calls, ops, folder="folders/30"), "folder 10",
                                           res("google_folder", "f", folder_id="10", name="folders/10", parent="organizations/900")], want={"api": "-"})
    case("on a folder that may be above", [api, grant("g", "google_folder", calls, ops, folder="folders/30"), "folder 10"], want={"api": ops, f"deed {ops} api": "write~"})
    case("on the organization, past a folder", [api, grant("g", "google_organization", calls, ops, org_id="900"), "folder 10",
                                                res("google_folder", "f", folder_id="10", name="folders/10", parent="organizations/900")], want={"api": ops})
    case("on an organization, and the project has none", [api, grant("g", "google_organization", calls, ops, org_id="900")], want={"api": "-"})
    case("a role that calls nothing", [api, on(ops, "roles/run.viewer")], want={"api": "-"})
    case("a role that sets the policy", [api, on(ops, "roles/iam.securityAdmin")], want={"api": ops, f"deed {ops} api": "grant"})
    case("a role that the map does not hold", [api, on(ops, "roles/new.unheardOf")], want={"api": ops, f"deed {ops} api": "write~ grant~"})
    case("a custom role that calls", [api, custom([INVOKE]), on(ops, mine)], want={"api": ops, f"deed {ops} api": "write"})
    case("a custom role that does not", [api, custom(["run.services.get"]), on(ops, mine)], want={"api": "-"})
    case("a custom role without its content", [api, custom(None), on(ops, mine)], want={"api": ops})
    case("a custom role of no state", [api, on(ops, mine)], want={"api": ops})
    case("an update, and nothing to open", [api, custom([UPDATE]), on(ops, mine)], want={"api": "-"})
    case("an update that opens the ingress", [service("api", email("api"), ingress=only, invoker_iam_disabled=True), custom([UPDATE]), on(ops, mine)], want={"api": f"{ops} ?", f"deed {ops} api": "grant~"})
    case("no role, no member, no name, no policy", [api, on(ops, None)], want={"api": "?"})
    case("no member", [api, on(None)], want={"api": "?"})
    case("no member of a role that calls nothing", [api, on(None, "roles/run.viewer")], want={"api": "-"})
    case("no members", [api, on(None, form="binding")], want={"api": "?"})
    case("no name", [api, on("allUsers", name=None)], want={"api": "?"})
    case("no name, in another region", [api, on(ops, name=None, location=R2)], want={"api": "-"})
    case("no project of a grant on one", [api, grant("g", "google_project", calls, ops, project=None)], want={"api": "?"})
    case("a policy of null", [api, on(None, "text", "policy")], want={"api": "?"})
    case("a policy that is no JSON", [api, on("{oops", "text", "policy")], want={"api": "?"})

    case("a part runs as the account", [api, service("worker", email("run")), on(run)], want={"api": "worker", "0 api": "met", "1 api": "met"})
    case("a part that everybody calls", [api, service("worker", email("run"), invoker_iam_disabled=True), on(run)], want={"api": "worker", "worker": "ALL", "1 api": "unmet"})
    case("a job and a machine", [api, job("nightly", email("run")), *network(), machine("front", email("run"), True), on(run)], want={"api": "nightly front", "0 api": "met", "1 api": "unmet"})
    case("a machine that nobody gets to", [api, *network(), machine("back", email("run"), False), on(run)], want={"api": "back", "1 api": "met"})
    case("an account that no part runs as", [api, on(ci)], want={"api": "?", "0 api": "not decided", f"deed {ci} api": "write"})
    case("an account of a push subscription", [api, on(ci), subscription("s", full_topic("gone"), "https://" + run_host("api") + "/x", email("ci"))], want={"api": "?"})
    case("an account of a push subscription to elsewhere", [api, jobs, service("worker", email("w")), on(ci), subscription("s", full_topic("jobs"), "https://" + run_host("worker"), email("ci"))],
         want={"api": "-", "to jobs": "worker"})
    case("an account of an event trigger", [api, jobs, function("f", email("f"), trigger={"pubsub_topic": full_topic("jobs"), "service_account_email": email("ci")}), on(ci)], want={"api": "-", "to jobs": "f"})
    case("an account of an Eventarc trigger", [api, jobs, on(ci), trigger("t", destination(workflow="w"), full_topic("jobs"), by=email("ci"))], want={"api": "-"})
    case("an account of another project", [api, on("serviceAccount:" + email("x", OUT))], want={"api": "serviceAccount:" + email("x", OUT), "1 api": "unmet"})
    case("that project is one of the state", [api, on("serviceAccount:" + email("x", OUT)), res("google_storage_bucket", "b", project=OUT)], want={"api": "?"})
    case("the account of App Engine, of a project of the state", [api, on(f"serviceAccount:{P}@appspot.gserviceaccount.com")], want={"api": "?", "0 api": "not decided"})
    for agent in ("elsewhere@appspot.gserviceaccount.com", "1@cloudbuild.gserviceaccount.com", "service-1@gcp-sa-iap.iam.gserviceaccount.com", "service-1@gs-project-accounts.iam.gserviceaccount.com", "1@cloudservices.gserviceaccount.com"):
        case("an account that Google manages: " + agent, [api, on("serviceAccount:" + agent)], want={"api": "?"})
    case("deleted", [api, on("deleted:serviceAccount:old@shop.iam.gserviceaccount.com?uid=1")], want={"api": "-"})
    case("another form", [api, on("projectEditor:" + P)], want={"api": "?"})
    case("all accounts of a project", [api, on(f"principalSet://cloudresourcemanager.googleapis.com/projects/{NUMBER[P]}/type/ServiceAccount")], want={"api": "?"})
    case("the default account runs a part", ["with editors", api, service("worker", None)], want={"api": "worker", "worker": "worker"})
    case("the default account by its number", ["with editors", "no number", api, service("worker", f"{NUMBER[P]}-compute@developer.gserviceaccount.com"), jobs], want={"api": "worker", "jobs": "worker", "worker": "worker"})
    case("nothing shows the default account", ["with editors", api], want={"api": "-"})
    case("a grant names the default account", ["with editors", api, grant("g", "google_project", "roles/viewer", f"serviceAccount:{NUMBER[P]}-compute@developer.gserviceaccount.com", project=P)], want={"api": "?"})
    case("another binding of the Editors", ["with editors", api, service("worker", None), without_editor("binding")], want={"api": "-"})

    # Open to anyone, by the ingress.
    everyone = on("allUsers")
    case("all users", [api, everyone], want={"api": "ALL", "0 api": "unmet", "deed allUsers api": "write"})
    case("all authenticated users", [api, on("allAuthenticatedUsers", "roles/run.servicesInvoker")], want={"api": "ALL"})
    case("all users with a role of the policy", [api, on("allUsers", "roles/iam.securityAdmin")], want={"api": "ALL"})
    case("all users with a role that calls nothing", [api, on("allUsers", "roles/run.viewer")], want={"api": "-"})
    for word in (None, "INGRESS_TRAFFIC_NEW"):
        case(f"the ingress is {word}", [service("api", email("api"), ingress=word, invoker_iam_disabled=True)], want={"api": "ALL"})
    case("the check is on", [service("api", email("api"), invoker_iam_disabled=False)], want={"api": "-"})
    case("open, internal only", [service("api", email("api"), ingress=only, invoker_iam_disabled=True), on(ops)], want={"api": f"{ops} ?", "0 api": "not decided", "1 api": "unmet", f"deed {ops} api": "write~"})
    case("open, internal and load balancers", [service("api", email("api"), ingress=lb), everyone], want={"api": "?", "deed allUsers api": "write~"})
    case("not open, internal", [service("api", email("api"), ingress=only), on(ops)], want={"api": ops})
    case("IAP on the service", [service("api", email("api"), iap_enabled=True)], want={"api": "?"})

    # A function, and the service below it.
    case("a grant on the service below", [fn, below(ops)], want={"on_order": ops, f"deed {ops} on_order": "write"})
    case("by the type of v1", [fn, grant("g", "google_cloud_run_service", calls, ops, service="on-order", location=R1, project=P)], want={"on_order": ops})
    case("the state does not name that service", [function("on_order", email("fn"), below=False), below(ops), below("user:b@example.com", name="on_order", n="h")],
         want={"on_order": f"{ops} user:b@example.com", f"deed {ops} on_order": "write~"})
    case("a grant on the function", [fn, on_fn(ops)], want={"on_order": ops, f"deed {ops} on_order": "write~"})
    case("anyone on the function", [fn, on_fn("allUsers")], want={"on_order": "?"})
    case("the invoker of the 1st generation", [fn, on_fn(ops, "roles/cloudfunctions.invoker"), below("allUsers", "roles/cloudfunctions.invoker")], want={"on_order": "-"})
    case("only cloudfunctions.functions.call", [fn, custom([FN_CALL]), on_fn(ops, mine)], want={"on_order": "?"})
    case("that on a service of Cloud Run", [api, custom([FN_CALL]), on(ops, mine)], want={"api": "-"})
    case("an update of a function that opens the ingress", [function("on_order", email("fn"), ingress="ALLOW_INTERNAL_ONLY"), below("allUsers"), custom([FN_UPDATE]), grant("h", "google_project", mine, ops, project=P)],
         want={"on_order": f"{ops} ?", f"deed {ops} on_order": "grant~"})
    case("an open function", [fn, below("allUsers")], want={"on_order": "ALL"})
    case("an open function behind balancers", [function("on_order", email("fn"), ingress="ALLOW_INTERNAL_AND_GCLB"), below("allUsers")], want={"on_order": "?"})

    # Somebody else acts as the account.
    case("no other acts as it", both, want={"api": "worker"})
    dev = "user:dev@example.com"
    for role in ("User", "Key Admin"):
        case("on the account: " + role, [*both, acts(dev, "roles/iam.serviceAccount" + role.replace(" ", ""))], want={"api": "worker ?"})
    for role in ("Token Creator", "Open Id Token Creator"):  # both make an ID token: a deed on the calls of the account as well
        case("on the account: " + role, [*both, acts(dev, "roles/iam.serviceAccount" + role.replace(" ", ""))],
             want={"api": f"worker {dev} ?", f"deed {dev} api": "write~", "worker": "-", "1 api": "unmet"})
    tokens = custom(["iam.serviceAccounts.getOpenIdToken"])
    case("an ID token alone, on the project", [*both, tokens, grant("a", "google_project", mine, dev, project=P)], want={"api": f"worker {dev} ?", f"deed {dev} api": "write~"})
    case("an ID token of an account that may not call", [api, service("worker", email("ci")), on(ci, "roles/run.viewer"), tokens, acts(dev, mine)], want={"api": "-", f"deed {dev} api": ""})
    case("an ID token of who sets the policy", [api, service("worker", email("ci")), on(ci, "roles/iam.securityAdmin"), tokens, acts(dev, mine)], want={"api": "worker ?", f"deed {dev} api": ""})
    case("an ID token gives nothing on a topic", [jobs, service("worker", email("ci")), pub(ci), tokens, acts(dev, mine)], want={"jobs": "worker ?", f"deed {dev} jobs": ""})
    case("an ID token of a part's account", [*both, service("api-2", email("w")), tokens, acts("serviceAccount:" + email("w"), mine)], want={"api": "worker api-2 ?"})

    # Who sets the policy of what lies above, and who updates a topic.
    sets = lambda what: custom([f"resourcemanager.{what}.setIamPolicy"])
    top = lambda kind, **more: grant("t", "google_" + kind, mine, ops, **more)
    case("who sets the policy of the project", [api, fn, jobs, sets("projects"), top("project", project=P)], want={"api": ops, "on_order": ops, "jobs": ops, f"deed {ops} api": "", f"deed {ops} jobs": "", "1 api": "unmet"})
    case("of another project", [api, jobs, sets("projects"), top("project", project=Q)], want={"api": "-", "jobs": "-"})
    case("of a folder", [api, "folder 10", sets("folders"), top("folder", folder="folders/10")], want={"api": ops})
    case("of the projects of a folder", [api, "folder 10", sets("projects"), top("folder", folder="folders/10")], want={"api": ops})
    case("of the organization", [api, "organization", sets("organizations"), top("organization", org_id="900")], want={"api": ops})
    case("of the folders of the organization, and the project lies in none", [api, "organization", sets("folders"), top("organization", org_id="900")], want={"api": "-"})
    case("of the folders of the organization above a folder", [api, "folder 10", res("google_folder", "f", folder_id="10", name="folders/10", parent="organizations/900"), sets("folders"),
                                                                top("organization", org_id="900")], want={"api": ops})
    case("of a folder that may be above", [api, "folder 10", sets("folders"), top("folder", folder="folders/30")], want={"api": ops, "1 api": "unmet"})
    case("a permission for folders on a project", [api, sets("folders"), top("project", project=P)], want={"api": "-"})
    case("anyone in the project of the account", [service("api", email("api"), project=Q), service("worker", email("ci")), sets("projects"), top("project", project=P),
                                                  grant("g", RUN, calls, ci, name="api", location=R1, project=Q)], want={"api": "worker ?"})
    case("who updates a topic", [jobs, dead, custom(["pubsub.topics.update"]), pub(ops, mine)], want={"jobs": ops, "jobs-dead": "-", f"deed {ops} jobs": "write~"})
    case("who updates a topic and publishes", [jobs, custom(["pubsub.topics.update", PUBLISH]), pub(ops, mine)], want={f"deed {ops} jobs": "write"})
    updates, of_jobs = custom(["pubsub.subscriptions.update"]), subscription("s", full_topic("jobs"))
    case("who updates a subscription", [jobs, dead, of_jobs, updates, grant("u", SUB, mine, ops, subscription="s", project=P)], want={"jobs": ops, "jobs-dead": "-", f"deed {ops} jobs": "write~"})
    case("who updates another subscription", [jobs, of_jobs, updates, grant("u", SUB, mine, ops, subscription="t", project=P)], want={"jobs": "-"})
    case("who updates the subscriptions of the project", [jobs, dead, of_jobs, updates, top("project", project=P)], want={"jobs": ops, "jobs-dead": "-", f"deed {ops} jobs": "write~"})
    case("of a subscription in another project than its topic", [jobs, subscription("s", full_topic("jobs"), project=Q), updates, top("project", project=Q)], want={"jobs": "-"})
    case("of a subscription of a topic that the state does not hold", [jobs, subscription("s", full_topic("gone")), updates, top("project", project=P)], want={"jobs": "-"})
    case("eligible to update a subscription", [jobs, dead, of_jobs, updates, entitlement("e", [mine])], want={"jobs": "?", "jobs-dead": "-"})
    case("eligible to call a function", [fn, entitlement("e", ["roles/run.servicesInvoker"])], want={"on_order": "?"})
    case("who only receives from a subscription", [jobs, of_jobs, grant("u", SUB, "roles/pubsub.subscriber", ops, subscription="s", project=P)], want={"jobs": "-"})

    # Privileged Access Manager.
    case("eligible to call", [api, jobs, entitlement("e", [calls])], want={"api": "?", "jobs": "-", "0 api": "not decided"})
    case("eligible to publish", [api, jobs, entitlement("e", ["roles/viewer", "roles/pubsub.publisher"])], want={"api": "-", "jobs": "?"})
    case("eligible in another project", [api, entitlement("e", [calls], "projects/" + Q)], want={"api": "-"})
    case("eligible on the folder above", [api, "folder 10", entitlement("e", [calls], "folders/10")], want={"api": "?"})
    case("eligible to act as an account that may call", [*both, service("api-2", email("w")), entitlement("e", ["roles/iam.serviceAccountUser"])], want={"api": "worker ?", "api-2": "-"})
    case("eligible to set the policy", [api, sets("projects"), entitlement("e", [mine])], want={"api": "?"})
    case("eligible for what calls nothing", [api, jobs, entitlement("e", ["roles/run.viewer"])], want={"api": "-", "jobs": "-"})
    case("an entitlement without its roles", [api, jobs, entitlement("e", None)], want={"api": "?", "jobs": "?"})
    case("an entitlement without its parent", [api, jobs, entitlement("e", ["roles/editor"], None)], want={"api": "?", "jobs": "?"})
    case("one without its parent, of a role that calls nothing", [api, jobs, entitlement("e", ["roles/run.viewer"], None)], want={"api": "-", "jobs": "-"})
    case("a role that acts as nobody", [*both, acts("user:dev@example.com", "roles/iam.serviceAccountViewer")], want={"api": "worker"})
    case("the account itself, and a deleted one", [*both, grant("a", SA, "roles/iam.serviceAccountTokenCreator", [ci, "deleted:user:x@example.com?uid=1"], "binding", **of_ci)],
         want={"api": "worker"})
    case("on its project", [*both, grant("a", "google_project", "roles/iam.serviceAccountUser", "user:dev@example.com", project=P)], want={"api": "worker ?"})
    case("on a folder above", [*both, "folder 10", grant("a", "google_folder", "roles/iam.serviceAccountUser", "user:dev@example.com", folder="folders/10")], want={"api": "worker ?"})
    case("on the organization", [*both, "organization", grant("a", "google_organization", "roles/iam.serviceAccountUser", "user:dev@example.com", org_id="900")], want={"api": "worker ?"})
    case("on another account", [*both, acts("user:dev@example.com", service_account_id=f"projects/{P}/serviceAccounts/{email('other')}")], want={"api": "worker"})
    case("on an account that it does not say", [*both, acts("user:dev@example.com", service_account_id=None)], want={"api": "worker ?"})
    case("an agent of Google may, too", [*both, acts("serviceAccount:service-1@gcp-sa-pubsub.iam.gserviceaccount.com")], want={"api": "worker ?"})
    case("a key", [*both, account("ci"), key("k", f"projects/{P}/serviceAccounts/{email('ci')}")], want={"api": "worker ?"})
    case("a key by the short name", [*both, account("ci"), key("k", "ci")], want={"api": "worker ?"})
    case("a key of an account that it does not say", [*both, key("k", None)], want={"api": "worker ?"})
    case("a key of another account", [*both, key("k", email("other"))], want={"api": "worker"})
    held = key("k", email("ci"))
    case("a part is given the key", [api, on(ci), held, service("worker", email("w"), env=[("KEY", held["values"]["private_key"])])], want={"api": "worker ?"})
    case("a resource that holds the email", [*both, res("google_workflows_workflow", "w", service_account=f"projects/{P}/serviceAccounts/{email('ci')}")], want={"api": "worker ?"})
    case("a resource that holds a longer one", [*both, res("google_workflows_workflow", "w", service_account="x" + email("ci"))], want={"api": "worker"})

    # What calls a service without a grant.
    case("a push subscription", [api, jobs, subscription("s", full_topic("jobs"), host + "/x"), pub(ops)], want={"api": "-", "to jobs": "api", "0 api": "met", "1 api": "unmet"})
    case("of a topic that everybody may publish to", [api, jobs, subscription("s", "jobs", host, email("push")), pub("allUsers")], want={"jobs": "ALL", "0 api": "unmet", "deed allUsers jobs": "write"})
    for what, address in (("a tag", "https://green---" + run_host("api") + "/x"), ("the number", f"https://api-{NUMBER[P]}.{R1}.run.app"), ("a port", host + ":443/")):
        case("an address with " + what, [api, jobs, subscription("s", full_topic("jobs"), address)], want={"api": "-", "to jobs": "api"})
    case("the number of another project", [api, jobs, subscription("s", full_topic("jobs"), f"https://api-999999999999.{R1}.run.app")], want={"api": "-", "to jobs": "-"})
    case("the url of a function", [fn, jobs, subscription("s", full_topic("jobs"), f"https://{R1}-{P}.cloudfunctions.net/on_order/x")], want={"on_order": "-", "to jobs": "on_order"})
    case("that of another function", [fn, jobs, subscription("s", full_topic("jobs"), f"https://{R1}-{P}.cloudfunctions.net/on_order2")], want={"on_order": "-", "to jobs": "-"})
    case("another run.app, and the state gives every address", [api, jobs, subscription("s", full_topic("jobs"), "https://other-9z-an.a.run.app")], want={"api": "-", "to jobs": "-"})
    case("another run.app, and the state gives none", [service("api", email("api"), uri=None, urls=[]), jobs, subscription("s", full_topic("jobs"), "https://other-9z-an.a.run.app")], want={"api": "?", "to jobs": "-"})
    domain = subscription("s", full_topic("jobs"), "https://api.example.com/hook")
    mapped = lambda to: res(MAPPING, "m", name="api.example.com", location=R1, project=P, spec=[{"route_name": to}])
    case("a domain of its own", [api, jobs, domain], want={"api": "?", "to jobs": "-"})
    case("a domain that the state maps", [api, jobs, domain, mapped("api")], want={"api": "-", "to jobs": "api"})
    case("a domain that it maps elsewhere", [api, jobs, domain, mapped("other")], want={"api": "-", "to jobs": "-"})
    case("a push without an address", [api, fn, jobs, subscription("s", full_topic("jobs"), "null")], want={"api": "?", "on_order": "?", "to jobs": "-"})
    case("a push of another topic", [api, subscription("s", full_topic("gone"), host)], want={"api": "?"})
    case("a push of a topic that it does not say", [api, subscription("s", None, host)], want={"api": "?"})
    token = lambda audience, to=None: subscription("s", full_topic("jobs"), to or "https://" + run_host("worker") + "/x", email("w"), audience)
    case("a token for a service that is pushed elsewhere", [api, jobs, service("worker", email("w")), token(host)], want={"api": "?", "worker": "-", "to jobs": "worker"})
    case("a token for the service that it pushes to", [api, jobs, token(host, host + "/x")], want={"api": "-", "to jobs": "api"})
    case("a token for nothing of the state", [api, jobs, service("worker", email("w")), token("https://example.com")], want={"api": "-", "worker": "-"})
    case("an event trigger of a topic", [function("f", email("f"), trigger={"pubsub_topic": full_topic("jobs")}), jobs], want={"f": "-", "to jobs": "f"})
    case("an event trigger of a bucket", [function("f", email("f"), trigger={"pubsub_topic": None, "event_type": "google.cloud.storage.object.v1.finalized"}), jobs], want={"f": "?"})
    to_api = destination(cloud_run_service=[{"service": "api", "region": R1}])
    case("Eventarc with a topic", [api, jobs, trigger("t", to_api, full_topic("jobs"))], want={"api": "-", "to jobs": "api"})
    case("Eventarc with a topic outside the state", [api, trigger("t", to_api, full_topic("gone"))], want={"api": "?"})
    case("Eventarc with an audit log", [api, jobs, trigger("t", to_api, full_topic("jobs"), "google.cloud.audit.log.v1.written")], want={"api": "?", "to jobs": "-"})
    case("Eventarc to another region", [api, jobs, trigger("t", destination(cloud_run_service=[{"service": "api", "region": R2}]), full_topic("jobs"))], want={"api": "-", "to jobs": "-"})
    case("Eventarc to a function", [fn, jobs, trigger("t", destination(cloud_function=fn["values"]["id"]), full_topic("jobs"))], want={"to jobs": "on_order"})
    case("Eventarc that does not say its service", [api, jobs, trigger("t", destination(cloud_run_service=[{"service": None, "region": R1}]), full_topic("jobs"))], want={"api": "?"})
    case("Eventarc that does not say its destination", [api, jobs, trigger("t", [], full_topic("jobs"))], want={"api": "?"})

    # How a resource names a service.
    for what, text in (("host", run_host("api")), ("host in a longer text", f"call {host}/x with"), ("host with a tag", "https://blue---" + run_host("api")), ("number", f"https://api-{NUMBER[P]}.{R1}.run.app"),
                       ("full name", f"x projects/{P}/locations/{R1}/services/api y"), ("full name by the number", f"projects/{NUMBER[P]}/locations/{R1}/services/api"),
                       ("name of v1", f"namespaces/{P}/services/api"), ("Base64", b64(f"address: {host}\n"))):
        case("a name: " + what, [api, names(text)], want={"api": "?"})
    for what, text in (("a longer name", f"projects/{P}/locations/{R1}/services/api-2"), ("another region", f"projects/{P}/locations/{R2}/services/api"), ("a longer host", "https://x" + run_host("api")),
                       ("the short name", "api"), ("another host", "https://example.com/api")):
        case("no name: " + what, [api, names(text)], want={"api": "-"})
    case("a name of a function", [fn, names(f"projects/{P}/locations/{R1}/functions/on_order")], want={"on_order": "?"})
    case("the number of a function, whose other address the state gives", [fn, names(f"https://on-order-{NUMBER[P]}.{R1}.run.app/x")], want={"on_order": "?"})
    case("a mapped domain", [api, mapped("api"), names("https://api.example.com/x")], want={"api": "?"})
    case("an unknown run.app", [service("api", email("api"), uri=None, urls=None), names("https://other-9z-an.a.run.app")], want={"api": "?"})
    case("an unknown domain outside a push subscription", [api, names("https://api.example.com/x")], want={"api": "-"})
    case("a data source names it", [api, res("google_cloud_scheduler_job", "n", mode="data", http_target=[{"uri": host}])], want={"api": "-"})
    for kind in ("google_monitoring_dashboard", "local_file", "google_clouddeploy_target", "google_network_management_connectivity_test"):
        case("what only describes: " + kind, [api, names(host, kind)], want={"api": "-"})
    hosting = lambda name, region: res("google_firebase_hosting_version", "h", config=[{"rewrites": [{"run": [{"service_id": name, "region": region}]}]}])
    probe = lambda name: res("google_monitoring_uptime_check_config", "u", project=P, monitored_resource=[{"type": "cloud_run_revision", "labels": {"project_id": P, "location": R1, "service_name": name}}])
    case("Firebase Hosting", [api, hosting("api", R1)], want={"api": "?"})
    case("Firebase Hosting without a region", [api, hosting("api", None)], want={"api": "-"})
    case("Firebase Hosting without a region, and the service is there", [service("api", email("api"), R2), hosting("api", None)], want={"api": "?"})
    rewrites = lambda name: res("google_firebase_hosting_version", "h", config=[{"rewrites": [{"glob": "**", "function": name, "run": []}]}])
    case("Firebase Hosting to a function", [api, fn, rewrites("on_order")], want={"on_order": "?", "api": "-"})
    case("Firebase Hosting to another function", [service("other", email("api")), fn, rewrites("other")], want={"on_order": "-", "other": "-"})
    case("an uptime check", [api, service("worker", email("w")), probe("api")], want={"api": "?", "worker": "-"})
    case("an uptime check of null", [api, service("worker", email("w")), probe(None)], want={"api": "?", "worker": "?"})
    for what, text in (("null", None), ("no text", b64(b"\xff\xfe\x00\x81"))):
        case("a document of " + what, [api, res("google_api_gateway_api_config", "a", openapi_documents=[{"document": [{"path": "a", "contents": text}]}])], want={"api": "?"})
    case("a document that is read", [api, res("google_api_gateway_api_config", "a", openapi_documents=[{"document": [{"path": "a", "contents": b64("swagger: '2.0'\n")}]}])], want={"api": "-"})
    case("a service of Endpoints", [api, res("google_endpoints_service", "e", openapi_config="swagger: '2.0'", grpc_config=None)], want={"api": "-"})
    case("a service of Endpoints that does not say", [api, res("google_endpoints_service", "e", openapi_config=None, grpc_config=None)], want={"api": "?"})

    # Load balancers.
    behind = lambda s, g, *more, **how: [s, g, *more, *balancer("lb", [g], **how)]
    named = group("n", cloud_run={"service": "api", "url_mask": None})
    guarded = service("api", email("api"), ingress=lb)
    case("a balancer to an open service", behind(guarded, named, everyone), want={"api": "?", "lb": "yes", "0 api": "unmet"})
    case("a balancer to one that is not", behind(guarded, named, on(ops)), want={"api": ops, "lb": "no", "0 api": "met"})
    case("a balancer with IAP", behind(guarded, named, everyone, iap=True), want={"api": "?", "lb": "no", "0 api": "not decided"})
    case("a balancer with IAP, and the service is not open", behind(guarded, named, iap=True), want={"api": "?", "lb": "no", "0 api": "not decided"})
    case("an outer balancer with IAP, and internal only", behind(service("api", email("api"), ingress=only), named, iap=True), want={"api": "-", "lb": "no", "0 api": "met"})
    deployed = lambda name, region=R1: group("n", region, serverless_deployment={"platform": "run.googleapis.com", "resource": name, "url_mask": None})
    case("a group by serverless_deployment", behind(guarded, deployed("api"), everyone, service("worker", email("w"))), want={"api": "?", "worker": "-", "lb": "no"})
    case("before a service that is not open", [api, service("worker", email("w")), deployed("api")], want={"api": "?", "worker": "-"})
    case("by serverless_deployment, in another region", [api, deployed("api", R2)], want={"api": "-"})
    case("by serverless_deployment, without a name", [api, service("far", email("w"), R2), deployed(None)], want={"api": "?", "far": "-"})
    case("a balancer with IAP, and the grant of its agent", behind(guarded, named, on("serviceAccount:service-1@gcp-sa-iap.iam.gserviceaccount.com"), iap=True), want={"api": "?", "lb": "no"})
    case("a balancer with IAP off, by a path", behind(guarded, named, everyone, iap=False, by_path=True), want={"lb": "yes"})
    case("an outer balancer to internal only", behind(service("api", email("api"), ingress=only), named, everyone), want={"api": "?", "lb": "no", "0 api": "not decided"})
    case("an inner balancer to internal only", behind(service("api", email("api"), ingress=only), named, everyone, *network(), internal=True), want={"api": "?", "lb": "yes", "0 api": "not decided", "1 api": "not decided"})
    case("an inner balancer, and a machine", behind(service("api", email("api"), ingress=only), named, everyone, *network(), machine("front", None, True), internal=True), want={"0 api": "not decided", "1 api": "unmet"})
    case("a group of the service of a function", behind(function("on_order", email("fn"), ingress="ALLOW_INTERNAL_AND_GCLB"), group("n", cloud_run={"service": "on-order"}), below("allUsers")), want={"on_order": "?", "lb": "yes"})
    case("a group of a function", behind(function("on_order", email("fn"), ingress="ALLOW_INTERNAL_AND_GCLB"), group("n", cloud_function={"function": "on_order"}), below("allUsers")), want={"lb": "yes"})

    # Two regions behind one load balancer: does it leave the one that fails?
    def regions(near={}, far={}, blocks=({}, {}), classic=None, internal=False, of=service, by=None, third=None, scheme="EXTERNAL", by_path=False, **backend):
        """`third`: a service in one more region. `classic`: which part of the load balancer has the `scheme`, 0 the backend service, 3 the rule."""
        each = [near, far] + ([] if third is None else [third])
        key = by or ("cloud_run" if of is service else "cloud_function")
        negs = [group(f"n{i}", region, **{key: {"service" if key == "cloud_run" else "function": "api", **b}}) for i, (region, b) in enumerate(zip((R1, R2, R3)[:len(each)], [*blocks, {}]))]
        made = balancer("lb", negs, internal, backend.pop("iap", None), by_path)
        made[0]["values"].update(backend)
        if classic is not None:
            made[classic]["values"]["load_balancing_scheme"] = scheme
        return [*(of("api", region=region, **more) for region, more in zip((R1, R2, R3), each)), *negs, *made]

    def told(probe=True, whole=1, revision=0, front=False):
        box = {"image": "gcr.io/x/y:1", "env": [], "readiness_probe": [{"http_get": [{"path": "/"}]}] if probe else []}
        return dict(scaling=[{"min_instance_count": whole}], template=[{"service_account": email("run"), "volumes": [], "scaling": [{"min_instance_count": revision}],
                    "containers": [box, *([{**box, "ports": [{"container_port": 80}], "readiness_probe": []}] if front else [])]}])

    def beside(ports, probe=True):
        """The first container has the probe, a second one has none. `ports`: which of them has the ports."""
        more = told(probe, front=True)
        for i, box in enumerate(more["template"][0]["containers"]):
            box["ports"] = [{"container_port": 80}] if i == ports else []
        return more

    def ejects(share=50, errors=100, gateway=0):
        return dict(outlier_detection=[{"enforcing_consecutive_errors": errors, "enforcing_consecutive_gateway_failure": gateway, "max_ejection_percent": share}])

    well, far_only = dict(near=told(), far=told()), dict(far=told())
    needs = lambda what, n, resources: case("regions: " + what, resources, want={"needs": str(n)})
    needs("nothing moves the load balancer", 2, regions())
    needs("three, and nothing moves it", 3, regions(third={}))
    # Whether it can leave a region at all, each with what would move it otherwise.
    for how, moves in (("service health", well), ("outlier detection", ejects())):
        needs(how, 1, regions(**moves))
        needs(how + ", across regions and internal", 1, regions(**moves, load_balancing_scheme="INTERNAL_MANAGED"))
        needs(how + ", a regional backend service", 2, regions(**moves, internal=True))
        needs(how + ", IAP", 2, regions(**moves, iap=True))
        needs(how + ", IAP off", 1, regions(**moves, iap=False))
        for scheme in ("EXTERNAL", None):
            needs(f"{how}, a backend service of the scheme {scheme}", 2, regions(**moves, classic=0, scheme=scheme))
            needs(f"{how}, a rule of the scheme {scheme}", 2, regions(**moves, classic=3, scheme=scheme))
        needs(how + ", a backend service of another scheme", 2, regions(**moves, load_balancing_scheme="INTERNAL_SELF_MANAGED"))
    old = lambda name: res("google_compute_global_forwarding_rule", "old", name="old", project=P, target=API + f"projects/{P}/global/targetHttpsProxies/{name}", load_balancing_scheme="EXTERNAL")
    needs("a classic rule beside the other", 2, [*regions(**well), old("lb")])
    needs("a classic rule that leads elsewhere", 1, [*regions(**well), old("other")])
    by_path = regions(**well, classic=3, by_path=True)
    next(r for r in by_path if r["type"] == "google_compute_url_map")["values"]["default_service"] = API + f"projects/{P}/global/backendServices/other"
    by_path[-3]["values"]["path_matcher"][0]["default_service"] = None
    needs("a classic rule that leads to it by a path alone", 2, by_path)
    weighted = regions(**well, classic=3)
    weighted[-3]["values"].update(default_service=None, default_route_action=[{"weighted_backend_services": [{"backend_service": weighted[-4]["values"]["id"], "weight": 100}]}])
    needs("a classic rule that leads to it by a weight", 2, weighted)
    # Cloud Run service health.
    needs("service health in three", 1, regions(**well, third=told()))
    needs("service health in two of three", 3, regions(**well, third={}))
    needs("a probe on one alone", 2, regions(**far_only))
    needs("no probe, and instances", 2, regions(near=told(probe=False), far=told()))
    needs("a probe, and no instance that always runs", 2, regions(near=told(whole=0), far=told()))
    needs("a probe, and a minimum that is null", 2, regions(near=told(whole=None, revision=None), far=told()))
    needs("the minimum of the revision", 1, regions(near=told(whole=0, revision=1), far=told(whole=None, revision=2)))
    needs("a probe beside the container with ports", 2, regions(near=beside(1), far=told()))
    needs("a probe on the container with ports", 1, regions(near=beside(0), far=told()))
    needs("several containers, and none has ports", 2, regions(near=beside(None), far=told()))
    newest = lambda percent=100: {"type": LATEST, "revision": None, "percent": percent, "tag": None}
    older = lambda percent, **more: {"type": PINNED, "revision": "api-00001-abc", "percent": percent, "tag": None, **more}
    for what, n, traffic in (("to the newest revision alone", 1, [newest()]), ("that is not said", 1, []), ("to an older revision alone", 2, [older(100)]), ("to an older revision in part", 2, [newest(99), older(1)]),
                             ("to an older revision of 0", 1, [newest(), older(0, tag="old")]), ("to an older revision of null", 1, [newest(), older(None, tag="old")]),
                             ("to a revision without a name", 2, [older(100, revision=None)])):
        needs("service health, and traffic " + what, n, regions(near=told(), far={**told(), "traffic": traffic}))
    needs("outlier detection, and traffic to an older revision", 1, regions(**ejects(), far={"traffic": [older(100)]}))
    needs("service health, and a tag", 2, regions(**well, blocks=({"tag": "blue"}, {})))
    needs("service health, and a mask beside the name", 2, regions(**well, blocks=({}, {"url_mask": "x/<service>"})))
    needs("service health, and an empty tag and mask", 1, regions(**well, blocks=({"tag": "", "url_mask": ""}, {"tag": None})))
    needs("functions", 2, regions(of=function))
    needs("the services of functions", 2, regions(of=function, by="cloud_run"))
    needs("service health, and a third that the state does not show", 2, [r for r in regions(**well, third=told()) if r["address"] != f"{RUN}.api_shop_us_west1"])
    # Outlier detection. The share covers whole regions alone, and one stays needed.
    for share, two, three in ((None, 2, 3), (0, 2, 3), (10, 2, 3), (33, 2, 3), (34, 2, 2), (49, 2, 2), (50, 1, 2), (66, 1, 2), (67, 1, 1), (99, 1, 1), (100, 1, 1)):
        needs(f"outlier detection of {share}", two, regions(**ejects(share)))
        needs(f"outlier detection of {share}, in three", three, regions(**ejects(share), third={}))
    for errors, gateway, n in ((None, None, 1), (100, None, 1), (None, 100, 1), (0, 100, 1), (5, 0, 1), (0, 0, 2), (0, None, 2), (None, 0, 2)):
        needs(f"outlier detection that enforces {errors} and {gateway}", n, regions(**ejects(50, errors, gateway)))
    needs("outlier detection of functions", 1, regions(**ejects(), of=function))
    needs("outlier detection, and a tag", 1, regions(**ejects(), blocks=({"tag": "blue"}, {})))
    needs("outlier detection of 10, and service health", 1, regions(**well, **ejects(10)))
    needs("outlier detection that enforces nothing, and service health", 1, regions(**well, **ejects(50, 0, 0)))
    needs("outlier detection of 34 in three, and service health in two", 2, regions(**well, **ejects(34), third={}))
    needs("outlier detection, and a mask beside the name", 1, regions(**ejects(), blocks=({}, {"url_mask": "x/<service>"})))
    for how, moves in (("service health", well), ("outlier detection", ejects())):
        loose = [r for r in regions(**moves) if r["address"] != NEG + ".n1"]
        next(r for r in loose if r["type"] == NEG)["values"]["region"] = None
        loose[-4]["values"]["backend"].pop()
        needs(how + ", one group that does not say its region", 2, loose)
    # A group that names none beside one that does.
    masked = ({}, {"service": None, "url_mask": "x/<service>"})
    needs("a mask beside", "all", regions(blocks=masked))
    needs("a mask beside, with service health and outlier detection", "all", regions(**well, **ejects(100), blocks=masked))

    case("a group with a mask", [api, fn, service("far", email("w"), R2), group("n", cloud_run={"service": None, "url_mask": "x/<service>"})], want={"api": "?", "on_order": "?", "far": "-"})
    case("a group with a name of null", [api, fn, group("n", cloud_function={"function": None, "url_mask": None})], want={"api": "-", "on_order": "?"})
    case("a group of another kind", [api, group("n", kind="PRIVATE_SERVICE_CONNECT")], want={"api": "-"})

    # Publishers of a topic.
    case("a publisher", [jobs, pub(ops)], want={"jobs": ops, f"deed {ops} jobs": "write"})
    case("by a full name, and a policy", [jobs, pub(ops, form="policy", topic=full_topic("jobs"))], want={"jobs": ops})
    case("of a longer topic", [jobs, dead, pub(ops, topic="jobs-dead")], want={"jobs": "-", "jobs-dead": ops})
    case("who sets its policy", [jobs, pub(ops, "roles/iam.securityAdmin")], want={"jobs": ops, f"deed {ops} jobs": "grant"})
    case("on a folder", [jobs, "folder 10", grant("g", "google_folder", "roles/pubsub.editor", ops, folder="folders/10")], want={"jobs": ops})
    case("on the project, by a whole policy", ["with editors", jobs, grant("g", "google_project", "roles/pubsub.admin", ops, "policy", project=P)], want={"jobs": ops})
    case("an agent that writes a log sink", [jobs, pub("serviceAccount:service-1@gcp-sa-logging.iam.gserviceaccount.com")], want={"jobs": "?"})
    case("a publisher that no part is", [jobs, pub(ci)], want={"jobs": "?"})
    case("a grant that does not say its topic", [jobs, dead, pub(ops, topic=None)], want={"jobs": "?", "jobs-dead": "?"})
    case("a grant without a role", [jobs, pub(ops, None)], want={"jobs": "?"})
    case("a grant without a member", [jobs, pub(None)], want={"jobs": "?"})
    case("a whole policy of null", [jobs, pub(None, "text", "policy")], want={"jobs": "?"})
    for what, r in (("a bucket notification", res("google_storage_notification", "n", topic="//pubsub.googleapis.com/" + full_topic("jobs"))), ("by its short name", res("google_storage_notification", "n", topic="jobs")),
                    ("a sink", res("google_logging_project_sink", "n", project=P, destination="pubsub.googleapis.com/" + full_topic("jobs")))):
        case("a topic is named: " + what, [jobs, dead, r], want={"jobs": "?", "jobs-dead": "-"})
    case("its own ingestion", [topic("jobs", ingestion_data_source_settings=[{"cloud_storage": [{"bucket": "b"}]}])], want={"jobs": "?"})
    case("a dashboard names it", [jobs, res("google_monitoring_dashboard", "n", dashboard_json=full_topic("jobs"))], want={"jobs": "-"})
    case("dead letters", [jobs, dead, api, subscription("s", full_topic("jobs"), dead=full_topic("jobs-dead")), subscription("t", full_topic("jobs-dead"), host), pub("allUsers")],
         want={"to jobs": "jobs-dead", "to jobs-dead": "api", "jobs-dead": "-", "0 api": "unmet"})
    case("dead letters of another topic", [dead, api, subscription("s", full_topic("gone"), dead=full_topic("jobs-dead")), subscription("t", full_topic("jobs-dead"), host)], want={"jobs-dead": "?", "0 api": "not decided"})
    case("dead letters to nowhere said", [jobs, subscription("s", full_topic("jobs"), dead="null")], want={"jobs": "?"})
    case("a pull subscription", [jobs, *network(), machine("back", email("run"), False), subscription("s", full_topic("jobs")),
                                 grant("g", SUB, "roles/pubsub.subscriber", run, "policy", subscription="s", project=P)], want={"to jobs": "back"})
    case("a right to receive on the project", [jobs, *network(), machine("back", email("run"), False), subscription("s", full_topic("jobs")),
                                               grant("g", "google_project", "roles/pubsub.subscriber", run, project=P)], want={"to jobs": "-"})
    return out


# What a random run and the states by hand have to decide at least once.
ROWS = """row: run.routes.invoke|row: run.services.setIamPolicy|row: an update that opens the ingress|row: cloudfunctions.functions.call alone
row: cloudfunctions.functions.invoke alone|row: pubsub.topics.publish|row: pubsub.topics.setIamPolicy|role: predefined, and not in the map
role: custom, and its content is not known|grant: a condition is not read|grant: a policy that is null or no JSON
service: a grant on v1|service: a grant on v2|service: a grant on v1 of a function|service: a grant on v2 of a function|service: a grant on v2, perhaps
service: a grant on v2 of a function, perhaps|service: a grant on cloudfunctions2_function|service: a grant on project|service: a grant on project, perhaps
service: a grant on folder|service: a grant on folder, perhaps|service: a grant on organization|topic: a grant on pubsub_topic|topic: a grant on project|topic: a grant on folder
service: a grant that does not say its role|service: a grant that does not say its member|service: a grant that does not say its target|service: a grant that does not say its policy
topic: a grant that does not say its role|topic: a grant that does not say its member|topic: a grant that does not say its target|topic: a grant that does not say its policy
open: invoker_iam_disabled|open: a grant to allUsers|open: a grant to allAuthenticatedUsers|ingress: open, all|ingress: open, null|ingress: open, another word|ingress: open, balanced|ingress: open, only
function: anyone on the function itself|topic: anyone|iap: on the service|who: deleted|who: parts run as the account|who: parts run as the account, by the default grant
who: an account of a push subscription|who: an account of an event trigger|who: an account of an Eventarc trigger|who: an account that no part runs as
who: an account that no part runs as, by the default grant|who: an account of another project|who: an account that Google manages|who: a user|who: a group|who: a domain|who: a federated identity
who: another form|who: a part that is given a key|default account: an authoritative binding leaves it out|default account: nothing of the state shows it
acts: a grant on the account|acts: a grant on the account, that does not say all|acts: a grant on its project|acts: a grant on a folder|acts: a key|acts: a key, that does not say of which account
acts: a resource that holds the email|acts: the account itself, or a deleted member|address: a host of a service|address: a host of a service, with a tag|address: the url of a function
address: another cloudfunctions.net|address: by the number of the project|address: another run.app|address: a domain mapping|address: a host that nothing explains
push: a topic of the state|push: a topic that is not in the state|push: a topic that the state does not say|push: an address that may be of the service|push: no endpoint
event trigger: a topic of the state|event trigger: another|eventarc: a topic of the state|eventarc: another source|eventarc: perhaps to the service|eventarc: a service that it does not say
eventarc: no destination|eventarc: a function|name: its host|name: its host by the number|name: its full name|name: its name of the API of v1|name: its mapped domain|name: a run.app that may be its
name: its short name|name: a null where a short name stands|name: a document that is not read|name: a resource that calls nothing
endpoint group: cloud_run|endpoint group: cloud_run of a function|endpoint group: cloud_function|endpoint group: a url_mask|endpoint group: a name that is null
load balancer: it lets somebody in|load balancer: a service that is not open|load balancer: an ingress that keeps it out|load balancer: IAP|load balancer: IAP on the backend service
topic: ingestion settings|topic: named in full|topic: named by its short name|dead letters: of a topic of the state|dead letters: from a topic outside the state
dead letters: to a topic that the state does not say|pull: a part that receives
row: who sets the policy of the project|row: who sets the policy of a folder|row: who sets the policy of the organization|acts: who sets the policy of what the account lies in
row: an ID token of an account that may call|row: pubsub.topics.update|row: pubsub.subscriptions.update on the subscription|row: pubsub.subscriptions.update on what it lies in
entitlement: on a service|entitlement: on a function|entitlement: on a topic|entitlement: on an account that may call|entitlement: does not say its roles or its parent
load balancer: IAP on the backend service, not open|name: a function of Firebase Hosting|endpoint group: serverless_deployment|endpoint group: serverless_deployment without a name
push: the audience is another service
failover: the backend service is of one region|failover: the backend service is of a classic load balancer|failover: a classic rule leads to it|failover: IAP is on it|failover: by service health
failover: no service health, a tag|failover: no service health, a mask|failover: no service health, a service that the state does not show|failover: no service health, a function|failover: no service health, no probe
failover: no service health, no probe on the container with ports|failover: no service health, no instance that always runs|failover: no service health, traffic to an older revision|failover: no outlier detection
failover: outlier detection that enforces nothing|failover: outlier detection that does not say its share|failover: outlier detection whose share covers no region
failover: outlier detection whose share covers some of the regions|failover: outlier detection whose share covers all but one"""
WANTED = [row for line in ROWS.splitlines() for row in line.split("|")]


def self_check():
    wrong, hits = 0, collections.Counter()
    found = cases()
    for what, resources, want in found:
        words = {r for r in resources if isinstance(r, str)}
        rs = [project(P, "no number" not in words, "10" if "folder 10" in words else None, "900" if "organization" in words else None)]
        rs += [] if "with editors" in words else [without_editor()]
        rs += [r for r in resources if not isinstance(r, str)]
        if len({r["address"] for r in rs}) != len(rs):
            raise AssertionError((what, "an address is there twice"))
        reading = Reading(rs)
        hits.update(reading.hits)
        named = {**{r["values"]["name"]: r["address"] for r in rs if r["address"] in reading.parts}, **{t.name: t.address for t in reading.topics}}
        short = {a: n for n, a in named.items()}
        for asked, answer in want.items():
            asks, _, rest = asked.partition(" ")
            if asks in ("0", "1"):
                got = reading.verdict(named[rest], int(asks))
            elif asks == "to":
                got, answer = {short[a] for a in reading.at[named[rest]].to}, set(answer.split()) - {"-"}
            elif asks == "deed":
                member, _, c = rest.rpartition(" ")
                got, answer = {d + ("" if p else "~") for d, p in reading.deeds[member, named[c]].items()}, set(answer.split())
                if "grant~" not in answer:  # the memo does not say when a `grant` is proven
                    got = {g.replace("grant~", "grant") for g in got}
            elif asked == "needs":
                got = "all" if reading.all_needed else str(*reading.needs.values())
            elif asked == "lb":
                got = "yes" if any(reading.forwards.values()) else "no"
            else:
                c = reading.at[named[asked]]
                got = {"ALL"} if c.all else {short.get(w, w) for w in c.senders} | ({"?"} if c.unread else set())
                answer = set(answer.split()) - {"-"}
            if got != answer:
                wrong += 1
                print(f"  FAIL {what}: {asked} is {got}, not {answer}  {reading.at[named[asked]].why if asked in named else ''}")
    never = [r for r in WANTED if not hits[r]]
    for row in never:
        print(f"  FAIL no state by hand decides: {row}")
    print(f"gcp.py: {len(found)} states by hand, {sum(len(w) for _, _, w in found)} answers, {wrong} wrong, {len(never)} rows of {len(WANTED)} never decided")
    return 1 if wrong or never else 0


# ---- the run ---------------------------------------------------------------------------------------------
SEEN = ["channel of a service: open", "channel of a service: unread", "channel of a service: closed, with senders", "channel of a function: open", "channel of a topic: open",
        "by the reading, resistsCompromise 0: met", "by the reading, resistsCompromise 0: unmet", "by the reading, resistsCompromise 0: not decided",
        "by the reading, resistsCompromise 1: met", "by the reading, resistsCompromise 1: unmet", "by the reading, resistsCompromise 1: not decided",
        *(f"more: one {x}" for x in ("grant", "service", "eventarc", "balance", "key", "mention"))]


def main():
    args = sys.argv[1:]
    take = lambda flag, default: args[args.index(flag) + 1] if flag in args else default
    if "--self-check" in args:
        sys.exit(self_check())
    if "--show" in args:
        draw = Draw(int(take("--show", 0)))
        reading = Reading(draw.out)
        print(json.dumps(state(draw.out, draw.outputs), indent=1))
        for c in reading.channels:
            print(f"{c.address}: {status(c)}; {sorted(c.senders)}" + ("" if c.is_service else f" to {sorted(c.to)}"), *("\n    " + w for w in sorted(set(c.why))), file=sys.stderr)
        sys.exit(0)
    alone = "--reading" in args
    binary = None if alone else os.path.abspath(next(a for a in args if not a.startswith("--")))
    seeds, start, jobs, command = int(take("--seeds", 4000)), int(take("--first", 0)), int(take("--jobs", 6)), take("--ask", "verify")
    narrowed = [x for x in take("--narrow", "").split(",") if x]
    assert set(narrowed) <= set(CHOICES), sorted(CHOICES)
    keep = take("--keep", "")
    tmp = keep or tempfile.mkdtemp(prefix="p54d-gcp")
    os.makedirs(tmp, exist_ok=True)
    work = search if "--search" in args else one
    with cf.ProcessPoolExecutor(jobs) as ex:
        rows = list(ex.map(work, [binary] * seeds, [command] * seeds, [tmp] * seeds, range(start, start + seeds), [narrowed] * seeds, chunksize=8))
    hits, count, wrong = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    for seed, h, c, bad in rows:
        hits.update(h)
        count.update(c)
        for how, kind, text in bad:
            wrong[how, kind].append((seed, text))
    whole = work is one and seeds >= 4000
    if work is one:
        for row in WANTED + sorted(set(hits) - set(WANTED)):
            print(f"  {hits[row]:6}  {row}")
    for row in sorted(count):
        print(f"  {count[row]:6}  {row}")
    if work is one:
        for text in LISTED.values():
            n = sum(x for row, x in count.items() if row.startswith("excepted, in the reading: " if alone else "excepted: ") and text in row)
            print(f"  {n:6}  exception {text}")
    # The reading of that row is the one that `--narrow idle-default` leaves out.
    left_out = {"who: an account that no part runs as, by the default grant"} if "idle-default" in narrowed else set()
    never = [r for r in WANTED if not hits[r] and r not in left_out] + [r for r in SEEN if not count[r]] if whole else []
    for row in never:
        print(f"  FAIL never seen: {row}")
    for how in (HARMLESS, DANGEROUS):
        for (_, kind), found in sorted(((k, f) for k, f in wrong.items() if k[0] == how), key=lambda x: len(x[1])):
            print(f"  {how} {kind}: {len(found)}")
            for seed, text in found[:4]:
                print(f"    --first {seed} --seeds 1: {text[:1500]}")
    states = {how: len({s for (h, _), f in wrong.items() if h == how for s, _ in f}) for how in (HARMLESS, DANGEROUS)}
    print(f"gcp.py: {seeds} states, {sum(hits.values())} decisions of the memo, {states[DANGEROUS]} states with a dangerous difference, {states[HARMLESS]} with a harmless one"
          + (f"; read narrower: {', '.join(narrowed)}" if narrowed else ""))
    if not keep and not wrong:
        shutil.rmtree(tmp, ignore_errors=True)
    elif wrong and binary:
        print(f"  the states and models are in {tmp}")
    sys.exit(1 if states[DANGEROUS] or never else 0)


if __name__ == "__main__":
    main()
