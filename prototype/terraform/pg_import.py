"""S3c prototype (docs/compromise.md, S3c): Pub/Sub topics, Cloud Run services and functions, and
who may publish.

Reads a state and the output `infracle import terraform` gives for it today, and writes the output
S3c would give:

- a Pub/Sub topic is a channel: a `Component` of type "topic", `scope: "global"`, with `senders`
  (or `sendersAll`) from the IAM grants on the topic and on its project, and `deliversTo` the role
  of its readers, `<Topic>Readers`;
- the readers of a topic are what its subscriptions deliver to: the Cloud Run service or function
  a push subscription calls, the function whose event trigger names the topic, the dead-letter
  topic of a subscription. A subscription to BigQuery or Cloud Storage, or a push to a URL that is
  no service of the state, delivers outside the state and leaves a note;
- a Cloud Run service is a `CloudRun`, a function a `CloudFunctions`, in its region, attached to
  no network: a message reaches them though no route does (S3a への追加);
- a part may publish when the service account it runs as (an instance's `service_account`, a
  service's `template.service_account`, a function's `service_config.service_account_email`)
  holds a role that publishes, on the topic or on its project. `allUsers` and
  `allAuthenticatedUsers` make `sendersAll`; a service account of another project is a part of its
  own that an attacker may take over; a service agent is the platform and sends nothing of its
  own;
- the notes: a grant with a condition, a role whose content is not known, a service account that
  may publish and that no part runs as, a delivery outside the state, a topic or a pull
  subscription with no reader in the state, a service the Internet may call.

The readings are those the design chose (docs/compromise.md, S3c); flags give the others, so the
example can compare them:

  --no-pull      a pull subscription has no reader in the state (default: a part that may consume
                 the subscription, by a grant on the subscription itself, reads it)
  --pull-project the same as the default, by a grant on the project as well
  --all-roles    a predefined role this reading does not know publishes (default: it does not)
  --subs         a subscription is a channel of its own, `senders: []`, between its topic and its
                 readers (default: folded into its topic)
  --people-note  a person or a group (`user:`, `group:`, `domain:`) leaves a note only (default: a
                 part of its own that an attacker may take over)

usage: python3 pg_import.py [flags] STATE GENERATED > EXPECTED
"""
import json
import re
import sys

args = [a for a in sys.argv[1:] if not a.startswith("--")]
flags = {a for a in sys.argv[1:] if a.startswith("--")}
PULL = "--no-pull" not in flags
PULL_PROJECT = "--pull-project" in flags
ALL_ROLES = "--all-roles" in flags
SUBS = "--subs" in flags
PEOPLE_NOTE = "--people-note" in flags

state = json.load(open(args[0]))
lines = open(args[1]).read().splitlines()
res = state["values"]["root_module"]["resources"]
res = [r for r in res if r.get("mode", "managed") == "managed"]

# The predefined roles that hold each permission, from the rows for `pubsub.topics.publish` and
# `pubsub.subscriptions.consume` of https://docs.cloud.google.com/iam/docs/roles-permissions/pubsub
# (read 2026-12-07), service agents' roles left out: a role whose id ends in `serviceAgent` or
# `ServiceAgent` is read as holding both (the rows list 36 and 16 of them).
PUBLISH = {"roles/admin", "roles/owner", "roles/writer", "roles/editor",
           "roles/cloudbuild.builds.builder", "roles/firebaserules.system", "roles/pubsub.admin",
           "roles/pubsub.editor", "roles/pubsub.publisher", "roles/composer.worker",
           "roles/iam.dataScientist", "roles/iam.devOps", "roles/run.sourceDeveloper",
           "roles/storagetransfer.transferAgent"}
CONSUME = {"roles/admin", "roles/owner", "roles/writer", "roles/editor", "roles/pubsub.admin",
           "roles/pubsub.editor", "roles/pubsub.subscriber", "roles/composer.worker",
           "roles/iam.dataScientist", "roles/iam.devOps", "roles/run.sourceDeveloper",
           "roles/storagetransfer.transferAgent"}
PERM = {"publish": "pubsub.topics.publish", "consume": "pubsub.subscriptions.consume"}
TABLE = {"publish": PUBLISH, "consume": CONSUME}

notes = []


def note(text):
    if text not in notes:
        notes.append(text)


def of_type(*types):
    return [r for r in res if r["type"] in types]


def camel(s):
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", s) if p)


# The declaration names of today's output, by label (the terraform address).
decl_by_label = {}
for l in lines:
    m = re.match(r'const (\w+): \w+ = \{ label: "((?:[^"\\]|\\.)*)"', l)
    if m:
        decl_by_label[m.group(2).replace('\\"', '"')] = m.group(1)
taken = set(decl_by_label.values())


def base_name(r):
    ty = r["type"]
    for front in ("google_compute_", "google_"):
        if ty.startswith(front):
            ty = ty[len(front):]
            break
    name = camel(ty) + camel(r["name"])
    if "index" in r:
        name += camel(str(r["index"]))
    return name


names = {}


def name_of(address_or_r):
    r = address_or_r if isinstance(address_or_r, dict) else by_address[address_or_r]
    a = r["address"]
    if a in decl_by_label:
        return decl_by_label[a]
    if a not in names:
        base = base_name(r)
        n, i = base, 2
        while n in taken:
            n, i = f"{base}{i}", i + 1
        taken.add(n)
        names[a] = n
    return names[a]


by_address = {r["address"]: r for r in res}


def topic_key(value, project):
    """A topic's full name: a short name is in `project`, the project of the resource naming it."""
    if value.startswith("projects/"):
        return value
    return f"projects/{project}/topics/{value}"


def sub_key(value, project):
    if value.startswith("projects/"):
        return value
    return f"projects/{project}/subscriptions/{value}"


def project_of(key):
    return key.split("/")[1]


topics = of_type("google_pubsub_topic")
topic_by_key = {topic_key(t["values"]["name"], t["values"].get("project")): t for t in topics}
subs = of_type("google_pubsub_subscription")
runs = of_type("google_cloud_run_v2_service")
funcs = of_type("google_cloudfunctions2_function")
instances = of_type("google_compute_instance")
custom = {r["values"]["id"]: r for r in of_type("google_project_iam_custom_role")}
accounts = {r["values"]["email"]: r for r in of_type("google_service_account")}

# ---- who runs as each service account --------------------------------------------------------

runs_as = {}  # email -> [address]
for i in instances:
    for sa in i["values"].get("service_account") or []:
        if sa.get("email"):
            runs_as.setdefault(sa["email"], []).append(i["address"])
for s in runs:
    email = (s["values"].get("template") or [{}])[0].get("service_account")
    if email:
        runs_as.setdefault(email, []).append(s["address"])
for f in funcs:
    email = (f["values"].get("service_config") or [{}])[0].get("service_account_email")
    if email:
        runs_as.setdefault(email, []).append(f["address"])

# ---- grants ------------------------------------------------------------------------------------

# (scope, role, member, condition, owner): scope is ("topic", key), ("subscription", name) or
# ("project", id).
grants = []


def add(scope, role, members, condition, owner):
    for m in members:
        grants.append((scope, role, m, condition, owner))


def cond(v):
    c = v.get("condition") or []
    return c[0] if c else None


for r in res:
    t, v = r["type"], r["values"]
    if t == "google_pubsub_topic_iam_member":
        add(("topic", topic_key(v["topic"], v.get("project"))), v["role"], [v["member"]], cond(v), r["address"])
    elif t == "google_pubsub_topic_iam_binding":
        add(("topic", topic_key(v["topic"], v.get("project"))), v["role"], v["members"], cond(v), r["address"])
    elif t == "google_pubsub_topic_iam_policy":
        for b in json.loads(v["policy_data"]).get("bindings", []):
            add(("topic", topic_key(v["topic"], v.get("project"))), b["role"], b["members"], b.get("condition"), r["address"])
    elif t == "google_pubsub_subscription_iam_member":
        add(("subscription", sub_key(v["subscription"], v.get("project"))), v["role"], [v["member"]], cond(v), r["address"])
    elif t == "google_pubsub_subscription_iam_binding":
        add(("subscription", sub_key(v["subscription"], v.get("project"))), v["role"], v["members"], cond(v), r["address"])
    elif t == "google_project_iam_member":
        add(("project", v["project"]), v["role"], [v["member"]], cond(v), r["address"])
    elif t == "google_project_iam_binding":
        add(("project", v["project"]), v["role"], v["members"], cond(v), r["address"])


def role_does(role, what, owner):
    """Whether `role` allows `what` ("publish" or "consume")."""
    if role in TABLE[what] or role.lower().endswith("serviceagent"):
        return True
    if role in custom:
        return PERM[what] in custom[role]["values"]["permissions"]
    if role.startswith("roles/"):
        return ALL_ROLES
    note(f"{owner}: the content of {role} is not in the state; read as allowing {PERM[what]}")
    return True


def holders(what, applies):
    """The members of the grants that allow `what` where `applies(scope)` holds, each with the
    grant it comes from."""
    out = []
    for scope, role, member, condition, owner in grants:
        if not applies(scope) or not role_does(role, what, owner):
            continue
        if condition:
            note(f"{owner}: the condition {condition.get('title', '')} is not read; read as granting {role} to {member}")
        out.append((member, owner))
    return out


# The projects of the state: a service account `@<project>.iam.gserviceaccount.com` of one of them
# is the state's own. A Compute Engine default account (`<number>-compute@developer...`) is read as
# the state's own too: the state does not give a project's number.
projects = {r["values"]["project"] for r in res if isinstance(r["values"].get("project"), str)}
# Accounts Google manages for its services: service agents (`...@gcp-sa-<service>.iam...`, the
# writers of log sinks among them) and the older Google APIs and system accounts. The platform
# itself: a delivery they make is read on the readers' side.
GOOGLE = re.compile(r"@(gcp-sa-[a-z0-9-]+\.iam\.gserviceaccount\.com|cloudservices\.gserviceaccount\.com|system\.gserviceaccount\.com)$")
externals = {}  # member -> [channel addresses]
unrun = {}  # member -> (owner, [channel addresses])


def own(email):
    domain = email.split("@")[-1]
    return any(domain == f"{p}.iam.gserviceaccount.com" for p in projects) or \
        email.endswith("-compute@developer.gserviceaccount.com")


def read_member(member, channel, owner, parts, outside):
    """Adds what `member` means: the parts that run as it to `parts`, a member outside the state an
    attacker may take over to `outside`. Returns True when it means anyone."""
    if member in ("allUsers", "allAuthenticatedUsers"):
        return True
    kind, _, who = member.partition(":")
    if kind == "serviceAccount":
        if who in runs_as:
            parts.update(runs_as[who])
        elif GOOGLE.search(who):
            pass
        elif own(who):
            unrun.setdefault(member, (accounts[who]["address"] if who in accounts else member, []))[1].append(channel)
        else:
            outside.add(member)
    elif kind in ("user", "group", "domain"):
        if PEOPLE_NOTE:
            unrun.setdefault(member, (member, []))[1].append(channel)
        else:
            outside.add(member)
    else:
        note(f"{owner}: the member {member} is not read")
    return False


# ---- readers -------------------------------------------------------------------------------------

def service_at(url):
    for s in runs:
        for u in [s["values"].get("uri")] + (s["values"].get("urls") or []):
            if u and (url == u or url.startswith(u + "/")):
                return s["address"]
    for f in funcs:
        for u in [f["values"].get("url"), (f["values"].get("service_config") or [{}])[0].get("uri")]:
            if u and (url == u or url.startswith(u + "/")):
                return f["address"]
    return None


readers = {t["address"]: [] for t in topics}  # topic -> reader addresses (subscriptions if SUBS)
sub_readers = {s["address"]: [] for s in subs}
for s in subs:
    v = s["values"]
    t = topic_by_key.get(topic_key(v["topic"], v.get("project")))
    if t is None:
        note(f"{s['address']}: the topic {v['topic']} is not in the state")
        continue
    got = []
    push = (v.get("push_config") or [{}])[0].get("push_endpoint")
    if push:
        a = service_at(push)
        if a:
            got.append(a)
        else:
            note(f"{s['address']}: pushes to {push}, outside the state")
    elif v.get("bigquery_config"):
        note(f"{s['address']}: delivers to the BigQuery table {v['bigquery_config'][0]['table']}, outside the state")
    elif v.get("cloud_storage_config"):
        note(f"{s['address']}: delivers to the bucket {v['cloud_storage_config'][0]['bucket']}, outside the state")
    else:
        key = sub_key(v["name"], v.get("project"))
        found = set()
        if PULL:
            for member, owner in holders("consume", lambda sc: sc == ("subscription", key)
                                         or (PULL_PROJECT and sc == ("project", project_of(key)))):
                if member.startswith("serviceAccount:") and member[15:] in runs_as:
                    found.update(runs_as[member[15:]])
        got.extend(sorted(found, key=lambda a: [r["address"] for r in res].index(a)))
        if not found:
            note(f"{s['address']}: a pull subscription; a reader that pulls it is not in the state")
    dl = (v.get("dead_letter_policy") or [{}])[0].get("dead_letter_topic")
    if dl:
        d = topic_by_key.get(topic_key(dl, v.get("project")))
        if d:
            got.append(d["address"])
        else:
            note(f"{s['address']}: forwards to the dead-letter topic {dl}, outside the state")
    if SUBS:
        sub_readers[s["address"]] = got
        readers[t["address"]].append(s["address"])
    else:
        for a in got:
            if a not in readers[t["address"]]:
                readers[t["address"]].append(a)
for f in funcs:
    for et in f["values"].get("event_trigger") or []:
        if et.get("pubsub_topic"):
            t = topic_by_key.get(topic_key(et["pubsub_topic"], f["values"].get("project")))
            if t is None:
                note(f"{f['address']}: triggered by {et['pubsub_topic']}, outside the state")
            elif f["address"] not in readers[t["address"]]:
                readers[t["address"]].append(f["address"])

# ---- senders -------------------------------------------------------------------------------------

order = {r["address"]: i for i, r in enumerate(res)}
fulfils = {}
decls = []
senders_of = {}
for t in topics:
    key = topic_key(t["values"]["name"], t["values"].get("project"))
    parts, outside, anyone = set(), set(), False
    for member, owner in holders("publish", lambda sc: sc == ("topic", key) or sc == ("project", project_of(key))):
        anyone |= read_member(member, t["address"], owner, parts, outside)
    me = name_of(t)
    fields = [f'label: "{t["address"]}"', 'type: "topic"', 'scope: "global"']
    if anyone:
        # `sendersAll` already lets anyone publish: a member outside the state adds no part (S3b).
        fields.append("sendersAll: true")
    else:
        for m in outside:
            externals.setdefault(m, []).append(t["address"])
        senders_of[t["address"]] = (parts, outside)
        fields.append("senders: SENDERS")
    if readers[t["address"]]:
        fields.append(f"deliversTo: [{me}Readers]")
        for a in readers[t["address"]]:
            fulfils.setdefault(a, []).append(f"{me}Readers")
    else:
        fields.append("deliversTo: []")
        note(f"{t['address']}: no subscription in the state delivers the topic")
    fields.append(f'terraform: "{t["address"]}"')
    decls.append((t["address"], fields))
if SUBS:
    for s in subs:
        me = name_of(s)
        fields = [f'label: "{s["address"]}"', 'type: "queue"', 'scope: "global"', "senders: []"]
        if sub_readers[s["address"]]:
            fields.append(f"deliversTo: [{me}Readers]")
            for a in sub_readers[s["address"]]:
                fulfils.setdefault(a, []).append(f"{me}Readers")
        else:
            fields.append("deliversTo: []")
        fields.append(f'terraform: "{s["address"]}"')
        decls.append((s["address"], fields))

def principal_base(member):
    who = member.partition(":")[2]
    local, _, domain = who.partition("@")
    return "Principal" + camel(local) + camel(domain.split(".")[0])


principal = {}
for m in sorted(externals):
    base = principal_base(m)
    n, i = base, 2
    while n in taken:
        n, i = f"{base}{i}", i + 1
    taken.add(n)
    principal[m] = n
for address, fields in decls:
    if address in senders_of:
        parts, outside = senders_of[address]
        sn = sorted([name_of(p) for p in parts] + [principal[m] for m in outside])
        fields[fields.index("senders: SENDERS")] = f"senders: [{', '.join(sn)}]"

out = []
for address, fields in decls:
    if address in fulfils:
        fields.insert(-1, f"fulfils: [{', '.join(fulfils[address])}]")
    out.append(f"const {name_of(address)}: Component = {{ {', '.join(fields)} }}")
for t in topics + (subs if SUBS else []):
    lst = readers.get(t["address"]) if t in topics else sub_readers[t["address"]]
    if lst:
        out.append(f'const {name_of(t)}Readers: Role = {{ label: "{t["address"]} (readers)", needs: 1 }}')

# ---- Cloud Run services and functions ----------------------------------------------------------

region_name = {}
for l in lines:
    m = re.match(r'const (\w+): Region = \{ label: "(.*?)"', l)
    if m:
        region_name[m.group(2)] = m.group(1)
new_regions = []


def region(loc):
    if loc not in region_name:
        region_name[loc] = camel(loc)
        new_regions.append(f'const {camel(loc)}: Region = {{ label: "{loc}" }}')
    return region_name[loc]


for s in runs + funcs:
    v = s["values"]
    fields = [f'label: "{s["address"]}"', f"in: {region(v['location'])}"]
    if fulfils.get(s["address"]):
        fields.append(f"fulfils: [{', '.join(fulfils[s['address']])}]")
    fields.append(f'terraform: "{s["address"]}"')
    ty = "CloudRun" if s in runs else "CloudFunctions"
    out.append(f"const {name_of(s)}: {ty} = {{ {', '.join(fields)} }}")
    ingress = v.get("ingress") if s in runs else (v.get("service_config") or [{}])[0].get("ingress_settings")
    if ingress in ("INGRESS_TRAFFIC_ALL", "ALLOW_ALL"):
        note(f"{s['address']}: ingress {ingress} lets the Internet call the service; that path is not modeled")

for member, name in sorted(principal.items(), key=lambda kv: kv[1]):
    out.append(f'const {name}: Component = {{ label: "{member}", type: "external", '
               f'scope: "external", attaches: [Internet], compromisable: true }}')
    note(f"{name}: {member} may publish to {', '.join(sorted(set(externals[member])))}; read as a part an attacker may take over")
for member, (owner, chans) in unrun.items():
    note(f"{owner}: may publish to {', '.join(sorted(set(chans)))}; no part of the state runs as {member}")

# ---- assemble ----------------------------------------------------------------------------------

READ = {"google_pubsub_topic", "google_pubsub_subscription", "google_pubsub_topic_iam_member",
        "google_pubsub_topic_iam_binding", "google_pubsub_topic_iam_policy",
        "google_pubsub_subscription_iam_member", "google_pubsub_subscription_iam_binding",
        "google_project_iam_member", "google_project_iam_binding", "google_project_iam_custom_role",
        "google_cloud_run_v2_service", "google_cloudfunctions2_function", "google_service_account"}
lines = [l for l in lines if not (l.startswith("// not modeled:") and
                                  l.rsplit("(", 1)[1].rstrip(")") in READ)]
header = lines[0]
imports = [l for l in lines if l.startswith("import ")]
decls_today = [l for l in lines if l.startswith("const ")]
comments = [l for l in lines if l.startswith("// note:") or l.startswith("// not modeled:")]
regions = [l for l in decls_today if re.match(r"const \w+: Region = ", l)]
rest = [l for l in decls_today if l not in regions]
label = lambda l: re.search(r'label: "(.*?)"', l).group(1)
decls_all = sorted(regions + new_regions, key=label) + rest
# A part today's output declares (an instance) that reads a channel: its `fulfils` gains the
# readers roles, after the ones it has.
for i, l in enumerate(decls_all):
    a = label(l).replace('\\"', '"')
    if a in fulfils and a not in names:
        add_roles = ", ".join(fulfils[a])
        if " fulfils: [" in l:
            l = re.sub(r"( fulfils: \[[^\]]*)\]", lambda m: m.group(1) + ", " + add_roles + "]", l, count=1)
        else:
            l = l.replace(', terraform: "', f', fulfils: [{add_roles}], terraform: "', 1)
        decls_all[i] = l
if externals and not any(l.startswith("const Internet: Network = ") for l in decls_all):
    places = [i for i, l in enumerate(decls_all) if re.match(r"const \w+: (Region|Zone|Domain) = ", l)]
    at = places[-1] + 1 if places else 0
    decls_all[at:at] = ['const Internet: Network = { label: "インターネット" }']
decls_all += out
want = ({"CloudRun"} if runs else set()) | ({"CloudFunctions"} if funcs else set())
if want:
    g = next((i for i, l in enumerate(imports) if l.endswith('from "gcp"')), None)
    if g is None:
        imports.append(f'import {{ {", ".join(sorted(want))} }} from "gcp"')
    else:
        m = re.match(r'import \{ (.*) \} from "gcp"', imports[g])
        imports[g] = f'import {{ {", ".join(sorted(set(m.group(1).split(", ")) | want))} }} from "gcp"'
notes.sort(key=lambda n: order.get(n.split(": ", 1)[0], len(res)))
at = next((i for i, l in enumerate(comments) if l.startswith("// not modeled:")), len(comments))
comments[at:at] = [f"// note: {n}" for n in notes]
result = [header] + imports + [""] + decls_all
if comments:
    result += [""] + comments
sys.stdout.write("\n".join(result) + "\n")
