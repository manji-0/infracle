"""S3b prototype (docs/compromise.md, S3b): queues, topics, Lambda functions and who may send.

Reads a state and the output `infracle import terraform` gives for it today, and writes the output
S3b must give:

- an SQS queue and an SNS topic are channels: `Component`s of type "queue" and "topic" in the
  region of their ARN, with `deliversTo` the role of their readers and `senders` (or
  `sendersAll`) from the IAM policies;
- a Lambda function is a `Lambda` in the region, attached to the subnets of its `vpc_config`
  and guarded by its groups, and fulfils the readers role of every channel that delivers to it;
- the readers of a queue are the functions of its event source mappings; the readers of a topic
  are the queues and functions of its subscriptions. The role is `<Channel>Readers`;
- a part may send when the role it takes (an instance's profile, a function's role) has a policy
  that allows the send action on the channel's ARN and none that denies it; a resource policy
  adds what it allows: `sendersAll` for any principal with no condition (or a condition this
  reading does not know), a component of its own for another account;
- the notes: a role that may send and that no part of the state takes, a managed policy whose
  content is not known, a condition not read, a subscription that delivers outside the state, a
  queue with no reader.

Every rule is in docs/compromise.md (S3b); this script is the oracle of qsecure.expected.infra.
It edits today's output, which writes the functions' groups and the region already.

usage: python3 q_import.py STATE GENERATED > EXPECTED
"""
import fnmatch
import json
import re
import sys

state = json.load(open(sys.argv[1]))
lines = open(sys.argv[2]).read().split("\n")
res = state["values"]["root_module"]["resources"]
by_addr = {r["address"]: r for r in res}
notes = []


def note(n):
    if n not in notes:
        notes.append(n)


def of_type(t):
    return [r for r in res if r["type"] == t]


def name_of(address):
    """The declaration name today's generator gives a resource (`SecurityGroupWorker`)."""
    t, n = address.split(".", 1)
    words = t.removeprefix("aws_").split("_") + re.split(r"[^A-Za-z0-9]+", n)
    return "".join(w[:1].upper() + w[1:] for w in words if w)


def decl_name(address):
    """The name of the declaration whose `terraform` is `address` in today's output."""
    for l in lines:
        m = re.match(r'const (\w+): .*terraform: "(.*)" \}$', l)
        if m and m.group(2).replace('\\"', '"') == address:
            return m.group(1)
    return None


def as_list(x):
    return x if isinstance(x, list) else [x]


# AWS managed policies whose content this reading knows, from the AWS Managed Policy Reference
# (https://docs.aws.amazon.com/aws-managed-policy/latest/reference/<name>.html, read 2026-12-06).
# Only the statements that can allow or deny a send.
MANAGED = {
    "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole": [],
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole": [],
    "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole": [],
    "arn:aws:iam::aws:policy/AmazonSQSFullAccess": [
        {"Effect": "Allow", "Action": ["sqs:*"], "Resource": "*"}],
    "arn:aws:iam::aws:policy/AmazonSNSFullAccess": [
        {"Effect": "Allow", "Action": "sns:*", "Resource": "*"}],
}
SEND = {"aws_sqs_queue": "sqs:SendMessage", "aws_sns_topic": "sns:Publish"}
# Condition keys that limit a grant to an AWS service sending on behalf of a resource: the
# service delivers through a subscription, which this reading reads instead.
# (https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html; aws:SourceOwner is
# SNS's older key, https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html).
SOURCE_KEYS = {"aws:sourcearn", "aws:sourceaccount", "aws:sourceorgid", "aws:sourceorgpaths",
               "aws:sourceowner"}


def matches(pattern, value, case):
    if not case:
        pattern, value = pattern.lower(), value.lower()
    return fnmatch.fnmatchcase(value, pattern)


def applies(st, action, arn):
    """Whether a statement's actions and resources cover the send of `action` to `arn`."""
    if "Action" in st:
        act = any(matches(a, action, False) for a in as_list(st["Action"]))
    else:
        act = not any(matches(a, action, False) for a in as_list(st.get("NotAction", [])))
    if "Resource" in st:
        rsc = any(matches(r, arn, True) for r in as_list(st["Resource"]))
    elif "NotResource" in st:
        rsc = not any(matches(r, arn, True) for r in as_list(st["NotResource"]))
    else:
        rsc = True  # a resource policy's statement may leave the resource out
    return act and rsc


def statements(policy):
    if not policy:
        return []
    doc = json.loads(policy) if isinstance(policy, str) else policy
    return as_list(doc.get("Statement", []))


# ---- roles and their policies ------------------------------------------------------------------

roles = {r["values"]["name"]: r for r in of_type("aws_iam_role")}
customer = {r["values"]["arn"]: r for r in of_type("aws_iam_policy")}


def policies_of(role_name):
    """(where, statements) of every policy of a role: inline, then attached."""
    r = roles[role_name]
    v = r["values"]
    inline = {p["name"]: p["policy"] for p in v.get("inline_policy") or []}
    attached = set(v.get("managed_policy_arns") or [])
    for p in of_type("aws_iam_role_policy"):
        if p["values"]["role"] == role_name:
            inline.setdefault(p["values"]["name"], p["values"]["policy"])
    for a in of_type("aws_iam_role_policy_attachment"):
        if a["values"]["role"] == role_name:
            attached.add(a["values"]["policy_arn"])
    out = [(f"{r['address']} ({n})", statements(p)) for n, p in sorted(inline.items())]
    for arn in sorted(attached):
        if arn in customer:
            out.append((customer[arn]["address"], statements(customer[arn]["values"]["policy"])))
        elif arn in MANAGED:
            out.append((arn, MANAGED[arn]))
        else:
            note(f"{r['address']}: the content of {arn} is not in the state; read as allowing every send")
            out.append((arn, [{"Effect": "Allow", "Action": "*", "Resource": "*"}]))
    return out


def may_send(role_name, action, arn):
    allowed, denied = False, False
    for where, sts in policies_of(role_name):
        for st in sts:
            if not applies(st, action, arn):
                continue
            if "Condition" in st:
                if st["Effect"] == "Allow":
                    allowed = True
                note(f"{where}: a condition is not read; read as allowing {action} to {arn}")
                continue
            if st["Effect"] == "Deny":
                denied = True
            elif st["Effect"] == "Allow":
                allowed = True
    return allowed and not denied


# Who takes each role: an instance through its profile, a function directly.
profiles = {p["values"]["name"]: p["values"]["role"] for p in of_type("aws_iam_instance_profile")}
takers = {}  # role name -> addresses
for i in of_type("aws_instance"):
    prof = i["values"].get("iam_instance_profile")
    if prof in profiles:
        takers.setdefault(profiles[prof], []).append(i["address"])
for f in of_type("aws_lambda_function"):
    role = next((n for n, r in roles.items() if r["values"]["arn"] == f["values"]["role"]), None)
    if role:
        takers.setdefault(role, []).append(f["address"])

# ---- channels ----------------------------------------------------------------------------------

channels = [r for r in res if r["type"] in SEND]
functions = of_type("aws_lambda_function")
by_arn = {r["values"]["arn"]: r for r in channels + functions}
readers = {c["address"]: [] for c in channels}
for m in of_type("aws_lambda_event_source_mapping"):
    q = by_arn.get(m["values"]["event_source_arn"])
    f = by_arn.get(m["values"]["function_arn"])
    if q and f and m["values"].get("enabled") is False:
        # C2 makes no role of a disabled load balancer; a disabled mapping delivers nothing.
        note(f"{m['address']}: the mapping is disabled; {f['address']} is not read as a reader of {q['address']}")
    elif q and f and f["address"] not in readers[q["address"]]:
        readers[q["address"]].append(f["address"])
for s in of_type("aws_sns_topic_subscription"):
    t = by_arn.get(s["values"]["topic_arn"])
    if not t:
        continue
    target = by_arn.get(s["values"]["endpoint"])
    if s["values"]["protocol"] in ("sqs", "lambda") and target:
        if target["address"] not in readers[t["address"]]:
            readers[t["address"]].append(target["address"])
    else:
        note(f"{s['address']}: delivers to {s['values']['protocol']} {s['values']['endpoint']}, outside the state")

accounts = set()  # other accounts a resource policy lets send
external_of = {}
own = {c["values"]["arn"].split(":")[4] for c in channels}
decls, fulfils = [], {}
region_decl = {}
for l in lines:
    m = re.match(r'const (\w+): Region = \{ label: "(.*?)"', l)
    if m:
        region_decl[m.group(2)] = m.group(1)
new_regions = []  # regions today's output does not declare: no other resource is in them


def region_of(arn):
    name = arn.split(":")[3]
    if name not in region_decl:
        region_decl[name] = "".join(w[:1].upper() + w[1:] for w in name.split("-"))
        new_regions.append(f'const {region_decl[name]}: Region = {{ label: "{name}" }}')
    return region_decl[name]


for c in channels:
    v = c["values"]
    arn = v["arn"]
    action = SEND[c["type"]]
    senders = set()
    chan_accounts = set()
    send_all = False
    for role, parts in sorted(takers.items()):
        if may_send(role, action, arn):
            senders.update(parts)
    # The resource policy: the channel's own `policy` and its policy resources, each statement
    # once (a refresh writes the one into the other).
    policy_rows = []
    sources = [v.get("policy")] + [
        p["values"]["policy"] for p in res
        if (p["type"] == "aws_sqs_queue_policy" and p["values"]["queue_url"] == v.get("url"))
        or (p["type"] == "aws_sns_topic_policy" and p["values"]["arn"] == arn)]
    for src in sources:
        for st in statements(src):
            if st not in policy_rows:
                policy_rows.append(st)
    for st in policy_rows:
        if st.get("Effect") != "Allow" or not applies(st, action, arn):
            continue
        principals = st.get("Principal", {})
        aws = as_list(principals) if principals == "*" else as_list(principals.get("AWS", [])) if isinstance(principals, dict) else []
        for p in aws:
            if p == "*":
                keys = {k.lower() for ops in st.get("Condition", {}).values() for k in ops}
                if not keys:
                    send_all = True
                elif keys <= SOURCE_KEYS:
                    pass  # an AWS service sending for a resource: read through the subscriptions
                else:
                    send_all = True
                    note(f"{c['address']}: the condition on {', '.join(sorted(keys))} is not read; read as letting anyone send")
            else:
                account = p.split(":")[4] if p.startswith("arn:") else p
                if account in own:
                    for role, parts in takers.items():
                        if roles[role]["values"]["arn"] == p:
                            senders.update(parts)
                else:
                    chan_accounts.add(account)
    # `sendersAll` already lets anyone send; another account adds no part (as S2c's `allowsAll`
    # adds no external source for a range of Cloudflare).
    if not send_all and chan_accounts:
        accounts.update(chan_accounts)
        external_of[c["address"]] = chan_accounts
    region = region_of(arn)
    kind = "queue" if c["type"] == "aws_sqs_queue" else "topic"
    names = sorted([decl_name(a) or name_of(a) for a in senders] +
                   [f"Account{a}" for a in external_of.get(c["address"], ())])
    fields = [f'label: "{c["address"]}"', f'type: "{kind}"', f"in: {region}"]
    if send_all:
        fields.append("sendersAll: true")
    else:
        fields.append(f"senders: [{', '.join(names)}]")
    me = name_of(c["address"])
    if readers[c["address"]]:
        fields.append(f"deliversTo: [{me}Readers]")
        for a in readers[c["address"]]:
            fulfils.setdefault(a, []).append(f"{me}Readers")
    else:
        fields.append("deliversTo: []")
        if c["type"] == "aws_sqs_queue":
            note(f"{c['address']}: no event source mapping reads the queue; a reader that polls it is not in the state")
    fields.append(f'terraform: "{c["address"]}"')
    decls.append((c["address"], fields))

# A queue may come before the topic that delivers to it, so a channel's `fulfils` is written once
# every channel is read.
out = []
for address, fields in decls:
    if address in fulfils:
        fields.insert(-1, f"fulfils: [{', '.join(fulfils[address])}]")
    out.append(f"const {name_of(address)}: Component = {{ {', '.join(fields)} }}")
for c in channels:
    if readers[c["address"]]:
        out.append(f'const {name_of(c["address"])}Readers: Role = {{ label: "{c["address"]} (readers)", needs: 1 }}')

# Roles no part of the state takes, that may send.
for role in sorted(roles):
    if role in takers:
        continue
    reach = [c["address"] for c in channels if may_send(role, SEND[c["type"]], c["values"]["arn"])]
    if reach:
        note(f"{roles[role]['address']}: may send to {', '.join(reach)}; no part of the state takes the role")

# ---- functions ---------------------------------------------------------------------------------

subnet_of = {r["values"]["id"]: r["address"] for r in of_type("aws_subnet")}
group_of = {r["values"]["id"]: r["address"] for r in of_type("aws_security_group")}
for f in functions:
    v = f["values"]
    region = region_of(v["arn"])
    fields = [f'label: "{f["address"]}"', f"in: {region}"]
    vc = (v.get("vpc_config") or [{}])[0]
    subnets = []
    for s in vc.get("subnet_ids") or []:
        if s in subnet_of:
            subnets.append(decl_name(subnet_of[s]))
        else:
            note(f"{f['address']}: vpc_config.subnet_ids {s} is not in the state")
    ids = vc.get("security_group_ids") or []
    missing = [g for g in ids if g not in group_of]
    groups = [] if missing else sorted(decl_name(group_of[g]) for g in ids)
    if missing:
        note(f"{f['address']}: security group {', '.join(missing)} is no security group of the state, "
             "so its rules are unknown; no guardedBy is written and anyone the routes carry can connect")
    if subnets:
        fields.append(f"attaches: [{', '.join(subnets)}]")
    if groups:
        fields.append(f"guardedBy: [{', '.join(groups)}]")
    if fulfils.get(f["address"]):
        fields.append(f"fulfils: [{', '.join(fulfils[f['address']])}]")
    fields.append(f'terraform: "{f["address"]}"')
    out.append(f"const {name_of(f['address'])}: Lambda = {{ {', '.join(fields)} }}")

for a in sorted(accounts):
    out.append(f'const Account{a}: Component = {{ label: "arn:aws:iam::{a}:root", type: "external", '
               f'scope: "external", attaches: [Internet], compromisable: true }}')
    note(f"Account{a}: another account may send to "
         f"{', '.join(c for c, s in sorted(external_of.items()) if a in s)}; read as a part an attacker may take over")

# ---- assemble ----------------------------------------------------------------------------------

READ = {"aws_sqs_queue", "aws_sqs_queue_policy", "aws_sns_topic", "aws_sns_topic_policy", "aws_sns_topic_subscription",
        "aws_lambda_function", "aws_lambda_event_source_mapping", "aws_iam_role",
        "aws_iam_role_policy", "aws_iam_role_policy_attachment", "aws_iam_policy",
        "aws_iam_instance_profile"}
lines = [l for l in lines if not (l.startswith("// not modeled:") and
                                  l.rsplit("(", 1)[1].rstrip(")") in READ)]
# Today's output is a header, its imports, a blank line, the declarations, and, after a blank
# line, the notes and the resources not modeled. It is rebuilt in those parts.
header = lines[0]
imports = [l for l in lines if l.startswith("import ")]
decls_today = [l for l in lines if l.startswith("const ")]
comments = [l for l in lines if l.startswith("// note:") or l.startswith("// not modeled:")]
# The generator writes the regions in the order of their names, then the zones, the locations
# and the Internet, before every other declaration.
regions = [l for l in decls_today if re.match(r"const \w+: Region = ", l)]
rest = [l for l in decls_today if l not in regions]
label = lambda l: re.search(r'label: "(.*?)"', l).group(1)
decls_all = sorted(regions + new_regions, key=label) + rest
if accounts and not any(l.startswith("const Internet: Network = ") for l in decls_all):
    places = [i for i, l in enumerate(decls_all)
              if re.match(r"const \w+: (Region|Zone|Domain) = ", l)]
    at = places[-1] + 1 if places else 0
    decls_all[at:at] = ['const Internet: Network = { label: "インターネット" }']
decls_all += out
if functions:
    aws = next((i for i, l in enumerate(imports) if l.endswith('from "aws"')), None)
    if aws is None:
        imports.insert(0, 'import { Lambda } from "aws"')
    else:
        m = re.match(r'import \{ (.*) \} from "aws"', imports[aws])
        names = sorted(set(m.group(1).split(", ")) | {"Lambda"})
        imports[aws] = f'import {{ {", ".join(names)} }} from "aws"'
# The notes in the order of the resource each names, in state order; other accounts' last. They
# follow the notes of today, before the resources not modeled.
order = {r["address"]: i for i, r in enumerate(res)}
notes.sort(key=lambda n: order.get(n.split(": ", 1)[0], len(res)))
at = next((i for i, l in enumerate(comments) if l.startswith("// not modeled:")), len(comments))
comments[at:at] = [f"// note: {n}" for n in notes]
result = [header] + imports + [""] + decls_all
if comments:
    result += [""] + comments
sys.stdout.write("\n".join(result) + "\n")
