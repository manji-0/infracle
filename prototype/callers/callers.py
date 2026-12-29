"""Who may call an AWS Lambda function, read a second time (docs/callers.md, "Implemented (P54b)").

Draws Terraform states with one to three functions and a mix of what lets somebody call them, reads each state by
the memo and the AWS pages alone, and compares with what `infracle import terraform` writes: which channels there
are, `sendersAll`, `senders`, `sendersUnread`, which queues and topics deliver to the function, and which permission
sets hold `write` or `grant` on a channel. Then it asks the verdicts:

  one state     `resistsCompromise(Fn, 0)` with `noUnseenCallers: true` on the accounts is never `met` while the state
                lets anybody, or somebody it does not name, call the function
  one more      a URL, a permission or a right is added, and no verdict moves toward `met`

This file was written from the memo and the pages, not from the Rust code. Where the memo leaves a choice, a comment
that begins with "Choice:" says what is read here. The pages:

  the two statements of a URL, and what NONE means
    https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html
  the forms of a function's name, and a service principal without a source
    https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html
  a function's policy, and that of an alias
    https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
  which actions take which resource
    https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html
  a key that the request does not have
    https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html

Run: python3 prototype/callers/callers.py BINARY [--seeds N] [--first N] [--jobs N] [--keep DIR]
"""
import collections
import concurrent.futures as cf
import copy
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

A, B, X, Y = "111111111111", "222222222222", "444455556666", "777788889999"
R, R2 = "ap-northeast-1", "us-east-1"
MANAGED = {  # the documents that the generator names, from the AWS Managed Policy Reference
    "AdministratorAccess": [("Allow", ["*"])],
    "AWSLambda_FullAccess": [("Allow", ["lambda:*"])],
    "service-role/AWSLambdaRole": [("Allow", ["lambda:InvokeFunction"])],
    "service-role/AWSLambdaBasicExecutionRole": [("Allow", ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])],
}
SOURCE_KEYS = {"aws:sourcearn", "aws:sourceaccount", "aws:sourceorgid", "aws:sourceorgpaths", "aws:sourceowner"}
AUTH, VIA = "lambda:functionurlauthtype", "lambda:invokedviafunctionurl"
BY_NAME, ON_MAPPINGS = "a Deny of a role against the policy of the function", "a Deny on the mappings by a pattern"
EVERYTHING = "everything on * for one authorization of a URL"
TOGETHER = "Denies that take a right away only together"
# What the memo says the binary reads too wide. The first three are drawn often enough to be asked for.
LIMITS = ("a mapping of another Region", "a mapping beside an alias", "a permission of no function", BY_NAME, ON_MAPPINGS, EVERYTHING, TOGETHER)
GONE = "limit: a grant that a Deny takes went with its channel, and the answer moved"
NAMELESS = "limit: a write by a permission of no function went with its sender, and the answer moved"
SENDERS = "a queue or a topic whose senders are not all read (senders.py)"
OPEN, NAMED, UNREAD = "all", "senders", "unread"
RANK = {"unmet": 0, "not decided": 1, "met": 2}


def as_list(x):
    return x if isinstance(x, list) else [x]


def like(pattern, text, fold=False):
    """IAM's `*` and `?`, and nothing else of a glob."""
    return re.fullmatch("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern), text,
                        re.S | (re.I if fold else 0)) is not None


# ---- a policy document -----------------------------------------------------------------------------------
class Statement:
    """One statement. `unread` stands for a document that nobody can read: it allows everything."""

    def __init__(self, st=None, only=None):
        self.st, self.unread, self.only = st or {}, st is None, only
        self.effect = self.st.get("Effect", "Allow")
        self.cond = [(op, k.lower(), [str(w) for w in as_list(v)])
                     for op, keys in (self.st.get("Condition") or {}).items() for k, v in keys.items()]

    def names(self, key, what, fold):
        side = key if key in self.st else "Not" + key
        if side not in self.st:
            return True
        hit = any(like(p, what, fold) for p in as_list(self.st[side]))
        return hit == (side == key)

    def covers(self, action, on):
        """`only`: the function whose policy this is. Such a policy says nothing of another resource."""
        if self.only and on.split(":")[:7] != self.only.split(":")[:7]:
            return False
        return self.names("Action", action, True) and self.names("Resource", on, False)

    def asks(self, *keys):
        """The conditions that a request without the key fails: (key, operator, values)."""
        for op, k, values in self.cond:
            asked = not (op.endswith("IfExists") or op.startswith("ForAllValues") or op == "Null" or "Not" in op)
            if asked and (not keys or k in keys):
                yield k, op, values


def read(text, only=None):
    """The statements of a document."""
    try:
        doc = json.loads(text)
        return [Statement(st, only) for st in as_list(doc["Statement"])]
    except (TypeError, ValueError, KeyError):
        return [Statement(None, only)]


def authorizations(st):
    """Of which URLs a statement with these conditions speaks: a subset of NONE and AWS_IAM."""
    out = {"NONE", "AWS_IAM"}
    for op, k, values in st.cond:
        if k != AUTH or op == "Null" or "Not" in op:
            continue  # a negated operator is not read, and the statement counts for every URL
        base = op.split(":")[-1].replace("IfExists", "")
        fold = "IgnoreCase" in base
        hit = {a for a in out if any(like(v, a) if "Like" in base else v.lower() == a.lower() if fold else v == a for v in values)}
        out = hit
    return out


# ---- the state -------------------------------------------------------------------------------------------
class Function:
    def __init__(self, r):
        v = r["values"]
        self.address, self.arn, self.role, self.values = r["address"], v["arn"], v["role"], v
        self.region, self.account, self.name = self.arn.split(":")[3], self.arn.split(":")[4], self.arn.split(":")[6]


REFERENCE = re.compile(r"(?:arn:aws[\w-]*:lambda:)?(?:(?P<region>[a-z]{2}(?:-gov)?-[a-z]+-\d):)?(?:(?P<account>\d{12}):)?"
                       r"(?:function:)?(?P<name>[\w.-]+)(?::(?P<of>\$LATEST|[\w$-]+))?")


class Url:
    def __init__(self, address, functions, auth, qualifier, arns):
        self.address, self.functions, self.qualifier, self.arns = address, functions, qualifier, arns
        # Null and another word are read as NONE, and a statement for either authorization is of such a URL.
        self.auth, self.may_be = auth if auth == "AWS_IAM" else "NONE", {auth} if auth in ("NONE", "AWS_IAM") else {"NONE", "AWS_IAM"}
        self.closed = False


class Channel:
    def __init__(self):
        self.senders, self.all, self.unread, self.why = set(), False, False, []
        self.lets_all = False
        self.taken = set()  # the deeds that an Allow gives and a Deny takes away
        self.deeds, self.proven, self.denied, self.vague, self.anyone, self.lent, self.may = set(), set(), set(), False, False, set(), set()

    def exists(self):
        return bool(self.all or self.unread or self.senders)


class Reading:
    """What the state says of who calls each function. `hits` counts the rows of the memo that decided something."""

    def __init__(self, resources, readers=lambda url: set(), wide=()):
        self.wide = wide
        self.hits = collections.Counter()
        self.by = collections.defaultdict(list)
        for r in resources:
            self.by[r["type"]].append(r)
        self.resources = resources
        self.functions = [Function(r) for r in self.by["aws_lambda_function"]]
        self.calls = {f.address: Channel() for f in self.functions}
        self.urls, self.url_channels, self.unmodeled = [], {}, []
        self.delivers = {f.address: set() for f in self.functions}
        self.forwarded = {f.address: False for f in self.functions}
        self.topics = {r["values"]["arn"]: r["address"] for r in self.by["aws_sns_topic"]}
        self.queues = {r["values"]["arn"]: r["address"] for r in self.by["aws_sqs_queue"]}
        self.unread_sets = set()
        # A role that anyone may take: what it may do, anyone may, and the permission sets say so.
        self.lets_anyone_be = any(st.effect == "Allow" and '"*"' in json.dumps(st.st.get("Principal"))
                                  for r in self.by["aws_iam_role"] for st in read(r["values"].get("assume_role_policy")))
        self.tails = {"prod", "1", "$LATEST", "zz9"}
        self.read_urls(readers)
        self.settle_urls()
        self.read_groups()
        self.read_identities()
        self.read_function_policies()
        self.read_events()
        self.read_mentions()
        self.open = {self.topics[a] for a in self.topics if self.is_open("aws_sns_topic", a, "sns:Publish")} | \
                    {self.queues[a] for a in self.queues if self.is_open("aws_sqs_queue", a, "sqs:SendMessage")}

    def hit(self, row):
        self.hits[row] += 1

    # ---- names of a function
    def named(self, text, region, qualifier=None):
        """The functions that a text names, and whether it names a version or an alias. Null: any function."""
        m = REFERENCE.fullmatch(text) if text else None
        if not m:
            self.hit("name: null or a text that is not read")
            return None, False
        region = m["region"] or region
        out = [f for f in self.functions if f.name == m["name"] and region in (None, f.region) and m["account"] in (None, f.account)]
        of = m["of"] or qualifier
        self.hit("name: " + ("an ARN" if text.startswith("arn:") else "a partial ARN" if ":function:" in text else "bare")
                 + (", of a version or an alias" if of else ""))
        if region is None and len(out) > 1:
            self.hit("name: bare, without a Region")
        return out, bool(of)

    # ---- channels
    def add(self, channel, how, who=None, why="", deed=None):
        if how == OPEN:
            channel.all = True
        elif how == UNREAD:
            channel.unread = True
        else:
            channel.senders.add(who)
        channel.why.append(f"{how} {who or ''}: {why}")

    def read_urls(self, readers):
        """`readers`: to which functions the binary has a URL deliver. A URL is on one function. Where several have its
        name, each of them either gets the calls of the URL or has a trace. Which of the two, the memo does not say."""
        for r in self.by["aws_lambda_function_url"]:
            v = r["values"]
            ref = v.get("function_arn") or v.get("function_name")
            functions, of = self.named(ref, v.get("region"), v.get("qualifier"))
            if functions is None:
                self.hit("trace: a URL that does not say of which function")
                for f in self.functions:
                    self.add(self.calls[f.address], UNREAD, why=f"{r['address']} names no function")
                self.unmodeled.append(r["address"])
                continue
            if not functions:
                self.hit("url: its function is not in the state")
                self.unmodeled.append(r["address"])
                continue
            if len(functions) > 1:
                self.hit("url: a name that several functions have")
                got = [f for f in functions if f.address in readers(r["address"])]
                for f in [f for f in functions if got and f not in got]:
                    self.add(self.calls[f.address], UNREAD, why=f"{r['address']} may be of it")
                functions = got or functions
            auth = v.get("authorization_type")
            self.hit("url: " + {"AWS_IAM": "AWS_IAM", "NONE": "NONE"}.get(v.get("authorization_type"), "null or another word"))
            q = v.get("qualifier") or (REFERENCE.fullmatch(ref)["of"])
            u = Url(r["address"], functions, auth, q, {f.arn + (f":{q}" if q else "") for f in functions})
            self.urls.append(u)
            self.url_channels[u.address] = Channel()

    def urls_of(self, f, wanted=("NONE", "AWS_IAM")):
        return [u for u in self.urls if f in u.functions and u.may_be & set(wanted)]

    # ---- which rights call
    def rights(self, allows, denies, f):
        """[(channel, deed, how, statement)] of the statements of one principal. `how` is True where a URL that the state
        does not hold is meant, and "deed" for a right on the calls that makes nobody a sender: that of a URL of the
        state, kept beside the URL so that a URL more takes no right away."""
        for st in allows + denies:
            for p in as_list(st.st.get("Resource", [])) + as_list(st.st.get("NotResource", [])):
                tail = p.split(":")[-1]
                self.tails |= {tail.replace("*", s).replace("?", "z") for s in ("", "zz")} - {""}
        denies = [d for d in denies if not d.cond]
        itself, qualified = [f.arn], [f"{f.arn}:{q}" for q in self.tails if re.fullmatch(r"[\w$-]+", q)]
        calls, out = self.calls[f.address], []

        def live(st, action, places=(itself, qualified)):
            """An Allow counts, unless the Denies cover all that it gives: of the function, and of its aliases."""
            found, against = False, denies
            if BY_NAME in self.wide and st.only:
                against = []
            if ON_MAPPINGS in self.wide and action.endswith("EventSourceMapping"):
                against = [d for d in denies if "NotResource" not in d.st]
            for n, place in enumerate(places):
                given = [on for on in place if st.covers(action, on)]
                if TOGETHER in self.wide:
                    # By its text a pattern of functions also names a mapping, of any Region it leaves open.
                    odd = [f"arn:aws:lambda:{r}:{f.account}:event-source-mapping:function:z" for r in (R, R2)] if "Mapping" in action else []
                    every = [on for on in place + odd if any(a.covers(action, on) for a in allows)]
                    against = [d for d in against if all(d.covers(action, on) for on in every)]
                if "a mapping beside an alias" in self.wide and place is qualified:
                    beside = any(a.covers(action, on) for a in allows for on in place)
                    given += [on for on in [f"{f.arn}:z:event-source-mapping:z"] if beside and st.covers(action, on)]
                left = [on for on in given if not any(d.covers(action, on) for d in against)]
                if given and not left:
                    self.hit("deny: covers " + ("the aliases" if n else "the function"))
                elif given and len(left) < len(given):
                    self.hit("deny: covers a part, so nothing")
                if left:
                    found = True
                    if n and st.st:
                        self.hit("right: on an alias or a version")
            return found

        for st in allows:
            if live(st, "lambda:InvokeFunction"):
                if any(True for _ in st.asks(AUTH)):
                    # Choice: AWS gives lambda:InvokeFunction no lambda:FunctionUrlAuthType (Service Authorization
                    # Reference), so a condition that asks for it never holds, by a URL or without one.
                    self.hit("url statement: lambda:InvokeFunction under a key it does not have")
                elif not any("true" in [v.lower() for v in values] for _, _, values in st.asks(VIA)):
                    # Choice: "false" speaks of the calls that come by no URL.
                    self.hit("right: lambda:InvokeFunction")
                    out.append((calls, "write", False, st))
                else:
                    self.hit("url statement: lambda:InvokeFunction by a URL only")
                    if any(not u.closed for u in self.urls_of(f, {"NONE"})):
                        out.append((calls, "write", "deed", st))
                    else:
                        self.hit("url statement: no URL of the state is the one (InvokeFunction)")
                        out.append((calls, "write", True, st))
            if live(st, "lambda:InvokeFunctionUrl"):
                want = authorizations(st)
                if len(want) < 2:
                    self.hit("url statement: lambda:InvokeFunctionUrl for one authorization")
                found = self.urls_of(f, want)
                if found:
                    self.hit("right: lambda:InvokeFunctionUrl")
                else:
                    self.hit("url statement: no URL of the state is the one (InvokeFunctionUrl)")
                    out.append((calls, "write", True, st))
                out += [(self.url_channels[u.address], "write", False, st) for u in found]
                out += [(calls, "write", "deed", st)] if found else []
                if EVERYTHING in self.wide and not st.only and st.covers("*", "*") and any(True for _ in st.asks(AUTH)):
                    out += [(self.url_channels[u.address], "write", "deed", st) for u in self.urls_of(f) if u not in found]
            if live(st, "lambda:AddPermission"):
                self.hit("right: lambda:AddPermission")
                out += [(c, "grant", False, st) for c in [calls] + [self.url_channels[u.address] for u in self.urls_of(f)]]
            if live(st, "lambda:CreateFunctionUrlConfig"):
                self.hit("right: lambda:CreateFunctionUrlConfig")
                out.append((calls, "grant", False, st))
            if live(st, "lambda:UpdateFunctionUrlConfig"):
                found = self.urls_of(f)
                self.hit("right: lambda:UpdateFunctionUrlConfig")
                out += [(self.url_channels[u.address], "grant", False, st) for u in found]
                out += [(calls, "grant", "deed", st)] if found else []
                if not found:
                    self.hit("url statement: no URL of the state is the one (UpdateFunctionUrlConfig)")
                    out.append((calls, "grant", True, st))
            # Neither of the next two is a right on the function, so a function's policy gives none of them.
            if not st.only and live(st, "lambda:CreateEventSourceMapping", (["*"],)):
                self.hit("right: lambda:CreateEventSourceMapping on *")
                out.append((calls, "grant", False, st))
            regions = {f.region} | ({R, R2} if "a mapping of another Region" in self.wide else set())
            mappings = [f"arn:aws:lambda:{r}:{f.account}:event-source-mapping:{q}" for r in regions for q in self.tails]
            mappings += ["*"] if ON_MAPPINGS in self.wide else []
            if not st.only and live(st, "lambda:UpdateEventSourceMapping", (mappings,)):
                self.hit("right: lambda:UpdateEventSourceMapping")
                out.append((calls, "grant", False, st))
            for action in ("lambda:PutResourcePolicy", "lambda:InvokeAsync"):
                if not out and st.covers(action, f.arn):
                    self.hit(f"right: {action} gives nothing")
        return out

    # ---- who the senders are
    def read_groups(self):
        """The groups of a user, by name."""
        self.groups = collections.defaultdict(set)
        for r in self.by["aws_iam_user_group_membership"]:
            self.groups[r["values"]["user"]] |= set(r["values"]["groups"])
        for r in self.by["aws_iam_group_membership"]:
            for u in r["values"]["users"]:
                self.groups[u].add(r["values"]["group"])

    def document(self, arn):
        """The statements of a policy that is attached by its ARN."""
        for r in self.by["aws_iam_policy"]:
            if r["values"]["arn"] == arn:
                return read(r["values"].get("policy"))
        name = arn.split(":policy/")[-1]
        if arn.startswith("arn:aws:iam::aws:") and name in MANAGED:
            self.hit("policy: an AWS managed one")
            return [Statement({"Effect": e, "Action": a, "Resource": "*"}) for e, a in MANAGED[name]]
        self.hit("policy: attached, and its document is not read")
        return [Statement()]

    def policies(self, kind, name):
        """The documents of a role, a user or a group, each a list of statements."""
        out = [read(r["values"].get("policy")) for r in self.by[f"aws_iam_{kind}_policy"] if r["values"][kind] == name]
        out += [self.document(r["values"]["policy_arn"]) for r in self.by[f"aws_iam_{kind}_policy_attachment"] if r["values"][kind] == name]
        out += [self.document(r["values"]["policy_arn"]) for r in self.by["aws_iam_policy_attachment"] if name in (r["values"].get(kind + "s") or [])]
        for r in self.by[f"aws_iam_{kind}"]:
            if r["values"]["name"] == name:
                out += [read(p.get("policy")) for p in r["values"].get("inline_policy") or []]
                out += [self.document(a) for a in r["values"].get("managed_policy_arns") or []]
        return out

    def takers(self, role):
        """The parts of the state that run as a role, each with the service that takes it."""
        v = role["values"]
        profiles = {p["values"]["name"] for p in self.by["aws_iam_instance_profile"] if p["values"]["role"] == v["name"]}
        out = [(r["address"], "ec2.amazonaws.com") for r in self.by["aws_instance"] if r["values"].get("iam_instance_profile") in profiles]
        out += [(f.address, "lambda.amazonaws.com") for f in self.functions if f.role == v["arn"]]
        out += [(r["address"], "states.amazonaws.com") for r in self.by["aws_sfn_state_machine"] if r["values"]["role_arn"] == v["arn"]]
        return out

    def somebody_else(self, role, parts):
        """Why a role is a trace beside the parts that take it, or None."""
        if not parts:
            return "a role that no part takes"
        services = {s for _, s in parts}
        if "states.amazonaws.com" in services:
            return "a role of a state machine"
        for st in read(role["values"].get("assume_role_policy")):
            if st.unread:
                return "a trust that is not read"
            if st.effect != "Allow" or not any(st.names("Action", "sts:" + a, True)
                                               for a in ("AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML")):
                continue
            p = st.st.get("Principal", "*")
            if p == "*" or "*" in as_list(p.get("AWS", [])):
                return "a trust of *"
            if "AWS" in p:
                return "a trust of an account, a role or a user"
            if "Federated" in p:
                return "a trust of an identity provider"
            if set(as_list(p.get("Service", []))) - services:
                return "a trust of another service"
        return None

    def logins(self, user):
        """The functions whose environment holds an access key of a user."""
        keys = [k["values"] for k in self.by["aws_iam_access_key"] if k["values"]["user"] == user]
        return [f.address for f in self.functions for k in keys
                if any(k["secret"] in e["variables"].values() for e in f.values.get("environment") or [])]

    def give(self, rights, parts, trace, row):
        """Writes who sends for one principal that has these rights."""
        for channel, _, how, _ in rights:
            if how == "deed":
                continue
            for p in parts:
                self.add(channel, NAMED, p, row)
            if trace:
                self.add(channel, UNREAD, why=trace)

    def read_identities(self):
        """Roles and users of the state, with what a function's policy gives them by name."""
        for kind in ("role", "user"):
            for r in self.by[f"aws_iam_{kind}"]:
                v, address = r["values"], r["address"]
                account = v["arn"].split(":")[4]
                docs = self.policies(kind, v["name"])
                if kind == "user":
                    parts = [(p, None) for p in self.logins(v["name"])]
                    trace = "a user, whom a person has"
                    for g in sorted(self.groups[v["name"]]):
                        docs += self.policies("group", g)
                else:
                    parts = self.takers(r)
                    trace = self.somebody_else(r, parts)
                own = [st for d in docs for st in d]
                if any(st.unread for st in own):
                    self.unread_sets.add(address)
                for f in self.functions:
                    theirs = [st for st in self.of_function(f) if not st.vague and v["arn"] in self.arns(st) and f.account == account]
                    allows = [st for st in own if st.effect == "Allow"] + theirs
                    # A set holds what its Allows give, and its Denies stand beside them in the model. A deed on the
                    # calls that comes of a URL may also be left out where a Deny takes it.
                    denies = [st for st in own if st.effect == "Deny"]
                    kept = {(id(channel), deed) for channel, deed, *_ in self.rights(allows, denies, f)}
                    for channel, deed, how, _ in self.rights(allows, [], f):
                        channel.may.add((address, deed))
                        if (id(channel), deed) not in kept:
                            channel.taken.add((address, deed))
                        if not how or (id(channel), deed) in kept:
                            channel.deeds.add((address, deed))
                    if account == f.account and any(
                            not st.cond and not st.unread and st.covers("lambda:InvokeFunction", f.arn) for st in allows):
                        self.calls[f.address].proven.add(address)
                    if any(st.effect == "Deny" and st.covers("lambda:InvokeFunction", f.arn) for st in own):
                        self.calls[f.address].denied.add(address)
                    rights = self.rights(allows, denies, f)
                    if not rights:
                        continue
                    self.hit("who: a user" if kind == "user" else "who: " + (trace or "a role that parts take"))
                    if kind == "user" and parts:
                        self.hit("who: a part with a login of a user")
                    if any(st in theirs for _, _, _, st in rights):
                        self.hit("policy of the function: a role or a user of its account")
                    if account != f.account:
                        self.hit("who: a role of another account of the state")
                    self.give(rights, [p for p, _ in parts], trace, address)
        self.read_loose()

    def read_loose(self):
        """Policies whose holder is no set of the state."""
        roles = {r["values"]["name"] for r in self.by["aws_iam_role"]}
        users = {r["values"]["name"] for r in self.by["aws_iam_user"]}
        loose = []
        for r in self.resources:
            v, kind = r["values"], r["type"]
            if kind in ("aws_iam_role_policy", "aws_iam_role_policy_attachment") and v["role"] not in roles:
                loose.append(("a role that is not in the state", r))
            elif kind in ("aws_iam_user_policy", "aws_iam_user_policy_attachment") and v["user"] not in users:
                loose.append(("a user that is not in the state", r))
            elif kind in ("aws_iam_group_policy", "aws_iam_group_policy_attachment"):
                loose.append(("a group", r))
            elif kind in ("aws_ssoadmin_permission_set_inline_policy", "aws_ssoadmin_managed_policy_attachment"):
                loose.append(("a permission set of Identity Center", r))
            elif kind == "aws_iam_policy_attachment" and (v.get("groups") or set(v.get("roles") or []) - roles or set(v.get("users") or []) - users):
                loose.append(("a role that is not in the state" if not v.get("groups") else "a group", r))
        for what, r in loose:
            v = r["values"]
            arn = v.get("policy_arn") or v.get("managed_policy_arn")
            doc = self.document(arn) if arn else read(v.get("policy", v.get("inline_policy")))
            for f in self.functions:
                rights = self.rights([s for s in doc if s.effect == "Allow"], [s for s in doc if s.effect == "Deny"], f)
                if rights:
                    self.hit(f"who: a policy on {what}")
                    if doc[0].unread:
                        self.hit("who: a document that is not read allows everything")
                    self.give(rights, [], f"{r['address']} on {what}", "")

    # ---- the function's policy
    def of_function(self, f):
        """The Allows of the policy of a function: of each permission, and of each whole policy."""
        out = []
        for r in self.by["aws_lambda_permission"]:
            v = r["values"]
            functions, of = self.named(v.get("function_name"), v.get("region"), v.get("qualifier"))
            if functions is not None and f not in functions:
                continue
            st = {"Effect": "Allow", "Resource": f"{f.arn}:{v.get('qualifier') or 'prod'}" if of else f.arn}
            if functions is None:
                self.hit("trace: a permission that does not say of which function")
            if v.get("action"):
                st["Action"] = v["action"]
            else:
                self.hit("trace: a permission that does not say what it allows")
            st["Principal"] = self.principal(v.get("principal"))
            if not v.get("principal"):
                self.hit("trace: a permission that does not say whom it lets in")
            cond = collections.defaultdict(dict)
            for key, op, name in (("source_arn", "ArnLike", "aws:SourceArn"), ("source_account", "StringEquals", "aws:SourceAccount"),
                                  ("principal_org_id", "StringEquals", "aws:PrincipalOrgID"),
                                  ("event_source_token", "StringEquals", "lambda:EventSourceToken"),
                                  ("function_url_auth_type", "StringEquals", "lambda:FunctionUrlAuthType")):
                if v.get(key):
                    cond[op][name] = v[key]
            if v.get("invoked_via_function_url"):
                cond["Bool"]["lambda:InvokedViaFunctionUrl"] = "true"
            if cond:
                st["Condition"] = dict(cond)
            made = Statement(st, f.arn)
            made.nameless = functions is None
            made.where, made.vague = r["address"], functions is None or not v.get("action") or not v.get("principal")
            out.append(made)
        for r in self.by["aws_lambda_resource_policy"]:
            v = r["values"]
            functions, of = self.named(v.get("resource_arn"), v.get("region"))
            if functions is not None and f not in functions:
                continue
            if functions is None:
                self.hit("trace: a permission that does not say of which function")
                unknown = Statement(None, f.arn)
                unknown.where, unknown.vague, unknown.nameless = r["address"], True, False
                out.append(unknown)
                for st in read(v.get("policy")):
                    st.where, st.vague, st.nameless = r["address"], True, True
                    out += [st] if st.effect == "Allow" and not st.unread else []
                continue
            for st in read(v.get("policy"), f.arn):
                st.where, st.vague = r["address"], False
                if st.effect == "Allow":
                    out.append(st)
                else:
                    self.hit("policy of the function: a Deny is not read")
        return out

    @staticmethod
    def principal(text):
        """What a `principal` of AddPermission becomes in the statement."""
        if not text:
            return None
        if text == "*":
            return "*"
        if re.fullmatch(r"\d{12}", text):
            return {"AWS": f"arn:aws:iam::{text}:root"}
        if text.startswith("arn:"):
            return {"AWS": text}
        return {"Service": text} if "." in text else {"AWS": text}

    @staticmethod
    def arns(st):
        p = st.st.get("Principal")
        return as_list(p.get("AWS", [])) if isinstance(p, dict) else []

    def administered(self, arn):
        """Whether a role or a user of the state, of the account of this one, may write its policies."""
        kind, account = arn.split(":")[5].split("/")[0].capitalize(), arn.split(":")[4]
        return any(st.effect == "Allow" and any(st.covers(f"iam:{verb}{kind}Policy", arn) for verb in ("Put", "Attach"))
                   for k in ("role", "user") for r in self.by[f"aws_iam_{k}"] if r["values"]["arn"].split(":")[4] == account
                   for d in self.policies(k, r["values"]["name"]) for st in d)

    def service(self, st, names):
        """What a permission for a service says: [(how, the topic)]."""
        asked = [(k, [v for v in values]) for k, _, values in st.asks() if "*" not in values]
        if len(asked) < len(list(st.asks())):
            self.hit("service: a value * narrows nothing")
        if any(True for _ in st.cond) and len(list(st.asks())) < len(st.cond):
            self.hit("service: a condition that does not ask for its key")
        if not asked:
            self.hit("service: no condition")
            return [(OPEN, None)]
        arns = [v for k, vs in asked if k == "aws:sourcearn" for v in vs]
        if not arns:
            self.hit("service: another condition alone")
            return [(UNREAD, None)]
        out = []
        for arn in arns:
            fields = arn.split(":", 5)
            wild = "*" in arn or "?" in arn
            account = fields[4] if len(fields) > 5 else ""
            if len(asked) == 1 and arn.startswith("arn:") and wild and (not account or "*" in account or "?" in account):
                self.hit("service: a source of any account")
                out.append((OPEN, None))
            elif arn in self.topics and {"sns.amazonaws.com", "*"} & set(names):
                self.hit("service: a topic of the state")
                out.append(("topic", self.topics[arn]))
            elif arn in self.behind and {"elasticloadbalancing.amazonaws.com", "*"} & set(names):
                out.append(("group", arn))
            else:
                self.hit("service: a text that is no ARN" if not arn.startswith("arn:") else "service: another source")
                out.append((UNREAD, None))
        return out

    def read_function_policies(self):
        # Which target groups a load balancer of the state forwards to.
        self.behind = set()
        balancers = {r["values"]["arn"] for r in self.by["aws_lb"]}
        listeners = {r["values"]["arn"] for r in self.by["aws_lb_listener"] if r["values"]["load_balancer_arn"] in balancers}
        for r in self.by["aws_lb_listener"] + self.by["aws_lb_listener_rule"]:
            v = r["values"]
            if v.get("arn") in listeners or v.get("listener_arn") in listeners:
                for action in (v.get("default_action") or []) + (v.get("action") or []):
                    self.behind |= {action.get("target_group_arn")} - {None}
                    self.behind |= {g["arn"] for fw in action.get("forward") or [] for g in fw.get("target_group", [])}
        self.registered = collections.defaultdict(set)
        for r in self.by["aws_lb_target_group_attachment"]:
            v = r["values"]
            functions = self.named(v["target_id"], v.get("region"))[0] if ":function:" in v["target_id"] else []
            for f in functions:
                self.registered[v["target_group_arn"]].add(f.address)
                if v["target_group_arn"] in self.behind:
                    self.forwarded[f.address] = True
                else:
                    self.hit("trace: a target group to which no balancer forwards")
                    self.add(self.calls[f.address], UNREAD, why=r["address"])
        for f in self.functions:
            for st in self.of_function(f):
                self.one_statement(f, st)

    def one_statement(self, f, st):
        rights = self.rights([st], [], f)
        if st.vague:  # the state does not say of which function it is, or what it allows
            for channel in [self.calls[f.address]] + [c for c, *_ in rights]:
                self.add(channel, UNREAD, why=st.where)
            if "a permission of no function" in self.wide and st.nameless:
                p = st.st.get("Principal")
                keys = {k for _, k, _ in st.cond if k not in (AUTH, VIA)}
                if keys and keys <= SOURCE_KEYS and (OPEN, None) not in self.service(self.without_url_keys(st), ["*"]):
                    pass  # a service, and not anyone
                elif "NotPrincipal" in st.st or p == "*" or isinstance(p, dict) and "*" in as_list(p.get("AWS", [])):
                    for channel, deed, how, _ in rights:
                        channel.lets_all |= deed == "write" and not how
            # Choice: the trace is on the calls of the function. Whether a URL has it too makes no difference to a verdict.
            for channel in [self.calls[f.address]] + [self.url_channels[u.address] for u in self.urls_of(f)]:
                channel.vague = True
            return
        if not rights:
            return
        principals, everybody = [], False  # a service calls no URL
        p = st.st.get("Principal")
        if st.unread:
            self.hit("trace: a policy that is not read")
            principals.append((UNREAD, None))
        elif "NotPrincipal" in st.st:
            self.hit("policy of the function: NotPrincipal")
            everybody = True
            principals.append((OPEN, None))
        elif p == "*" or "*" in as_list(p.get("AWS", [])):
            keys = [k for _, k, _ in st.cond if k not in (AUTH, VIA)]
            if keys and set(keys) <= SOURCE_KEYS:
                self.hit("policy of the function: * under source keys only")
                everybody = not any(True for _ in st.asks())  # a caller without the key passes the condition
                principals += self.service(self.without_url_keys(st), ["*"])
            else:
                self.hit("policy of the function: * " + ("under a condition" if keys else "without a condition"))
                everybody = True
                principals.append((OPEN, None))
        else:
            for arn in as_list(p.get("AWS", [])):
                m = re.fullmatch(r"arn:aws:(?:iam|sts)::(\d{12}):(.*)|(\d{12})", arn)
                if not m:
                    self.hit("policy of the function: a unique id")
                    principals.append((UNREAD, None))
                    continue
                account, rest = m[1] or m[3], m[2] or "root"
                known = any(r["values"]["arn"] == arn for k in ("role", "user") for r in self.by[f"aws_iam_{k}"])
                if account != f.account:
                    self.hit("policy of the function: another account")
                    principals.append((NAMED, f"arn:aws:iam::{account}:root"))
                    for channel, *_ in rights if rest == "root" else []:
                        channel.lent.add(account)
                    # The policy is one half, and whoever may write the policies of that very role may add the other.
                    if known and self.administered(arn):
                        self.hit("policy of the function: a role of another account of the state, whose policies somebody may write")
                        address = next(r["address"] for k in ("role", "user") for r in self.by[f"aws_iam_{k}"] if r["values"]["arn"] == arn)
                        for channel, deed, *_ in rights:
                            channel.may.add((address, deed))
                elif rest == "root":
                    self.hit("policy of the function: its own account")
                elif not known:
                    self.hit("policy of the function: a role or a user that is not in the state")
                    principals.append((UNREAD, None))
            if p.get("Federated") or p.get("CanonicalUser"):
                self.hit("policy of the function: a federated or a canonical principal")
                principals.append((UNREAD, None))
            if p.get("Service"):
                principals += self.service(self.without_url_keys(st), as_list(p["Service"]))
        for how, who in principals:
            if how == "topic":
                if any(channel is self.calls[f.address] and not hidden for channel, _, hidden, _ in rights):
                    self.delivers[f.address].add(who)
                    continue
                self.hit("service: a topic of the state, by a URL only")  # which no topic calls
                how, who = UNREAD, None
            if how == "group":
                if f.address in self.registered[who]:
                    self.hit("service: a target group of the state that a balancer forwards to")
                    continue
                self.hit("service: another source")
                how, who = UNREAD, None
            for channel, deed, hidden, _ in rights:
                channel.anyone |= how == OPEN and hidden is True and everybody
                if how == NAMED:
                    channel.deeds.add((who, deed))
                if hidden == "deed":
                    continue
                if how == OPEN and hidden:
                    self.add(channel, UNREAD, why=f"{st.where}: a URL that the state does not hold")
                    continue
                self.add(channel, how, who, st.where)

    @staticmethod
    def without_url_keys(st):
        """The conditions of a permission without the two of a URL, which `rights` has read."""
        out = copy.copy(st)
        out.cond = [c for c in st.cond if c[1] not in (AUTH, VIA)]
        return out

    # ---- traces that are no permission
    def read_events(self):
        for r in self.by["aws_lambda_event_source_mapping"]:
            v = r["values"]
            if v.get("enabled") is False:
                self.hit("event source: disabled, so nothing")
                continue
            functions, of = self.named(v.get("function_arn") or v.get("function_name"), v.get("region"))
            source = v.get("event_source_arn")
            for f in self.functions if functions is None else functions:
                if functions is not None and source in self.queues:
                    self.hit("event source: a queue of the state" + (", to an alias" if of else ""))
                    self.delivers[f.address].add(self.queues[source])
                else:
                    self.hit("trace: a mapping that does not say of which function" if functions is None
                             else "trace: an event source that is no queue of the state")
                    self.add(self.calls[f.address], UNREAD, why=r["address"])
        for r in self.by["aws_sns_topic_subscription"]:
            v = r["values"]
            if v.get("protocol") != "lambda":
                continue
            functions, of = self.named(v.get("endpoint"), v.get("region"))
            for f in functions or []:
                if v["topic_arn"] in self.topics:
                    self.hit("subscription: a topic of the state" + (", to an alias" if of else ""))
                    self.delivers[f.address].add(self.topics[v["topic_arn"]])
                else:
                    self.hit("trace: a subscription to a topic outside the state")
                    self.add(self.calls[f.address], UNREAD, why=r["address"])

    # What only describes a function, or calls it with a role of its own, and what does call it among the same names.
    DESCRIBES = re.compile(r"aws_(iam_|lambda_|cloudwatch_dashboard$|cloudwatch_log_group$|sqs_|sns_|ssm_parameter$|kms_|"
                           r"secretsmanager_secret(_version|_policy)?$|"
                           r"instance$|launch_template$|launch_configuration$|ecs_task_definition$|codebuild_|lb_target_group_attachment$)")
    CALLS = {"aws_secretsmanager_secret_rotation": "a rotation of a secret", "aws_cloudwatch_log_subscription_filter": "a filter of a log",
             "aws_lambda_function_event_invoke_config": "a destination of another function"}

    def read_mentions(self):
        def texts(x):
            if isinstance(x, str):
                yield x
            elif isinstance(x, (list, dict)):
                for y in x.values() if isinstance(x, dict) else x:
                    yield from texts(y)
        for r in self.resources:
            kind, v = r["type"], r["values"]
            if kind == "aws_lambda_function_event_invoke_config":
                v = v.get("destination_config")
            for f in self.functions:
                if not any(re.search(re.escape(f.arn) + r"(?![\w-])", t) for t in texts(v)):
                    continue
                if kind in self.CALLS:
                    self.hit("trace: " + self.CALLS[kind])
                elif self.DESCRIBES.match(kind):
                    if kind != "aws_lb_target_group_attachment" and not kind.startswith(("aws_lambda_", "aws_sns_", "aws_iam_")):
                        self.hit("a resource that only describes the function")
                    continue
                else:
                    self.hit(f"trace: {kind} names the function")
                self.add(self.calls[f.address], UNREAD, why=r["address"])

    # ---- URLs
    def settle_urls(self):
        for u in self.urls:
            channel = self.url_channels[u.address]
            if u.auth == "AWS_IAM":
                continue
            closed = []  # of each policy for the ARN of the URL, whether it shows whom it lets in
            for r in self.by["aws_lambda_resource_policy"]:
                v = r["values"]
                # One of the function counts too, as for an alias: beside it, the policy of the URL is not all there is.
                of_url = v.get("resource_arn") in u.arns
                if of_url or any(f in (self.named(v.get("resource_arn"), None)[0] or self.functions) for f in u.functions):
                    sts = read(v.get("policy"))
                    if any(st.unread for st in sts):
                        self.hit("url: NONE, with a policy that is not read")
                    # Choice: the memo says "a Deny on a call". A Deny only takes away, so to read the statements beside one
                    # is right too. What is asked here is the action of a URL, and a Deny of InvokeFunction alone is let be.
                    elif any(st.effect == "Deny" and st.names("Action", "lambda:InvokeFunctionUrl", True) for st in sts):
                        self.hit("url: NONE, with a policy that holds a Deny on a call")
                    else:
                        closed += [True] if of_url else []
                        continue
                    closed.append(False)
            u.closed = bool(closed) and all(closed)
            if u.closed:
                self.hit("url: NONE, with a policy that shows whom it lets in")
            else:
                self.hit("url: NONE is anyone")
                self.add(channel, OPEN, why="NONE")

    # ---- queues and topics
    def is_open(self, kind, arn, action):
        """Whether anyone may send to a queue or a topic, by docs/compromise.md (S3b)."""
        own = next(r for r in self.by[kind] if r["values"]["arn"] == arn)["values"]
        docs = [own["policy"]] if own.get("policy") else []
        docs += [r["values"]["policy"] for r in self.by[kind + "_policy"]
                 if r["values"].get("queue_url", r["values"].get("arn")) == own["id"]]
        for st in (s for d in docs for s in read(d)):
            p = st.st.get("Principal")
            if st.effect == "Allow" and not st.unread and st.covers(action, arn) and (p == "*" or "*" in as_list(p.get("AWS", []))):
                keys = {k for _, k, _ in st.cond}
                if not keys or not keys <= SOURCE_KEYS:
                    self.hit(f"{kind[4:]}: anyone may send")
                    return True
        return False

    def flows(self, f):
        """The queues and topics from which a message comes to a function, through other channels too."""
        found = set(self.delivers[f.address])
        while True:
            more = {self.topics[r["values"]["topic_arn"]] for r in self.by["aws_sns_topic_subscription"]
                    if r["values"]["protocol"] == "sqs" and r["values"]["topic_arn"] in self.topics
                    and self.queues.get(r["values"]["endpoint"]) in found}
            if more <= found:
                return found
            found |= more

    def verdict(self, f, balancer_is_open):
        """What `resistsCompromise(f, 0)` may say when the model names all callers but those of which there is a trace."""
        channels = [self.calls[f.address]] + [self.url_channels[u.address] for u in self.urls_of(f)]
        if any(c.all for c in channels) or self.flows(f) & self.open or self.forwarded[f.address] and balancer_is_open:
            return "unmet"
        return "not decided" if any(c.unread for c in channels) else "met"


# ---- the model that the import wrote ---------------------------------------------------------------------
class Model:
    """The declarations of an import, by address or label and never by name."""

    def __init__(self, text):
        self.text, self.declared, self.names = text, {}, {}
        for m in re.finditer(r"^const (\w+): (\w+) = \{(.*)\}$", text, re.M):
            fields = self.fields(m[3])
            fields["name"], fields["kind"] = m[1], m[2]
            key = fields.get("terraform") or fields.get("label")
            assert key not in self.declared or m[2] in ("Account", "Role", "Network", "PermissionSet"), (key, "is declared twice")
            self.names[m[1]] = fields
            if m[2] not in ("Account", "Role", "PermissionSet") and key:
                self.declared[key] = fields
        self.sets = {f.get("terraform") or f.get("label"): f for f in self.names.values() if f["kind"] == "PermissionSet"}
        self.members = collections.defaultdict(set)
        for f in self.names.values():
            for role in self.items(f.get("fulfils", "")):
                self.members[role].add(f["name"])

    @staticmethod
    def fields(body):
        """The fields of a declaration, each as the text it has; a string without its quotes."""
        out, depth, start, quoted, parts = {}, 0, 0, False, []
        for i, c in enumerate(body):
            if quoted:
                quoted = not (c == '"' and body[i - 1] != "\\")
            elif c == '"':
                quoted = True
            elif c in "[({":
                depth += 1
            elif c in "])}":
                depth -= 1
            elif c == "," and not depth:
                parts.append(body[start:i])
                start = i + 1
        for part in parts + [body[start:]]:
            k, _, v = part.strip().partition(": ")
            out[k] = json.loads(v) if v.startswith('"') else v.strip()
        return out

    @staticmethod
    def items(text):
        """The items of a list, split at the top level."""
        text, out, depth, start, quoted = text.strip()[1:-1], [], 0, 0, False
        for i, c in enumerate(text):
            if c == '"':
                quoted = not quoted
            elif quoted:
                continue
            elif c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif c == "," and not depth:
                out.append(text[start:i].strip())
                start = i + 1
        return [x for x in out + [text[start:].strip()] if x]

    def readers(self, key):
        """The functions to which a channel delivers."""
        roles = self.items(self.declared.get(key, {}).get("deliversTo", "[]"))
        return {self.who(n) for role in roles for n in self.members[role]}

    def who(self, name):
        f = self.names[name]
        return f.get("terraform") or f["label"]

    def rights(self, holder, channel, field="allow"):
        """{deed: whether it is written without a mark} of a set on a channel, its attached policies counted."""
        out = {}
        for item in [i for f in [holder] + [self.names[p] for p in self.items(holder.get("policies", "[]"))]
                     for i in self.items(f.get(field, "[]"))]:
            m = re.match(r"(\w+)\(([^)]*)\)(.*)", item)
            for target in m[2].split(", "):
                glob = target.strip('"')
                if like(glob, channel) if target.startswith('"') else target == channel:
                    for deed in ("write", "grant") if m[1] == "any" else (m[1],):
                        out[deed] = out.get(deed, False) or not m[3]
        return out


def state(resources):
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": resources}}}


def run(*args):
    return subprocess.run(args, capture_output=True, text=True)


def imported(binary, path, resources):
    with open(path + ".json", "w") as f:
        json.dump(state(resources), f, indent=1)
    r = run(binary, "import", "terraform", path + ".json")
    if r.returncode:
        raise AssertionError(f"the import failed: {(r.stderr or r.stdout).strip().splitlines()[:1]}")
    return Model(r.stdout)


VERDICT = re.compile(r"^((?:cannot|resistsCompromise)\(.*): (met|unmet|not decided)(?: \((.*)\))?$", re.M)
EDGE = ('\nconst Internet: Network = { label: "internet" }\n'
        'const Edge: Component = { label: "edge", type: "vm", attaches: [Internet], compromisable: false }\n')


def ask(binary, path, model, questions, claim):
    """The verdicts of the questions, in their order. The binary answers each kind of check together."""
    order = sorted(range(len(questions)), key=lambda i: not questions[i].startswith("resists"))
    text = model.text
    if claim:
        text = re.sub(r'^(const \w+: Account = \{ label: "[^"]*")', r"\1, noUnseenCallers: true", text, flags=re.M)
    if not re.search(r"^const Internet: Network", text, re.M):
        text += EDGE
    # The binary refuses a target group without a member, which a state may have.
    for role in re.findall(r"^const (\w+): Role = ", text, re.M):
        if not model.members[role]:
            text += f'const Filler{role}: Component = {{ label: "nobody", scope: "global", fulfils: [{role}] }}\n'
    with open(path + ".infra", "w") as f:
        f.write(text + "\n" + "\n".join(questions) + "\n")
    r = run(binary, "compromise", path + ".infra")
    out = VERDICT.findall(r.stdout)
    if len(out) != len(questions):
        errors = [x for x in (r.stdout + r.stderr).splitlines() if "error" in x or "panicked" in x]
        raise AssertionError(f"{len(out)} verdicts for {len(questions)} questions: {errors[:2]}")
    said = [None] * len(out)
    for i, (text, v, why) in zip(order, out):
        assert text[:text.index(",")] == questions[i][:questions[i].index(",")], (text, questions[i])
        said[i] = (v, why)
    return said


# ---- drawing a state -------------------------------------------------------------------------------------
def res(kind, name, /, **values):
    return {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "name": name, "schema_version": 0,
            "provider_name": "registry.terraform.io/hashicorp/aws", "sensitive_values": {}, "values": values}


def doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def trust(*principals):
    return doc(*({"Effect": "Allow", "Principal": p, "Action": "sts:AssumeRole"} for p in principals))


VPC = "vpc-1"
NETWORK = [
    res("aws_vpc", "v", id=VPC, arn=f"arn:aws:ec2:{R}:{A}:vpc/{VPC}", cidr_block="10.0.0.0/16", main_route_table_id="rtb-main", region=R,
        default_security_group_id="sg-default"),
    res("aws_internet_gateway", "g", id="igw-1", arn=f"arn:aws:ec2:{R}:{A}:internet-gateway/igw-1", vpc_id=VPC, region=R),
    res("aws_subnet", "s", id="subnet-1", arn=f"arn:aws:ec2:{R}:{A}:subnet/subnet-1", vpc_id=VPC, cidr_block="10.0.1.0/24",
        availability_zone=R + "a", region=R),
    res("aws_route_table", "t", id="rtb-1", arn=f"arn:aws:ec2:{R}:{A}:route-table/rtb-1", vpc_id=VPC, region=R,
        route=[{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]),
    res("aws_route_table_association", "a", id="a-1", route_table_id="rtb-1", subnet_id="subnet-1", region=R),
    res("aws_security_group", "open", id="sg-open", arn=f"arn:aws:ec2:{R}:{A}:security-group/sg-open", vpc_id=VPC, name="open", region=R,
        ingress=[{"cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": False,
                  "protocol": "tcp", "from_port": 443, "to_port": 443, "description": ""}]),
    res("aws_security_group", "shut", id="sg-shut", arn=f"arn:aws:ec2:{R}:{A}:security-group/sg-shut", vpc_id=VPC, name="shut", region=R,
        ingress=[]),
]
SECRET = "wJalrXUtnFEMIK7MDENGbPxRfiCYzEXAMPLEKEY9"


class Draw:
    """One state. `out` is its resources."""

    def __init__(self, seed):
        self.rng = random.Random(f"callers {seed}")
        self.out, self.n = [], 0
        rng = self.rng
        self.networked = rng.random() < 0.6
        if self.networked:
            self.out += copy.deepcopy(NETWORK)
        self.functions = []
        self.role("run", ["lambda.amazonaws.com"])
        shape = rng.choice(["one", "one", "one", "one", "like", "region", "account", "collision", "three"])
        self.function("worker", "worker")
        if shape in ("like", "three"):
            self.function("worker2", "worker2")
        if shape == "region":
            self.function("elsewhere", "worker", region=R2)
        if shape in ("account", "three"):
            self.role("runb", ["lambda.amazonaws.com"], account=B)
            self.function("other", "worker", account=B, role="runb")
        if shape == "collision":
            self.function("worker_calls", "calls")
        self.app = False
        features = [self.right] * 5 + [self.permission] * 6 + [self.url] * 4 + [self.policy] * 2 + [
            self.mapping, self.mapping, self.topic, self.topic, self.user, self.loose, self.machine, self.balancer, self.balancer,
            self.mention, self.mention, self.idle, self.attached]
        for _ in range(rng.choice([0, 1, 1, 2, 2, 3, 4, 5])):
            rng.choice(features)()

    def next(self):
        self.n += 1
        return self.n

    def add(self, kind, name, /, **values):
        self.out.append(res(kind, name, **values))
        return self.out[-1]["values"]

    def has(self, kind, name):
        return any(r["address"] == f"{kind}.{name}" for r in self.out)

    # ---- roles
    def role(self, name, services, account=A):
        rng = self.rng
        if self.has("aws_iam_role", name):
            return
        principals = [{"Service": services}]
        if rng.random() < 0.2:
            principals.append(rng.choice([
                {"Service": "scheduler.amazonaws.com"}, {"AWS": f"arn:aws:iam::{account}:root"}, {"AWS": f"arn:aws:iam::{X}:root"}, "*",
                {"AWS": f"arn:aws:iam::{account}:user/ann"}, {"AWS": "*"}, {"AWS": f"arn:aws:iam::{account}:role/idle"},
                {"Federated": f"arn:aws:iam::{account}:oidc-provider/token.actions.githubusercontent.com"}]))
        text = trust(*principals) if rng.random() < 0.95 else rng.choice([None, "{oops"])
        if text and "Federated" in text:
            text = text.replace('oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRole"',
                                'oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"')
        self.add("aws_iam_role", name, name=name, id=name, arn=f"arn:aws:iam::{account}:role/{name}", path="/", assume_role_policy=text,
                 inline_policy=[], managed_policy_arns=[], permissions_boundary=None, max_session_duration=3600)

    def function(self, tf, name, region=R, account=A, role="run"):
        arn = f"arn:aws:lambda:{region}:{account}:function:{name}"
        inside = self.networked and region == R and account == A and self.rng.random() < 0.4
        self.add("aws_lambda_function", tf, function_name=name, id=name, arn=arn, region=region, role=f"arn:aws:iam::{account}:role/{role}",
                 environment=[], image_config=[], package_type="Zip", runtime="python3.13", handler="m.h", publish=False,
                 vpc_config=[{"subnet_ids": ["subnet-1"], "security_group_ids": ["sg-shut"], "vpc_id": VPC}] if inside else [])
        self.functions.append(arn)

    def instance(self):
        """`aws_instance.app`, which runs as the role `app`."""
        if self.app:
            return
        self.app = True
        self.role("app", ["ec2.amazonaws.com"])
        self.add("aws_iam_instance_profile", "app", name="app", id="app", role="app", arn=f"arn:aws:iam::{A}:instance-profile/app", path="/")
        self.add("aws_instance", "app", id="i-1", arn=f"arn:aws:ec2:{R}:{A}:instance/i-1", ami="ami-1", instance_type="t3.small",
                 iam_instance_profile="app", availability_zone=R + "a", region=R, user_data=None, metadata_options=[],
                 subnet_id="subnet-1" if self.networked else None,
                 vpc_security_group_ids=[self.rng.choice(["sg-open", "sg-shut"])] if self.networked else [])

    def idle(self):
        """A role that no part takes."""
        self.role("idle", ["ecs-tasks.amazonaws.com"])
        self.right("idle")

    def machine(self):
        self.role("flow", ["states.amazonaws.com"])
        if not self.has("aws_sfn_state_machine", "flow"):
            target = self.rng.choice(self.functions + ["arn:aws:states:::sqs:sendMessage"])
            self.add("aws_sfn_state_machine", "flow", name="flow", id="flow", arn=f"arn:aws:states:{R}:{A}:stateMachine:flow", region=R,
                     role_arn=f"arn:aws:iam::{A}:role/flow",
                     definition=json.dumps({"StartAt": "A", "States": {"A": {"Type": "Task", "Resource": target, "End": True}}}))
        self.right("flow")

    # ---- identity policies
    def statement(self, effect="Allow", f=None):
        rng = self.rng
        f = f or rng.choice(self.functions)
        r = rng.random()
        if r < 0.5:
            action = rng.choice(["InvokeFunction", "InvokeFunction", "InvokeFunction", "InvokeFunctionUrl", "InvokeFunctionUrl", "AddPermission",
                                 "CreateFunctionUrlConfig", "UpdateFunctionUrlConfig", "CreateEventSourceMapping", "UpdateEventSourceMapping"])
            st = {"Action": "lambda:" + action}
        elif r < 0.65:
            st = {"Action": rng.choice(["lambda:GetFunction", "lambda:InvokeAsync", "lambda:PutResourcePolicy", "lambda:List*", "lambda:UpdateAlias",
                                        ["lambda:GetAlias", "sqs:SendMessage"]])}
        elif r < 0.9:
            st = {"Action": rng.choice(["lambda:*", "*", "lambda:Invoke*", "lambda:invokefunction", "lambda:*Function", "lambda:InvokeFunctio?",
                                        ["lambda:InvokeFunction", "lambda:InvokeFunctionUrl"], "lambda:*UrlConfig", "lambda:*EventSourceMapping"])}
        else:
            st = {"NotAction": rng.choice(["s3:*", ["lambda:InvokeFunction"], ["lambda:Add*", "lambda:Invoke*"], "lambda:*"])}
        base = f.rsplit(":", 1)[0]
        name = f.split(":")[-1]
        r = rng.random()
        if r < 0.93:
            st["Resource"] = rng.choice([f, f, f, f"{f}:prod", f"{f}:*", [f, f"{f}:*"], f"{f}*", "*", "*", "arn:aws:lambda:*:*:function:*",
                                         f"{base}:{name[:3]}*", f"{base}:{name}?", f"{base}:nobody", f"{f}:pr*",
                                         f"arn:aws:lambda:{f.split(':')[3]}:*:event-source-mapping:*", "arn:aws:lambda:*"])
        else:
            st["NotResource"] = rng.choice([f, [f, f"{f}:*"], f"{base}:nobody"])
        if "EventSourceMapping" in str(st.get("Action")) and rng.random() < 0.6:
            st["Resource"] = "*"
            st.pop("NotResource", None)
        if rng.random() < (0.3 if effect == "Allow" else 0.15):
            st["Condition"] = rng.choice([
                {"Bool": {"aws:MultiFactorAuthPresent": "true"}}, {"StringEquals": {"aws:RequestedRegion": R}},
                {"StringEquals": {"lambda:FunctionUrlAuthType": "AWS_IAM"}}, {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}},
                {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}}, {"BoolIfExists": {"lambda:InvokedViaFunctionUrl": "true"}},
                {"StringNotEquals": {"lambda:FunctionUrlAuthType": "NONE"}}, {"ArnLike": {"lambda:FunctionArn": f}}])
        return {"Effect": effect, **st}

    def document(self, f=None):
        rng = self.rng
        if rng.random() < 0.04:
            return rng.choice([None, "{oops"])
        sts = [self.statement(f=f) for _ in range(rng.choice([1, 1, 1, 2]))]
        if rng.random() < 0.3:
            allow = sts[0]
            deny = {**{k: v for k, v in allow.items() if k != "Condition"}, "Effect": "Deny"} if rng.random() < 0.4 else self.statement("Deny", f)
            sts.append(deny)
        elif rng.random() < 0.02:  # the pattern of a mapping, beside a right on an alias that a Deny takes away
            action = rng.choice(["lambda:InvokeFunction", "lambda:AddPermission"])
            on = f"{f or rng.choice(self.functions)}:prod"
            sts = [{"Effect": e, "Action": action, "Resource": r} for e, r in
                   (("Allow", on), ("Deny", on), ("Allow", f"arn:aws:lambda:{on.split(':')[3]}:*:event-source-mapping:*"))]
        return doc(*sts)

    def right(self, role=None, f=None):
        """A policy on a role: in line, in a resource of its own, or attached."""
        rng, n = self.rng, self.next()
        role = role or rng.choice(["app", "app", "app", "run", "runb"])
        if role == "app":
            self.instance()
        if not self.has("aws_iam_role", role):
            role = "run"
        r = rng.random()
        if r < 0.6:
            self.add("aws_iam_role_policy", f"p{n}", id=f"{role}:p{n}", name=f"p{n}", role=role, policy=self.document(f))
        elif r < 0.75:
            of = next(x for x in self.out if x["address"] == f"aws_iam_role.{role}")["values"]
            of["inline_policy"].append({"name": f"p{n}", "policy": self.document(f)})
        else:
            self.attached(role)

    def attached(self, role=None):
        """A policy that is attached by its ARN, or a customer policy that nothing attaches."""
        rng, n = self.rng, self.next()
        account = B if role == "runb" else A
        arn = f"arn:aws:iam::{account}:policy/c{n}"
        if rng.random() < 0.5:
            arn = "arn:aws:iam::aws:policy/" + rng.choice(list(MANAGED))
        elif rng.random() < 0.9:
            self.add("aws_iam_policy", f"c{n}", id=arn, arn=arn, name=f"c{n}", path="/", policy=self.document())
        if role is None and rng.random() < 0.5:
            return
        role = role or "run"
        if rng.random() < 0.7:
            self.add("aws_iam_role_policy_attachment", f"a{n}", id=f"{role}/{arn}", role=role, policy_arn=arn)
        else:
            self.add("aws_iam_policy_attachment", f"a{n}", id=f"a{n}", name=f"a{n}", policy_arn=arn, roles=[role], users=[], groups=[])

    def user(self):
        rng, n = self.rng, self.next()
        if self.has("aws_iam_user", "ann"):
            return
        self.add("aws_iam_user", "ann", name="ann", id="ann", arn=f"arn:aws:iam::{A}:user/ann", path="/")
        if rng.random() < 0.5:
            self.add("aws_iam_user_policy", f"u{n}", id=f"ann:u{n}", name=f"u{n}", user="ann", policy=self.document())
        else:
            self.add("aws_iam_group", "team", name="team", id="team", arn=f"arn:aws:iam::{A}:group/team", path="/")
            self.add("aws_iam_group_policy", f"g{n}", id=f"team:g{n}", name=f"g{n}", group="team", policy=self.document())
            if rng.random() < 0.6:
                self.add("aws_iam_user_group_membership", "ann", id="m", user="ann", groups=["team"])
            else:
                self.add("aws_iam_group_membership", "team", id="m", name="m", group="team", users=["ann"])
        if rng.random() < 0.6:
            self.add("aws_iam_access_key", "ann", id="AKIAIOSFODNN7EXAMPLE", user="ann", secret=SECRET, status="Active")
            if rng.random() < 0.7:
                f = rng.choice([r for r in self.out if r["type"] == "aws_lambda_function" and f":{A}:" in r["values"]["arn"]])
                f["values"]["environment"] = [{"variables": {"AWS_KEY": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET": SECRET}}]

    def loose(self):
        """A policy whose holder is no set of the state."""
        rng, n = self.rng, self.next()
        managed = "arn:aws:iam::aws:policy/" + rng.choice(list(MANAGED))
        kind = rng.choice(["role", "user", "group", "sso", "role+", "user+", "group+", "sso+"])
        sso = dict(instance_arn="arn:aws:sso:::instance/ssoins-1", permission_set_arn="arn:aws:sso:::permissionSet/ssoins-1/ps-1", region=R)
        if kind in ("role", "user", "group"):
            self.add(f"aws_iam_{kind}_policy", f"l{n}", id=f"ghost:l{n}", name=f"l{n}", policy=self.document(), **{kind: "ghost"})
        elif kind == "sso":
            self.add("aws_ssoadmin_permission_set_inline_policy", f"l{n}", id=f"l{n}", inline_policy=self.document(), **sso)
        elif kind == "sso+":
            self.add("aws_ssoadmin_managed_policy_attachment", f"l{n}", id=f"l{n}", managed_policy_arn=managed, managed_policy_name="x", **sso)
        else:
            self.add(f"aws_iam_{kind[:-1]}_policy_attachment", f"l{n}", id=f"l{n}", policy_arn=managed, **{kind[:-1]: "ghost"})

    # ---- the function's own policy
    def reference(self, f, alias=0.15):
        """A form of the name of a function, with its Region and a qualifier beside it."""
        rng = self.rng
        region, account, name = f.split(":")[3], f.split(":")[4], f.split(":")[6]
        text = rng.choice([name, name, name, f, f, f"{account}:function:{name}"])
        q = None
        if rng.random() < alias:
            if rng.random() < 0.5:
                q = rng.choice(["prod", "1"])
            else:
                text += ":" + rng.choice(["prod", "1"])
        if rng.random() < 0.03:
            text = None
        return dict(function_name=text, qualifier=q, region=None if rng.random() < 0.05 else region)

    def source(self, service):
        """(source_arn, source_account) for a service."""
        rng = self.rng
        topics = [r["values"]["arn"] for r in self.out if r["type"] == "aws_sns_topic"]
        groups = [r["values"]["arn"] for r in self.out if r["type"] == "aws_lb_target_group"]
        if service.startswith("sns") and topics and rng.random() < 0.7:
            return topics[0], rng.choice([None, None, A])
        if service.startswith("elastic") and groups and rng.random() < 0.8:
            return groups[0], None
        arn = {"s3": rng.choice(["arn:aws:s3:::bucket", "arn:aws:s3:::*", "arn:aws:s3:::buck*"]),
               "sns": rng.choice([f"arn:aws:sns:{R}:{A}:nowhere", f"arn:aws:sns:{R}:{X}:theirs", "arn:aws:sns:*:*:t"]),
               "events": rng.choice([f"arn:aws:events:{R}:{A}:rule/tick", f"arn:aws:events:{R}:{A}:rule/*", "arn:aws:events:*"]),
               "apigateway": rng.choice([f"arn:aws:execute-api:{R}:{A}:a1/*", f"arn:aws:execute-api:{R}:*:a1/*"]),
               "elasticloadbalancing": f"arn:aws:elasticloadbalancing:{R}:{A}:targetgroup/none/1",
               }.get(service.split(".")[0], "something*")
        r = rng.random()
        return (None, None) if r < 0.2 else (None, A) if r < 0.35 else (arn, A) if r < 0.5 else (arn, None)

    SERVICES = ["s3.amazonaws.com", "sns.amazonaws.com", "sns.amazonaws.com", "events.amazonaws.com", "apigateway.amazonaws.com",
                "elasticloadbalancing.amazonaws.com", "elasticloadbalancing.amazonaws.com", "alexa-appkit.amazon.com"]

    def named_principal(self):
        return self.rng.choice([
            f"arn:aws:iam::{A}:role/app", f"arn:aws:iam::{A}:role/app", f"arn:aws:iam::{A}:role/idle", f"arn:aws:iam::{A}:role/ghost",
            f"arn:aws:iam::{A}:user/ann", f"arn:aws:iam::{A}:root", f"arn:aws:iam::{X}:root", f"arn:aws:iam::{X}:role/theirs",
            f"arn:aws:iam::{B}:root", X, A, "AIDACKCEVSQ6C2EXAMPLE"])

    def permission(self, f=None):
        rng, n = self.rng, self.next()
        f = f or rng.choice(self.functions)
        v = dict(id=f"s{n}", statement_id=f"s{n}", action="lambda:InvokeFunction", source_arn=None, source_account=None, principal_org_id=None,
                 function_url_auth_type=None, invoked_via_function_url=None, event_source_token=None, **self.reference(f))
        r = rng.random()
        if r < 0.3:  # by a URL
            v["principal"] = rng.choice(["*", "*", "*", self.named_principal()])
            if rng.random() < 0.6:
                v.update(action="lambda:InvokeFunctionUrl", function_url_auth_type=rng.choice(["NONE", "NONE", "AWS_IAM", None]))
            else:
                v["invoked_via_function_url"] = True
        elif r < 0.75:
            v["principal"] = rng.choice(self.SERVICES)
            v["source_arn"], v["source_account"] = self.source(v["principal"])
            if v["principal"].startswith("alexa") and rng.random() < 0.6:
                v["event_source_token"] = "amzn1.ask.skill.1"
        else:
            v["principal"] = rng.choice(["*", self.named_principal(), self.named_principal(), self.named_principal()])
            if v["principal"] == "*":
                v.update(rng.choice([{}, {"principal_org_id": "o-a1b2c3d4e5"}, {"source_arn": "arn:aws:s3:::bucket"}, {"source_account": A},
                                     {"source_arn": "arn:aws:s3:::*"}]))
        r = rng.random()
        if r < 0.1:
            v["action"] = rng.choice(["lambda:*", "*", "lambda:GetFunction", "lambda:AddPermission", "lambda:InvokeAsync", "lambda:CreateEventSourceMapping"])
        elif r < 0.13:
            v[rng.choice(["action", "principal"])] = None
        self.add("aws_lambda_permission", f"s{n}", **v)

    def policy(self, f=None):
        """An `aws_lambda_resource_policy`."""
        rng, n = self.rng, self.next()
        f = f or rng.choice(self.functions)
        on = f + rng.choice(["", "", "", ":prod"])
        sts = []
        for _ in range(rng.choice([0, 1, 1, 2, 3])):
            st = {"Sid": f"x{len(sts)}", "Effect": "Allow",
                  "Action": rng.choice(["lambda:InvokeFunction", "lambda:InvokeFunction", "lambda:InvokeFunctionUrl", "lambda:Invoke*",
                                        "lambda:GetFunction", ["lambda:InvokeFunction", "lambda:InvokeFunctionUrl"]]),
                  "Resource": rng.choice([on, on, on, f, f"{f}:*", f"{f}*", "*", f"{f}:prod"])}
            r = rng.random()
            if r < 0.3:
                st["Principal"] = rng.choice(["*", {"AWS": "*"}])
                cond = rng.choice([None, None, {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}, {"ArnLike": {"AWS:SourceArn": "arn:aws:s3:::bucket"}},
                                   {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}, {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}},
                                   {"StringEqualsIfExists": {"aws:SourceAccount": A}}, {"StringNotEquals": {"aws:SourceAccount": X}}])
            elif r < 0.6:
                service = rng.choice(self.SERVICES)
                st["Principal"] = {"Service": rng.choice([service, [service]])}
                arn, account = self.source(service)
                cond = rng.choice([
                    {"ArnLike": {"aws:SourceArn": arn}} if arn else None, {"StringEquals": {"aws:SourceAccount": A}}, None,
                    {"StringNotEquals": {"aws:SourceAccount": X}}, {"ArnLikeIfExists": {"aws:SourceArn": arn or "arn:aws:s3:::bucket"}},
                    {"ForAllValues:StringEquals": {"aws:SourceAccount": A}}, {"StringLike": {"aws:SourceArn": "*"}},
                    {"Null": {"aws:SourceArn": "false"}},
                    {"ArnLike": {"aws:SourceArn": [arn or f"arn:aws:sns:{R}:{A}:nowhere", "arn:aws:s3:::bucket"]}, "StringEquals": {"aws:SourceAccount": A}},
                    {"StringLike": {"aws:SourceArn": "something*"}}])
            else:
                cond = rng.choice([None, None, {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}])
                r = rng.random()
                if r < 0.1:
                    st["NotPrincipal"] = {"AWS": f"arn:aws:iam::{A}:role/app"}
                elif r < 0.25:
                    st["Principal"] = rng.choice([{"Federated": "cognito-identity.amazonaws.com"}, {"CanonicalUser": "79a59df900b949e55d96a1e698fbaced"}])
                else:
                    st["Principal"] = {"AWS": rng.choice([self.named_principal(), [self.named_principal(), self.named_principal()]])}
            if cond:
                st["Condition"] = cond
            sts.append(st)
        if rng.random() < 0.2:
            sts.append({"Effect": "Deny", "Principal": "*", "Action": rng.choice(["lambda:InvokeFunction", "lambda:*", "lambda:GetFunction"]), "Resource": on})
        text = doc(*sts) if rng.random() < 0.92 else rng.choice([None, "{oops"])
        self.add("aws_lambda_resource_policy", f"r{n}", resource_arn=on if rng.random() < 0.96 else None, policy=text, region=f.split(":")[3])

    def url(self, f=None):
        rng, n = self.rng, self.next()
        f = f or rng.choice(self.functions)
        q = rng.choice([None, None, None, "prod"])
        v = dict(function_name=f.split(":")[6], function_arn=f + (f":{q}" if q else ""), qualifier=q, region=f.split(":")[3], url_id=f"u{n}",
                 authorization_type=rng.choice(["NONE", "NONE", "NONE", "AWS_IAM", "AWS_IAM", "AWS_IAM", "AWS_IAM", None, "OTHER"]),
                 function_url=f"https://u{n}.lambda-url.{R}.on.aws/", invoke_mode="BUFFERED", cors=[], id=f.split(":")[6])
        r = rng.random()
        if r < 0.05:
            v.update(function_name=None, function_arn=None)
        elif r < 0.12:
            v.update(function_name="nobody", function_arn=f.rsplit(":", 1)[0] + ":nobody")
        elif r < 0.25:
            v["function_arn"] = None
            v["function_name"] = rng.choice([f, f.split(":")[6]])
        self.add("aws_lambda_function_url", f"u{n}", **v)
        if rng.random() < 0.3:
            self.policy(f)

    # ---- messages
    def store(self, kind, name, action):
        """A queue or a topic, with a policy or none."""
        rng = self.rng
        if self.has(kind, name):
            return
        service = "sqs" if "queue" in kind else "sns"
        arn = f"arn:aws:{service}:{R}:{A}:{name}"
        url = f"https://sqs.{R}.amazonaws.com/{A}/{name}" if service == "sqs" else arn
        st = {"Effect": "Allow", "Principal": rng.choice(["*", {"AWS": "*"}]), "Action": action, "Resource": arn}
        r = rng.random()
        if r < 0.25:
            text = ""
        elif r < 0.5:
            text = doc(st)
        elif r < 0.6:
            text = doc({**st, "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}})
        elif r < 0.8:
            text = doc({**st, "Condition": {"StringEquals": {"AWS:SourceOwner": A}}})
        else:
            text = doc({**st, "Principal": {"AWS": f"arn:aws:iam::{X}:root"}})
        apart = text and rng.random() < 0.4
        self.add(kind, name, name=name, id=url, arn=arn, region=R, policy="" if apart else text, **({"url": url} if service == "sqs" else {}))
        if apart:
            self.add(kind + "_policy", name, id=url, policy=text, region=R, **({"queue_url": url} if service == "sqs" else {"arn": arn}))

    def target(self, f=None, alias=0.25):
        return (f or self.rng.choice(self.functions)) + (":prod" if self.rng.random() < alias else "")

    def mapping(self):
        rng, n = self.rng, self.next()
        f = self.target()
        source = rng.choice(["queue", "queue", "queue", f"arn:aws:sqs:{R}:{A}:gone", f"arn:aws:kinesis:{R}:{A}:stream/s", None])
        if source == "queue":
            self.store("aws_sqs_queue", "jobs", "sqs:SendMessage")
            source = f"arn:aws:sqs:{R}:{A}:jobs"
        v = dict(function_name=f, function_arn=f)
        r = rng.random()
        if r < 0.3:
            v["function_name"] = f.split(":function:")[1]
        elif r < 0.4:
            v = dict(function_name=f, function_arn=None)
        elif r < 0.45:
            v = dict(function_name=None, function_arn=None)
        self.add("aws_lambda_event_source_mapping", f"m{n}", id=f"m{n}", uuid=f"m{n}", event_source_arn=source, region=f.split(":")[3],
                 enabled=rng.random() < 0.85, self_managed_event_source=[] if source else [{"endpoints": {"KAFKA_BOOTSTRAP_SERVERS": "k:9092"}}],
                 arn=f"arn:aws:lambda:{f.split(':')[3]}:{f.split(':')[4]}:event-source-mapping:m{n}", state="Enabled", **v)

    def topic(self):
        rng, n = self.rng, self.next()
        self.store("aws_sns_topic", "news", "sns:Publish")
        topic = f"arn:aws:sns:{R}:{A}:news"
        r = rng.random()
        if r < 0.5:
            self.subscription(n, topic, "lambda", self.target())
        elif r < 0.65:
            self.subscription(n, f"arn:aws:sns:{R}:{X}:theirs", "lambda", self.target())
        elif r < 0.8:
            self.store("aws_sqs_queue", "jobs", "sqs:SendMessage")
            self.subscription(n, topic, "sqs", f"arn:aws:sqs:{R}:{A}:jobs")
            self.mapping()
        else:
            self.permission()
            by_url = rng.random() < 0.5  # which no topic calls: one more URL must not settle who does
            action = rng.choice(["lambda:InvokeFunction", "lambda:InvokeFunctionUrl"]) if by_url else "lambda:InvokeFunction"
            self.out[-1]["values"].update(principal=rng.choice(["sns.amazonaws.com", "*"]), source_arn=topic, action=action,
                                          function_url_auth_type=None, invoked_via_function_url=by_url and action == "lambda:InvokeFunction" or None,
                                          principal_org_id=None, event_source_token=None)

    def subscription(self, n, topic, protocol, endpoint):
        self.add("aws_sns_topic_subscription", f"n{n}", id=f"{topic}:n{n}", arn=f"{topic}:n{n}", topic_arn=topic, protocol=protocol, endpoint=endpoint,
                 region=R)

    def balancer(self):
        """A target group with a function, and perhaps a balancer that forwards to it."""
        rng = self.rng
        if self.has("aws_lb_target_group", "fn"):
            return
        group = f"arn:aws:elasticloadbalancing:{R}:{A}:targetgroup/fn/1"
        self.add("aws_lb_target_group", "fn", id=group, arn=group, name="fn", target_type="lambda", region=R, vpc_id=None, port=None, protocol=None)
        if rng.random() < 0.8:
            self.add("aws_lb_target_group_attachment", "fn", id="att", target_group_arn=group, region=R, port=None, availability_zone=None,
                     target_id=self.target(next(f for f in self.functions if f":{A}:" in f), 0.3))
        if self.networked and rng.random() < 0.6:
            lb = f"arn:aws:elasticloadbalancing:{R}:{A}:loadbalancer/app/front/1"
            self.add("aws_lb", "front", id=lb, arn=lb, name="front", load_balancer_type="application", internal=False, region=R, subnets=["subnet-1"],
                     security_groups=[rng.choice(["sg-open", "sg-open", "sg-shut"])])
            forward = [{"type": "forward", "target_group_arn": group, "forward": []}]
            fixed = [{"type": "fixed-response", "target_group_arn": None, "forward": [], "fixed_response": [{"status_code": "404"}]}]
            rule = rng.random() < 0.4
            arn = lb.replace("loadbalancer", "listener") + "/2"
            self.add("aws_lb_listener", "front", id=arn, arn=arn, load_balancer_arn=lb, port=443, protocol="HTTPS", region=R,
                     default_action=fixed if rule else forward)
            if rule and rng.random() < 0.8:
                self.add("aws_lb_listener_rule", "fn", id=arn + "/3", arn=arn + "/3", listener_arn=arn, priority=1, region=R, condition=[],
                         action=[{"type": "forward", "target_group_arn": None, "forward": [{"target_group": [{"arn": group, "weight": 1}]}]}])
        if rng.random() < 0.6:
            self.permission()
            self.out[-1]["values"].update(principal="elasticloadbalancing.amazonaws.com", source_arn=group, source_account=None, principal_org_id=None,
                                          function_url_auth_type=None, invoked_via_function_url=None, event_source_token=None)

    # ---- what names a function
    def mention(self):
        rng, n = self.rng, self.next()
        f = self.target()
        kind, values = rng.choice([
            ("aws_s3_bucket_notification", dict(bucket="b", lambda_function=[{"lambda_function_arn": f, "events": ["s3:ObjectCreated:*"]}])),
            ("aws_cloudwatch_event_target", dict(rule="tick", target_id="t", arn=f, role_arn=None)),
            ("aws_apigatewayv2_integration", dict(api_id="a1", integration_type="AWS_PROXY",
                                                  integration_uri=f"arn:aws:apigateway:{R}:lambda:path/2015-03-31/functions/{f}/invocations")),
            ("aws_cloudfront_distribution", dict(arn=f"arn:aws:cloudfront::{A}:distribution/E1", enabled=True, default_cache_behavior=[
                {"lambda_function_association": [{"event_type": "viewer-request", "lambda_arn": f + ("" if f.endswith(":prod") else ":1")}]}])),
            ("aws_lambda_function_event_invoke_config", dict(function_name="nobody", qualifier=None, destination_config=[
                {"on_success": [{"destination": f}], "on_failure": []}])),
            ("aws_cloudwatch_dashboard", dict(dashboard_name="d", dashboard_body=json.dumps({"widgets": [{"arn": f}]}))),
            ("aws_ssm_parameter", dict(name="/fn", type="String", value=f)),
            ("aws_cloudwatch_metric_alarm", dict(alarm_name="a", alarm_actions=[f])),
            ("aws_secretsmanager_secret_rotation", dict(secret_id="s", rotation_lambda_arn=f, rotation_enabled=True)),
            ("aws_cloudwatch_log_subscription_filter", dict(name="f", log_group_name="/app", destination_arn=f, filter_pattern="")),
            ("aws_lambda_alias", dict(function_name=f.removesuffix(":prod"), name="prod", function_version="1", arn=f.removesuffix(":prod") + ":prod")),
        ])
        self.add(kind, f"x{n}", id=f"x{n}", region=R, **values)




def balancer_open(resources):
    return any(r["type"] == "aws_lb" and "sg-open" in r["values"]["security_groups"] for r in resources)


# ---- one state: the import against the reading -----------------------------------------------------------
def compare(reading, model):
    """What differs, each as (kind, text)."""
    out = []

    def differ(kind, on, binary, mine, why=()):
        if binary != mine:
            out.append((kind, f"{on}: {kind}: the binary has {binary}, the state says {mine}" + (f"  [{'; '.join(sorted(set(why))[:4])}]" if why else "")))
    channels = [(f"{f.address} (calls)", reading.calls[f.address], {f.address}) for f in reading.functions]
    channels += [(u.address, reading.url_channels[u.address], {f.address for f in u.functions}) for u in reading.urls]
    for key, want, to in channels:
        have, is_url = model.declared.get(key), not key.endswith(" (calls)")
        differ("exists", key, have is not None, want.exists() or is_url, want.why)
        if have is None:
            continue
        differ("type", key, have.get("type"), "url" if is_url else "call")
        differ("sendersAll", key, have.get("sendersAll") == "true", want.all, want.why)
        differ("deliversTo", key, model.readers(key), to)
        if not want.all and have.get("sendersAll") != "true":
            differ("senders", key, {model.who(n) for n in model.items(have.get("senders", "[]"))}, want.senders, want.why)
            if not (is_url and want.vague):
                differ("sendersUnread", key, have.get("sendersUnread") == "true", want.unread, want.why)
        else:
            differ("sendersAll alone", key, sorted({"senders", "sendersUnread"} & set(have)), [])
        # Who holds a deed on the channel. Where a URL that the state lacks is meant, the memo does not say which deed.
        for who, s in model.sets.items():
            held = model.rights(s, have["name"])
            if who == "*":
                if held.get("write"):
                    differ("a proven write of anyone", f"{who} on {key}", True, False)
                differ("write of anyone", f"{who} on {key}", "write" in held, want.all or want.lets_all, want.why)
                continue
            if not re.match(r"aws_iam_|arn:aws:iam::\d+:root$", who):
                continue  # who it is, nobody knows: the channel has a trace
            mine = {d for w, d in want.deeds if w == who}
            if who in reading.unread_sets:
                # A limit of the memo: a set whose policy is not read has no deed for it, though its parts are senders.
                reading.hit("limit: a role whose policy is not read holds no deed")
            elif want.lent & {r["values"]["arn"].split(":")[4] for r in reading.resources if r["address"] == who}:
                # Whoever administers that account may give each role of it the other half, and the binary says so.
                differ("the deeds of a set", f"{who} on {key}", mine <= set(held), True, want.why)
            elif not want.vague:
                differ("the deeds of a set", f"{who} on {key}", sorted(set(held) & {"write", "grant"} - ({d for w, d in want.may if w == who} - mine)), sorted(mine), want.why)
            if held.get("write"):
                reading.hit("a write without a mark")
                differ("a proven write", f"{who} on {key}", True, not is_url and who in want.proven)
                if who in want.denied:
                    differ("a proven write that is denied", f"{who} on {key}", "write" in model.rights(s, have["name"], "deny"), True)
    for f in reading.functions:
        delivers = {k for k, c in model.declared.items() if c.get("type") in ("queue", "topic") and f.address in model.readers(k)}
        differ("queues and topics", f.address, sorted(delivers), sorted(reading.delivers[f.address]))
        note = f"// note: {f.address}: the state does not show everyone who calls it" in model.text
        if not reading.calls[f.address].all:
            differ("the note", f.address, note or not reading.calls[f.address].unread, True, reading.calls[f.address].why)
    listed = " ".join(re.findall(r"^// not modeled:.*$", model.text, re.M))
    for address in reading.unmodeled:
        differ("not modeled", address, bool(re.search(re.escape(address) + r"\b", listed)) and address not in model.declared, True)
    for a in list(reading.topics.values()) + list(reading.queues.values()):
        differ("sendersAll", a, model.declared[a].get("sendersAll") == "true", a in reading.open)
    return out


def questions(reading, model):
    """{what is asked, by addresses: the sentence}."""
    name = lambda key: model.declared[key]["name"]
    out = {}
    for f in reading.functions:
        for n in (0, 1):
            out[f"resists {f.address} {n}"] = f"resistsCompromise({name(f.address)}, {n})"
            out[f"resists {f.address} {n} with permissions"] = f"resistsCompromise({name(f.address)}, {n}).withPermissions()"
        for r in reading.by["aws_iam_role"] + reading.by["aws_iam_user"]:
            who = model.sets[r["address"]]["name"]
            out[f"{r['address']} write {f.address}"] = f'cannot({who}, "write", {name(f.address)})'
            out[f"{r['address']} delete {f.address} with 1"] = f'cannot({who}, "delete", {name(f.address)}).withFootholds(1)'
            if f"{f.address} (calls)" in model.declared:
                out[f"{r['address']} write {f.address} (calls)"] = f'cannot({who}, "write", {name(f.address + " (calls)")})'
    return out


def behind(reading, model, f, why):
    """Whether the answer rests on nothing but who sends to queues and topics from which messages come to the function.
    Their senders are read a second time by senders.py."""
    named = re.fullmatch(r"the senders of (.*) are not all read", why)
    flows = {model.declared[c]["name"] for c in reading.flows(f)}
    return named is not None and set(named[1].split(", ")) <= flows


def one(binary, tmp, seed):
    """One seed: (rows hit, verdicts, moves, what is wrong)."""
    path = os.path.join(tmp, str(seed))
    count, bad = collections.Counter(), []
    draw = Draw(seed)
    base = copy.deepcopy(draw.out)
    hits = collections.Counter()
    try:
        model = imported(binary, path, base)
        reading = Reading(base, model.readers)
        differs = compare(reading, model)
        for n in range(1, len(LIMITS) + 1) if differs else []:
            # A state that the binary reads too wide in a way that the memo admits: it has to be the wide reading exactly.
            for wide in itertools.combinations(LIMITS, n):
                again = Reading(base, model.readers, wide)
                if differs and not compare(again, model):
                    reading, differs = again, []
                    for limit in wide:
                        reading.hit(f"limit: {limit}")
        hits = reading.hits
        bad += differs
        asked = questions(reading, model)
        claim = draw.rng.random() < 0.9
        got = dict(zip(asked, ask(binary, path, model, list(asked.values()), True)))
        for f in reading.functions:
            says, why = got[f"resists {f.address} 0"]
            mine = reading.verdict(f, balancer_open(base))
            count[f"one state: {says}"] += 1
            count[f"one state, by the reading: {mine}"] += 1
            if says == "met" and mine != "met":
                bad.append(("FALSE MET", f"resistsCompromise({f.address}, 0) is met, and the state says {mine}"))
            elif not any(c.lets_all for c in [reading.calls[f.address], *reading.url_channels.values()]) and mine == "not decided" and got[f"resists {f.address} 0 with permissions"][0] == "unmet" \
                    and not any("*" in model.sets and model.rights(model.sets["*"], model.declared[g.address]["name"]) for g in reading.functions) \
                    and (reading.calls[f.address].anyone or reading.calls[f.address].vague) and not reading.lets_anyone_be:
                # The same trace: who may call by a URL that the state does not hold is nobody that it shows.
                bad.append(("unmet by a trace", f"resistsCompromise({f.address}, 0).withPermissions() is unmet, and by the state it is {mine}"))
            if mine == "met" and says == "not decided" and behind(reading, model, f, why):
                hits[SENDERS] += 1
            elif says != "met" and says != mine:
                bad.append(("verdict", f"resistsCompromise({f.address}, 0) is {says} ({why}), and the state says {mine}"))
        if not claim:
            got = dict(zip(asked, ask(binary, path, model, list(asked.values()), False)))

        # One thing more.
        what = draw.rng.choice(["url", "permission", "right"])
        f, before = draw.rng.choice(draw.functions), {r["address"] for r in base}
        if what == "url":
            draw.url(f)
            draw.out = [r for r in draw.out if r["type"] != "aws_lambda_resource_policy" or r["address"] in before]
        elif what == "permission":
            draw.permission(f)
        else:
            n = draw.next()
            role = draw.rng.choice([r["values"]["name"] for r in base if r["type"] == "aws_iam_role"])
            draw.add("aws_iam_role_policy", f"p{n}", id=f"{role}:p{n}", name=f"p{n}", role=role, policy=doc(draw.statement(f=f)))
        more = imported(binary, path + "+", draw.out)
        again = questions(Reading(draw.out, more.readers), more)
        then = dict(zip(again, ask(binary, path + "+", more, list(again.values()), claim)))
        added = [r for r in draw.out if r["address"] not in before]
        count[f"more: one {what}"] += 1
        for q, (was, _) in got.items():
            if q not in then:
                # The trace of a URL that the state lacked ends when the state holds the URL. The calls are then those of
                # the URL, and nothing can be asked about a channel that is not there.
                count["more: the channel of the calls is gone"] += 1
                continue
            now, _ = then[q]
            count["more: asked"] += 1
            count[f"more: {was} before"] += 1
            count["more: away from met" if RANK[now] < RANK[was] else "more: the same" if now == was else "more: TOWARD MET"] += 1
            on = [g for g in reading.functions if g.address in q.split()]
            lost = [g for g in on if f"{g.address} (calls)" in model.declared and f"{g.address} (calls)" not in more.declared]
            wrote = lambda g, who, deed: who in model.sets and deed in model.rights(model.sets[who], model.declared[f"{g.address} (calls)"]["name"])
            # A permission of no function lets whom it names write each function by the binary (a limit of the memo), for as
            # long as the model has that part. The answer falls back to the one of the plain check, which has a trace.
            plain, asks = q.removesuffix(" with permissions"), q.endswith(" with permissions")
            if (was, now) == ("unmet", "not decided") and asks and got[plain][0] == then[plain][0] == now \
                    and any(st.nameless for g in on for st in reading.of_function(g)):
                hits[NAMELESS] += 1
                count["more: TOWARD MET"] -= 1
            elif RANK[now] > RANK[was] and any(wrote(g, *held) for g in lost for held in reading.calls[g.address].taken):
                # The channel is gone, and with it a deed that the binary wrote though a Deny takes it (a limit of the memo).
                hits[GONE] += 1
                count["more: TOWARD MET"] -= 1
            elif RANK[now] > RANK[was]:
                bad.append(("toward met", f"{q}: {was} became {now} with {added[0]['type']} {json.dumps(added[0]['values'])}"))
    except AssertionError as e:
        bad.append(("error", str(e)))
    return seed, hits, count, bad


# What the draw has to decide at least once. A row that is never hit was not compared.
ROWS = """right: lambda:InvokeFunction|right: lambda:InvokeFunctionUrl|right: lambda:AddPermission|right: lambda:CreateFunctionUrlConfig
right: lambda:UpdateFunctionUrlConfig|right: lambda:CreateEventSourceMapping on *|right: lambda:UpdateEventSourceMapping
right: lambda:PutResourcePolicy gives nothing|right: lambda:InvokeAsync gives nothing|right: on an alias or a version
url statement: lambda:InvokeFunction under a key it does not have|url: a name that several functions have
deny: covers the function|deny: covers the aliases|deny: covers a part, so nothing
url statement: lambda:InvokeFunction by a URL only|url statement: lambda:InvokeFunctionUrl for one authorization
url statement: no URL of the state is the one (InvokeFunction)|url statement: no URL of the state is the one (InvokeFunctionUrl)
url statement: no URL of the state is the one (UpdateFunctionUrlConfig)
who: a role that parts take|who: a role that no part takes|who: a role of a state machine|who: a trust that is not read|who: a trust of *
who: a trust of an account, a role or a user|who: a trust of an identity provider|who: a trust of another service|who: a user
who: a part with a login of a user|who: a role of another account of the state|who: a policy on a role that is not in the state
who: a policy on a user that is not in the state|who: a policy on a group|who: a policy on a permission set of Identity Center
who: a document that is not read allows everything|policy: an AWS managed one|policy: attached, and its document is not read
policy of the function: * without a condition|policy of the function: * under a condition|policy of the function: * under source keys only
policy of the function: NotPrincipal|policy of the function: a role or a user of its account|policy of the function: its own account
policy of the function: a role or a user that is not in the state|policy of the function: another account|policy of the function: a unique id
policy of the function: a federated or a canonical principal|policy of the function: a Deny is not read
service: no condition|service: a condition that does not ask for its key|service: a value * narrows nothing|service: a source of any account
service: a topic of the state|service: a topic of the state, by a URL only|service: a target group of the state that a balancer forwards to|service: another source
service: another condition alone|service: a text that is no ARN
trace: an event source that is no queue of the state|event source: disabled, so nothing|event source: a queue of the state
event source: a queue of the state, to an alias|subscription: a topic of the state|subscription: a topic of the state, to an alias
trace: a subscription to a topic outside the state|trace: a target group to which no balancer forwards
trace: aws_s3_bucket_notification names the function|trace: aws_cloudwatch_event_target names the function
trace: aws_apigatewayv2_integration names the function|trace: aws_cloudfront_distribution names the function
trace: aws_cloudwatch_metric_alarm names the function|trace: aws_sfn_state_machine names the function
trace: a destination of another function|trace: a rotation of a secret|trace: a filter of a log|a resource that only describes the function
trace: a permission that does not say of which function|trace: a permission that does not say whom it lets in
trace: a permission that does not say what it allows|trace: a policy that is not read|trace: a mapping that does not say of which function
trace: a URL that does not say of which function
url: NONE|url: AWS_IAM|url: null or another word|url: its function is not in the state|url: NONE is anyone
url: NONE, with a policy that shows whom it lets in|url: NONE, with a policy that is not read|url: NONE, with a policy that holds a Deny on a call
name: bare|name: an ARN|name: a partial ARN|name: bare, without a Region|name: bare, of a version or an alias|name: an ARN, of a version or an alias
name: a partial ARN, of a version or an alias|name: null or a text that is not read|a write without a mark|limit: a role whose policy is not read holds no deed
limit: a mapping beside an alias|limit: a permission of no function|sqs_queue: anyone may send|sns_topic: anyone may send"""
SEEN = ["one state: met", "one state: unmet", "one state: not decided", "more: one url", "more: one permission", "more: one right",
        "more: unmet before", "more: not decided before", "more: met before", "more: away from met"]


def main():
    args = sys.argv[1:]
    take = lambda flag, default: args[args.index(flag) + 1] if flag in args else default
    binary, seeds, first, jobs = os.path.abspath(args[0]), int(take("--seeds", 8000)), int(take("--first", 0)), int(take("--jobs", 6))
    keep = take("--keep", "")
    tmp = keep or tempfile.mkdtemp(prefix="p54b-callers")
    os.makedirs(tmp, exist_ok=True)
    with cf.ProcessPoolExecutor(jobs) as ex:
        rows = list(ex.map(one, [binary] * seeds, [tmp] * seeds, range(first, first + seeds), chunksize=4))
    hits, count, wrong = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    for seed, h, c, bad in rows:
        hits.update(h)
        count.update(c)
        for kind, text in bad:
            wrong[kind].append((seed, text))
    wanted = [row for line in ROWS.splitlines() for row in line.split("|")]
    for row in wanted:
        print(f"  {hits[row]:6}  {row}")
    for row in [f"limit: {x}" for x in (LIMITS[0], *LIMITS[3:])] + [GONE, NAMELESS]:
        print(f"  {hits[row]:6}  {row} (rare, may be 0)")
    for row in SEEN + sorted(set(count) - set(SEEN)):
        print(f"  {count[row]:6}  {row}")
    never = [row for row in wanted if not hits[row]] + [row for row in SEEN if not count[row]]
    if seeds >= 1000:
        for row in never:
            print(f"  FAIL never seen: {row}")
    for kind, found in sorted(wrong.items(), key=lambda x: -len(x[1])):
        print(f"  FAIL {kind}: {len(found)}")
        for seed, text in found[:4]:
            print(f"    --first {seed} --seeds 1: {text}")
    n = len({s for found in wrong.values() for s, _ in found})
    bad = n + (len(never) if seeds >= 1000 else 0)
    print(f"callers.py: {seeds} states, {sum(hits.values())} decisions of the memo, {n} states with a difference")
    if not keep and not bad:
        shutil.rmtree(tmp, ignore_errors=True)
    elif bad:
        print(f"  the states and models are in {tmp}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
