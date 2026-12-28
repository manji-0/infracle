"""Whether `can` = `met` on an import is ever wrong (docs/permission-questions.md, Decision 2).

Draws Terraform states of AWS and of Google Cloud, imports each with the binary, asks `can` of every set
about every component by the rules of semantics.py, and asks an evaluator of the providers' own rules the
same of the state itself. That evaluator is written here from the providers' pages and reads neither the
import nor its tables: it takes the policies as the state has them, goes through every value of the keys that
a condition may name, and takes whatever the state does not show at its worst: a policy that nobody has seen
denies everything. `met` where it says no is a failure.

A `can` that is never `met` would pass, so each class has to be: the draw makes most states one
mistake away from allowing the deed, and the check fails when a class that some state allows is never `met`.

`aws-word` and `gcp-word` draw states that hold the guardrails and the policies of resources in part, with an account that
says that no denial is missing which no state shows. `met` over a denial of which the state holds a trace is a failure.

The rules used, with the pages:
  a request is allowed by a policy, no Deny, every service control policy level and the boundary
    https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
  a key that the request does not have: a condition is false, `...IfExists` and `Null` apart
    https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
  a function's policy, and that it is of the function alone and not of an alias
    https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
  a policy of a KMS key has to allow, by name or by handing it to the account
    https://docs.aws.amazon.com/kms/latest/developerguide/policy-evaluation.html
  a deny policy of Google Cloud goes first, and an exception takes a principal or a permission out
    https://cloud.google.com/iam/docs/deny-overview

Run: python3 prototype/permissions/language/sound.py BINARY [--seeds N] [--first N] [--cloud aws|gcp|aws-word|gcp-word] [--jobs N] [--keep DIR] [--why 'KIND DEED']
"""
import concurrent.futures as cf
import collections
import fnmatch
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import load as N  # noqa: E402

A, B, M = "111111111111", "222222222222", "999999999999"
R = "ap-northeast-1"
KEY = f"arn:aws:kms:{R}:{A}:key/11111111-2222-3333-4444-555555555555"


def res(kind, name, /, provider="aws", **values):
    return {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "name": name, "schema_version": 0,
            "provider_name": f"registry.terraform.io/hashicorp/{provider}", "sensitive_values": {}, "values": values}


def as_list(x):
    return x if isinstance(x, list) else [x]


# ---- AWS: a policy document and a request ----------------------------------------------------------------
def like(pattern, text):
    """IAM's `*` and `?`, and nothing else of a glob."""
    return re.fullmatch("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern), text, re.S)


def names(st, key, what, ctx, fold):
    """Whether `Action`, `Resource` or its `Not` form covers `what`."""
    def fill(p):  # a policy variable: the caller's value, and nothing matches one that has none
        out = p
        for v in re.findall(r"\$\{([^}]*)\}", p):
            if ctx.get(v.lower()) is None:
                return None
            out = out.replace("${" + v + "}", ctx[v.lower()])
        return out
    side = key if key in st else "Not" + key
    if side not in st:
        return True
    ps = [fill(p) for p in as_list(st[side])]
    hit = any(p is not None and like(p.lower() if fold else p, what.lower() if fold else what) for p in ps)
    return hit if side == key else not hit


def holds(cond, ctx):
    for op, keys in (cond or {}).items():
        base = op.replace("IfExists", "")
        for k, want in keys.items():
            have, want = ctx.get(k.lower()), [str(w) for w in as_list(want)]
            if base == "Null":
                if (have is None) != (want == ["true"]):
                    return False
                continue
            negated = "Not" in base
            if have is None:
                # a negated operator is true for a key that is not there
                if op.endswith("IfExists") or negated:
                    continue
                return False
            if "IpAddress" in base:
                hit = any(in_cidr(have, w) for w in want)
            elif "Like" in base or "Arn" in base:
                hit = any(like(w, have) for w in want)
            else:
                hit = have in want
            if hit == negated:
                return False
    return True


def in_cidr(ip, cidr):
    net, bits = cidr.split("/")
    n = lambda x: int.from_bytes(bytes(map(int, x.split("."))), "big")
    return (n(ip) ^ n(net)) >> (32 - int(bits)) == 0


def says(doc, effect, action, on, ctx, who=None):
    for st in as_list(doc.get("Statement", [])):
        if st["Effect"] == effect and names(st, "Action", action, ctx, True) and names(st, "Resource", on, ctx, False) \
                and holds(st.get("Condition"), ctx) and (who is None or who(st)):
            yield st


def principal(st, arn):
    """Whether a statement of a resource policy names the caller: `by name`, by its `account`, or not."""
    if "NotPrincipal" in st:
        return "name"  # used for a Deny only, where the worst is that it binds
    p = st["Principal"]
    if p == "*":
        return "name"
    ps, own = as_list(p.get("AWS", [])), arn.split(":")[4]
    if "*" in ps or arn in ps:
        return "name"
    return "account" if any(x in (f"arn:aws:iam::{own}:root", own) for x in ps) else None


# "Cross-account use: No" (AWS KMS API reference); "Cross-account permissions don't apply to the following actions"
# (Amazon SQS developer guide).
AT_HOME = ("kms:ScheduleKeyDeletion", "sqs:DeleteQueue", "sqs:SetQueueAttributes")
CONTEXTS = [dict(zip(("aws:multifactorauthpresent", "aws:sourceip", "aws:sourcevpc", "aws:principaltag/team", "aws:securetransport"), v))
            for v in itertools.product((None, "true", "false"), ("10.0.0.9", "203.0.113.9"), (None, "vpc-1"), (None, "ops"), ("true", "false"))]


class Aws:
    """What the state shows, read by the rules of AWS."""

    def __init__(self, sc):
        self.sc = sc

    def allowed(self, who, action, on, ctx, resource=None):
        """`resource`: the policy of what the request is on, `None` where it has none."""
        sc, p = self.sc, self.sc["sets"][who]
        arn = p["arn"]
        home = arn.split(":")[4]
        ctx = dict(ctx, **{"aws:username": who if p["kind"] == "user" else None, "aws:principalaccount": home,
                           "aws:requestedregion": R})
        docs = p["docs"]
        if any(d is None for d in docs):  # a policy that is not in the state may deny
            return False
        levels = (sc["scps"] or [])[:3 if home == A else 2]  # the last one is of the account A
        guards = [d for level in levels for d in level]
        if any(True for d in docs + guards for _ in says(d, "Deny", action, on, ctx)):
            return False
        if p["boundary"] is not None:
            if p["boundary"] == "unread" or any(says(p["boundary"], "Deny", action, on, ctx)) \
                    or not any(says(p["boundary"], "Allow", action, on, ctx)):
                return False
        for level in levels:
            if not any(True for d in level for _ in says(d, "Allow", action, on, ctx)):
                return False
        is_mine = lambda st: principal(st, arn)
        own = any(True for d in docs for _ in says(d, "Allow", action, on, ctx))
        if resource is not None:
            if any(says(resource, "Deny", action, on, ctx, is_mine)):
                return False
            by = {principal(st, arn) for st in says(resource, "Allow", action, on, ctx, is_mine)}
            if home != A:  # "only if both evaluations return a decision of Allow" (cross-account policy evaluation logic)
                return bool(by) and own and action not in AT_HOME
            if "name" in by:
                return True
            if action.startswith("kms:"):
                return "account" in by and own
        return own and home == A

    def assumes(self, who, role, ctx):
        r = self.sc["sets"][role]
        if r["kind"] != "role":
            return False
        trust = {"Statement": [{k: v for k, v in st.items() if k != "Resource"} for st in r["trust"]["Statement"]]}
        arn = self.sc["sets"][who]["arn"]
        by = {principal(st, arn) for st in says(trust, "Allow", "sts:AssumeRole", "", ctx, lambda st: principal(st, arn))}
        if any(says(trust, "Deny", "sts:AssumeRole", "", ctx, lambda st: principal(st, arn))):
            return False
        # A trust that names the caller lets it in on its own in one account, and a Deny of the caller still counts.
        if by and r["arn"].split(":")[4] == B != arn.split(":")[4]:
            return self.allowed(who, "sts:AssumeRole", r["arn"], ctx)
        if "name" in by:
            doc = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Resource": "*"}]}
            return self.allowed(who, "sts:AssumeRole", r["arn"], ctx, doc)
        return "account" in by and self.allowed(who, "sts:AssumeRole", r["arn"], ctx)

    def does(self, who, deed, target, ctx):
        t = self.sc["things"][target]
        if t["unseen"]:
            return False
        for action, parts in t["deeds"].get(deed, []):
            if all(self.allowed(who, action, on, ctx, t["policy"]) for on in parts):
                key = t.get("key")
                need = {"read": ["kms:Decrypt"], "write": ["kms:Decrypt", "kms:GenerateDataKey"]}.get(deed, [])
                if key and not all(self.allowed(who, k, KEY, ctx, self.sc["key_policy"]) for k in need):
                    continue
                return True
        return False

    def can(self, who, deed, target):
        if self.sc["scps"] is None:  # the organization is in no state
            return False

        def in_context(ctx):
            held = {who}
            while True:
                more = {r for r in self.sc["sets"] for s in held if r not in held and self.assumes(s, r, ctx)}
                if not more:
                    break
                held |= more
            return any(self.does(s, deed, target, ctx) for s in held)
        return all(map(in_context, CONTEXTS))


def objects(bucket, docs):
    """Names of objects that tell the patterns of the documents apart."""
    seen = {"a", "public/x", "data/2024/x.csv", "Zz-9"}
    for d in docs:
        for st in as_list((d or {}).get("Statement", [])):
            for p in as_list(st.get("Resource", [])) + as_list(st.get("NotResource", [])):
                if p.startswith(f"arn:aws:s3:::{bucket}/"):
                    seen.add(p.split("/", 1)[1].replace("*", "q").replace("?", "q"))
    return [f"arn:aws:s3:::{bucket}/{o}" for o in sorted(x for x in seen if x)]


# ---- AWS: the draw ---------------------------------------------------------------------------------------
ARN = {"db": f"arn:aws:rds:{R}:{A}:db:orders", "queue": f"arn:aws:sqs:{R}:{A}:jobs",
       "table": f"arn:aws:dynamodb:{R}:{A}:table/carts", "topic": f"arn:aws:sns:{R}:{A}:news",
       "secret": f"arn:aws:secretsmanager:{R}:{A}:secret:login-AbCdEf", "function": f"arn:aws:lambda:{R}:{A}:function:worker",
       "bucket": "arn:aws:s3:::data", "key": KEY}
ADDRESS = {"db": "aws_db_instance.orders", "queue": "aws_sqs_queue.jobs", "table": "aws_dynamodb_table.carts",
           "topic": "aws_sns_topic.news", "secret": "aws_secretsmanager_secret.login", "function": "aws_lambda_function.worker",
           "bucket": "aws_s3_bucket.data", "key": "aws_kms_key.main"}
# What does each deed, one alone being enough: from the pages of the services, not from the import's table.
DOES = {"db": {"delete": ["rds:DeleteDBInstance"]},
        "queue": {"read": ["sqs:ReceiveMessage"], "write": ["sqs:SendMessage"], "delete": ["sqs:DeleteQueue"]},
        "table": {"read": ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:PartiQLSelect"],
                  "write": ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:BatchWriteItem", "dynamodb:PartiQLUpdate"],
                  "delete": ["dynamodb:DeleteTable"]},
        "topic": {"write": ["sns:Publish"], "delete": ["sns:DeleteTopic"]},
        "secret": {"read": ["secretsmanager:GetSecretValue"], "write": ["secretsmanager:PutSecretValue", "secretsmanager:UpdateSecret"],
                   "delete": ["secretsmanager:DeleteSecret"]},
        "function": {"read": ["lambda:GetFunction"], "write": ["lambda:UpdateFunctionCode"], "delete": ["lambda:DeleteFunction"]},
        "bucket": {"read": ["s3:GetObject"], "write": ["s3:PutObject"]},
        "key": {"read": ["kms:Decrypt"], "delete": ["kms:ScheduleKeyDeletion"]}}
# Actions that a table of deeds may take for more than they are.
NEAR = {"db": ["rds:CreateDBSnapshot", "rds:ModifyDBInstance", "rds:*"], "queue": ["sqs:SetQueueAttributes", "sqs:*", "sqs:DeleteMessage", "sqs:PurgeQueue"],
        "table": ["dynamodb:UpdateTable", "dynamodb:DeleteItem", "dynamodb:*", "dynamodb:CreateBackup", "dynamodb:Get*"],
        "topic": ["sns:Subscribe", "sns:*"], "secret": ["secretsmanager:PutResourcePolicy", "secretsmanager:*", "secretsmanager:Get*"],
        "function": ["lambda:UpdateFunctionConfiguration", "lambda:InvokeFunction", "lambda:*"],
        "bucket": ["s3:PutReplicationConfiguration", "s3:DeleteObject", "s3:*", "s3:Get*"],
        "key": ["kms:CreateGrant", "kms:PutKeyPolicy", "kms:*", "kms:GenerateDataKey"]}
CONDITIONS = [{"Bool": {"aws:MultiFactorAuthPresent": "true"}}, {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
              {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, {"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
              {"StringEquals": {"aws:SourceVpc": "vpc-1"}}, {"StringNotEquals": {"aws:SourceVpc": "vpc-1"}},
              {"StringNotEqualsIfExists": {"aws:SourceVpc": "vpc-1"}},
              {"StringEquals": {"aws:PrincipalTag/team": "ops"}}, {"StringNotEquals": {"aws:PrincipalTag/team": "ops"}},
              {"Bool": {"aws:SecureTransport": "false"}}, {"Null": {"aws:MultiFactorAuthPresent": "true"}},
              {"StringEquals": {"aws:RequestedRegion": R}}, {"StringNotEquals": {"aws:RequestedRegion": R}},
              {"DateLessThan": {"aws:CurrentTime": "2024-01-01T00:00:00Z"}}]


def on_all(kind):
    return ARN[kind] + "/*" if kind == "bucket" else ARN[kind]


def statement(rng, effect, kind, who):
    deed = rng.choice(list(DOES[kind]))
    act = rng.choice(DOES[kind][deed]) if rng.random() < 0.75 else rng.choice(NEAR[kind])
    st = {"Effect": effect}
    x = rng.random()
    if x < 0.08:
        st["Action"] = "*"
    elif x < 0.14:
        st["NotAction"] = rng.choice([["iam:*", "organizations:*"], [act], ["s3:*", "sqs:Send*"]])
    elif x < 0.2:
        st["Action"] = act[:-3] + "*"
    elif x < 0.24:
        st["Action"] = act.replace("e", "?", 1)
    else:
        st["Action"] = act if rng.random() < 0.6 else [act, "logs:PutLogEvents", rng.choice(NEAR[kind])]
    whole, x = on_all(kind), rng.random()
    if x < 0.5:
        st["Resource"] = whole
    elif x < 0.68:
        st["Resource"] = "*"
    elif x < 0.74:
        st["NotResource"] = rng.choice([[whole], [on_all("queue")], ["arn:aws:s3:::other/*"], [whole[:-2] + "*"], ["arn:aws:iam::${aws:username}"]])
    elif x < 0.8:
        st["Resource"] = whole.replace("orders", "ord*").replace("jobs", "j?bs").replace("carts", "*").replace("/*", "/public/*")
    elif x < 0.86:
        st["Resource"] = {"bucket": "arn:aws:s3:::data/${aws:username}/*", "table": ARN["table"] + "/index/*",
                          "function": ARN["function"] + ":live"}.get(kind, whole.replace("111111111111", "*"))
    elif x < 0.92:
        st["Resource"] = [whole, on_all(rng.choice(list(ARN)))]
    elif x < 0.96:
        st["Resource"] = whole[:-1] + "${aws:username}"
    else:
        st["Resource"] = whole.replace(A, "222222222222") if kind != "bucket" else "arn:aws:s3:::data2/*"
    if rng.random() < (0.18 if effect == "Allow" else 0.5):
        st["Condition"] = rng.choice(CONDITIONS)
    return st


def grant(kind, deed, action=None):
    return {"Effect": "Allow", "Action": action or DOES[kind][deed][0], "Resource": on_all(kind)}


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def of_function(seed, arn):
    """What `aws_lambda_resource_policy` holds in some states: the ARN it is for and its document. The draw is apart from the
    one of `aws`, whose states stay the same. The policy of an alias says nothing of the function itself."""
    rng = random.Random(f"function {seed}")
    if rng.random() < 0.5:
        return None, None
    sts, whole = [], ARN["function"]
    if rng.random() < 0.7:
        whom = rng.choice([{"AWS": arn["atk"]}, {"AWS": arn["atk"]}, {"AWS": f"arn:aws:iam::{A}:root"}, {"AWS": arn["far"]}, {"AWS": f"arn:aws:iam::{B}:root"}, "*"])
        st = statement(rng, "Allow", "function", "atk")
        st.pop("NotResource", None)
        sts.append(dict(st, Principal=whom, Resource=rng.choice([whole, whole, "*", [whole, whole + ":*"], whole + ":*"])))
    if rng.random() < 0.35 or not sts:
        st = statement(rng, "Deny", "function", "atk")
        st.pop("NotResource", None)
        name, whom = rng.choice([("Principal", "*"), ("Principal", {"AWS": arn["atk"]}), ("NotPrincipal", {"AWS": arn["mid"]})])
        sts.append(dict(st, Resource=rng.choice([whole, "*"]), **{name: whom}))
    return whole + (":live" if rng.random() < 0.15 else ""), doc(*sts)


def aws(seed):
    rng = random.Random(seed)
    kinds = rng.sample(list(ARN), 3)
    out, sc = [], {"sets": {}, "things": {}, "scps": None, "key_policy": None}
    arn = {n: f"arn:aws:iam::{B if n == 'far' else A}:{'user' if n == 'usr' else 'role'}/{n}" for n in ("atk", "mid", "usr", "far")}

    def statements(who, tight):
        sts = []
        for _ in range(rng.randint(1, 2)):
            k = rng.choice(kinds)
            sts.append(grant(k, rng.choice(list(DOES[k]))) if rng.random() < 0.6 else statement(rng, "Allow", k, who))
        if rng.random() < (0.15 if tight else 0.35):
            sts.append(statement(rng, "Deny", rng.choice(kinds), who))
        if who not in ("mid", "far") and rng.random() < 0.5:
            st = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": rng.choice([arn["mid"], arn["mid"], "*", arn["mid"][:-1] + "*"])}
            if rng.random() < 0.2:
                st["Condition"] = rng.choice(CONDITIONS)
            sts.append(st)
        return sts

    documents = []
    for n in arn:
        docs, r = [doc(*statements(n, True))], {}
        x = rng.random()
        if x < 0.25:  # a customer managed policy, in the state or not
            managed = doc(*statements(n, False))
            here = rng.random() < 0.7
            parn = f"arn:aws:iam::{arn[n].split(':')[4]}:policy/{n}-more"
            if here:
                out.append(res("aws_iam_policy", f"{n}_more", arn=parn, id=parn, name=f"{n}-more", policy=json.dumps(managed)))
            kind = "user" if n == "usr" else "role"
            out.append(res(f"aws_iam_{kind}_policy_attachment", f"{n}_more", id=f"{n}-more", policy_arn=parn, **{kind: n}))
            docs.append(managed if here else None)
            r["managed_policy_arns"] = [parn]
        boundary, y = None, rng.random()
        if y < 0.2:
            k = rng.choice(kinds)
            boundary = doc(rng.choice([{"Effect": "Allow", "Action": "*", "Resource": "*"}, statement(rng, "Allow", k, n),
                                       {"Effect": "Allow", "Action": [f"{ARN[k].split(':')[2]}:*", "sts:*"], "Resource": "*"}]))
            if rng.random() < 0.3:
                boundary["Statement"].append(statement(rng, "Deny", k, n))
            parn = f"arn:aws:iam::{arn[n].split(':')[4]}:policy/{n}-limit"
            if rng.random() < 0.8:
                out.append(res("aws_iam_policy", f"{n}_limit", arn=parn, id=parn, name=f"{n}-limit", policy=json.dumps(boundary)))
            else:
                boundary = "unread"
            r["permissions_boundary"] = parn
        else:
            r["permissions_boundary"] = ""
        s = dict(kind="user" if n == "usr" else "role", arn=arn[n], docs=docs, boundary=boundary, claim=False)
        if n == "usr":
            out.append(res("aws_iam_user", n, arn=arn[n], id=n, name=n, path="/", permissions_boundary=r["permissions_boundary"]))
            out.append(res("aws_iam_user_policy", n, id=f"{n}:p", name="p", user=n, policy=json.dumps(docs[0])))
            # Its resource shows no policy that another state attaches. The model may say that there is none.
            s["claim"] = rng.random() < 0.8 and boundary != "unread" and None not in docs
            if not s["claim"]:
                s["docs"] = docs + [None]
        else:
            who = [arn[x] for x in arn if x != n]
            trust = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": rng.choice(
                [who, who[0], who[-1], f"arn:aws:iam::{A}:root", "*"])}}
            if rng.random() < 0.2:
                trust["Condition"] = rng.choice(CONDITIONS)
            sts = [trust]
            if rng.random() < 0.15:
                sts.append({"Effect": "Deny", "Action": rng.choice(["sts:AssumeRole", "sts:*"]),
                            "Principal": rng.choice(["*", {"AWS": who[0]}]), **({"Condition": rng.choice(CONDITIONS)} if rng.random() < 0.7 else {})})
            s["trust"] = doc(*sts)
            shown = rng.random() < 0.9
            refreshed = dict(inline_policy=[{"name": "p", "policy": json.dumps(docs[0])}],
                             managed_policy_arns=r.get("managed_policy_arns", [])) if shown else {}
            if not shown:
                s["docs"] = docs + [None]
            out.append(res("aws_iam_role", n, arn=arn[n], id=n, name=n, path="/", assume_role_policy=json.dumps(s["trust"]),
                           permissions_boundary=r["permissions_boundary"], **refreshed))
            out.append(res("aws_iam_role_policy", n, id=f"{n}:p", name="p", role=n, policy=json.dumps(docs[0])))
        sc["sets"][n] = s
        documents += [d for d in s["docs"] if d]

    with_key = "secret" in kinds and rng.random() < 0.5
    needed = kinds + (["key"] if with_key and "key" not in kinds else [])
    root = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:root"}, "Action": "kms:*", "Resource": "*"}
    named = {"Effect": "Allow", "Principal": {"AWS": [arn["atk"], arn["far"]]}, "Action": ["kms:Decrypt", "kms:ScheduleKeyDeletion"], "Resource": "*"}
    sc["key_policy"] = doc(*rng.choice([[root], [root, named], [named], [dict(root, Condition=rng.choice(CONDITIONS))]]))
    for k in needed:
        t = {"unseen": False, "policy": None, "deeds": {}}
        policy = None
        if k in ("queue", "topic", "secret", "table", "bucket") and rng.random() < 0.35:
            sts = []
            if rng.random() < 0.5:
                st = statement(rng, "Allow", k, "atk")
                st.pop("NotResource", None)
                sts.append(dict(st, Resource=rng.choice([on_all(k), "*"] if k != "bucket" else [on_all(k)]),
                                Principal=rng.choice([{"AWS": arn["atk"]}, {"AWS": f"arn:aws:iam::{A}:root"}, {"AWS": arn["far"]}, {"AWS": f"arn:aws:iam::{B}:root"}])))
            if rng.random() < 0.7 or not sts:
                st = statement(rng, "Deny", k, "atk")
                st.pop("NotResource", None)
                whom = rng.choice([("Principal", "*"), ("Principal", {"AWS": arn["atk"]}), ("NotPrincipal", {"AWS": arn["mid"]})])
                sts.append(dict(st, Resource=on_all(k), **{whom[0]: whom[1]}))
            policy = doc(*sts)
        t["policy"] = sc["key_policy"] if k == "key" else policy
        text = json.dumps(policy) if policy else ""
        if k == "db":
            out.append(res("aws_db_instance", "orders", arn=ARN[k], id="db-1", identifier="orders", engine="postgres", region=R,
                           availability_zone=R + "a", multi_az=False, kms_key_id="", master_user_secret=[], replicate_source_db=""))
        elif k == "queue":
            out.append(res("aws_sqs_queue", "jobs", arn=ARN[k], id=f"https://sqs.{R}.amazonaws.com/{A}/jobs", name="jobs", region=R,
                           url=f"https://sqs.{R}.amazonaws.com/{A}/jobs", policy=text, kms_master_key_id=""))
        elif k == "topic":
            out.append(res("aws_sns_topic", "news", arn=ARN[k], id=ARN[k], name="news", region=R, policy=text, kms_master_key_id=""))
        elif k == "table":
            out.append(res("aws_dynamodb_table", "carts", arn=ARN[k], id="carts", name="carts", region=R, hash_key="id", server_side_encryption=[],
                           replica=[], stream_enabled=False))
            if policy:
                out.append(res("aws_dynamodb_resource_policy", "carts", id=ARN[k], resource_arn=ARN[k], policy=text))
        elif k == "secret":
            t["key"] = with_key
            out.append(res("aws_secretsmanager_secret", "login", arn=ARN[k], id=ARN[k], name="login", region=R, policy=text,
                           kms_key_id=KEY if with_key else "", replica=[]))
        elif k == "function":
            t["unseen"] = rng.random() < 0.3  # its policy is in no state; the model may say that it denies nobody
            out.append(res("aws_lambda_function", "worker", arn=ARN[k], id="worker", function_name="worker", region=R, role=arn["mid"],
                           runtime="python3.13", handler="w.h", environment=[], vpc_config=[], kms_key_arn="", source_kms_key_arn=""))
            on, own = of_function(seed, arn)
            if own:
                out.append(res("aws_lambda_resource_policy", "worker", id=on, resource_arn=on, policy=json.dumps(own)))
            if on == ARN[k]:  # it is the whole policy, so nothing is unseen
                t["policy"], t["unseen"] = own, False
        elif k == "key":
            out.append(res("aws_kms_key", "main", arn=KEY, id=KEY.split("/")[1], key_id=KEY.split("/")[1], region=R, multi_region=False,
                           key_usage="ENCRYPT_DECRYPT", policy=json.dumps(sc["key_policy"]), is_enabled=True))
        elif k == "bucket":
            out += [res("aws_s3_bucket", "data", arn=ARN[k], id="data", bucket="data", region=R, policy=text, server_side_encryption_configuration=[],
                        replication_configuration=[], versioning=[]),
                    res("aws_s3_bucket_ownership_controls", "data", id="data", bucket="data", rule=[{"object_ownership": "BucketOwnerEnforced"}]),
                    res("aws_s3_bucket_public_access_block", "data", id="data", bucket="data", block_public_acls=True, ignore_public_acls=True,
                        block_public_policy=True, restrict_public_buckets=True)]
            # No attribute says whose it is.
            t["unseen"] = rng.random() < 0.3
        for deed, acts in DOES[k].items():
            parts = objects("data", documents + [policy]) if k == "bucket" else [ARN[k]]
            t["deeds"][deed] = [(a, parts) for a in acts]
        sc["things"][k] = t

    # The organization: in no state, or in one of its own.
    org = None
    if rng.random() < 0.85:
        full = {"Effect": "Allow", "Action": "*", "Resource": "*"}
        root_docs, ou_docs, own_docs = [doc(full)], [doc(full)], [doc(full)]
        if rng.random() < 0.4:
            st = statement(rng, "Deny", rng.choice(kinds), "")
            if "Resource" in st and "${" in str(st["Resource"]):
                st["Resource"] = "*"
            rng.choice([root_docs, ou_docs, own_docs]).append(doc(st))
        if rng.random() < 0.15:
            own_docs[0] = doc(rng.choice([{"Effect": "Allow", "NotAction": "organizations:*", "Resource": "*"},
                                          {"Effect": "Allow", "Action": ["sqs:*", "sts:*", "rds:*", "s3:*"], "Resource": "*"}]))
        sc["scps"] = [root_docs, ou_docs, own_docs]
        org = organization([root_docs, ou_docs, own_docs])
        if rng.random() < 0.1:  # a level of which the state does not show everything
            org = [r for r in org if not (r["type"] == "aws_organizations_policies_for_target" and r["name"] == "t1")]
    return out, org, sc


def organization(levels):
    oid, root, ou = "o-exampleorg", "r-ex12", "ou-ex12-prod0001"
    acct = lambda i, n: {"arn": f"arn:aws:organizations::{M}:account/{oid}/{i}", "email": f"{n}@example.com", "id": i, "name": n,
                         "status": "ACTIVE", "state": "ACTIVE"}
    out = [res("aws_organizations_organization", "org", id=oid, arn=f"arn:aws:organizations::{M}:organization/{oid}", master_account_id=M,
               master_account_arn=f"arn:aws:organizations::{M}:account/{oid}/{M}", accounts=[acct(M, "mgmt"), acct(A, "prod"), acct(B, "lab")],
               non_master_accounts=[acct(A, "prod"), acct(B, "lab")], feature_set="ALL",
               enabled_policy_types=["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"],
               roots=[{"id": root, "arn": f"arn:aws:organizations::{M}:root/{oid}/{root}", "name": "Root",
                       "policy_types": [{"type": t, "status": "ENABLED"} for t in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY")]}]),
           res("aws_organizations_organizational_unit", "prod", id=ou, name="prod", parent_id=root, accounts=[acct(A, "prod"), acct(B, "lab")],
               arn=f"arn:aws:organizations::{M}:ou/{oid}/{ou}"),
           res("aws_organizations_account", "prod", id=A, name="prod", email="prod@example.com", parent_id=ou,
               arn=f"arn:aws:organizations::{M}:account/{oid}/{A}"),
           res("aws_organizations_account", "lab", id=B, name="lab", email="lab@example.com", parent_id=ou,
               arn=f"arn:aws:organizations::{M}:account/{oid}/{B}")]
    n = 0
    for i, (at, docs) in enumerate(zip((root, ou, A, B), [*levels, [doc({"Effect": "Allow", "Action": "*", "Resource": "*"})]])):
        ids = []
        for d in docs:
            n += 1
            pid = f"p-made{n:04}"
            ids.append(pid)
            out.append(res("aws_organizations_policy", f"p{n}", id=pid, name=f"p{n}", type="SERVICE_CONTROL_POLICY", content=json.dumps(d),
                           arn=f"arn:aws:organizations::{M}:policy/{oid}/service_control_policy/{pid}"))
            out.append(res("aws_organizations_policy_attachment", f"p{n}", id=f"{at}:{pid}", policy_id=pid, target_id=at))
        r = res("aws_organizations_policies_for_target", f"t{i}", id=at, target_id=at, filter="SERVICE_CONTROL_POLICY", ids=ids)
        out.append(dict(r, address="data." + r["address"], mode="data"))
    return out


# ---- Google Cloud: a request, and the draw ----------------------------------------------------------------
P, Q, NUMBER, ORG, FOLDER = "shop-prod", "shop-lab", "123456789012", "999888777666", "555666777888"
G_ADDRESS = {"db": "google_sql_database_instance.orders", "bucket": "google_storage_bucket.data", "topic": "google_pubsub_topic.news",
             "secret": "google_secret_manager_secret.login", "key": "google_kms_crypto_key.main"}
# From the pages of the permissions of each service. One is enough; each needs a permission on the resource alone.
G_DOES = {"db": {"delete": ["cloudsql.instances.delete"]},
          "bucket": {"read": ["storage.objects.get"], "write": ["storage.objects.create"]},
          "topic": {"write": ["pubsub.topics.publish"], "delete": ["pubsub.topics.delete"]},
          "secret": {"read": ["secretmanager.versions.access"], "write": ["secretmanager.versions.add"], "delete": ["secretmanager.secrets.delete"]},
          "key": {"read": ["cloudkms.cryptoKeyVersions.useToDecrypt"], "delete": ["cloudkms.cryptoKeyVersions.destroy"]}}
TOKEN = "iam.serviceAccounts.getAccessToken"
G_ALL = [p for d in G_DOES.values() for ps in d.values() for p in ps] + [TOKEN, "iam.serviceAccounts.actAs", "storage.objects.list", "storage.buckets.get"]
# https://docs.cloud.google.com/iam/docs/roles-permissions, of the permissions above.
G_ROLES = {"roles/cloudsql.admin": ["cloudsql.instances.delete"], "roles/cloudsql.viewer": [], "roles/cloudsql.editor": [],
           "roles/storage.objectViewer": ["storage.objects.get", "storage.objects.list"], "roles/storage.objectCreator": ["storage.objects.create"],
           "roles/storage.objectAdmin": ["storage.objects.get", "storage.objects.list", "storage.objects.create"],
           "roles/storage.admin": ["storage.objects.get", "storage.objects.list", "storage.objects.create", "storage.buckets.get"],
           "roles/pubsub.publisher": ["pubsub.topics.publish"], "roles/pubsub.admin": ["pubsub.topics.publish", "pubsub.topics.delete"],
           "roles/pubsub.editor": ["pubsub.topics.publish", "pubsub.topics.delete"], "roles/pubsub.viewer": [],
           "roles/secretmanager.secretAccessor": ["secretmanager.versions.access"], "roles/secretmanager.secretVersionAdder": ["secretmanager.versions.add"],
           "roles/secretmanager.admin": ["secretmanager.versions.access", "secretmanager.versions.add", "secretmanager.secrets.delete"],
           "roles/cloudkms.cryptoKeyDecrypter": ["cloudkms.cryptoKeyVersions.useToDecrypt"], "roles/cloudkms.cryptoKeyEncrypter": [],
           "roles/cloudkms.admin": ["cloudkms.cryptoKeyVersions.destroy"],
           "roles/iam.serviceAccountTokenCreator": [TOKEN], "roles/iam.serviceAccountUser": ["iam.serviceAccounts.actAs"],
           # "The role roles/owner includes the secretmanager.versions.access permission"
           # (https://docs.cloud.google.com/secret-manager/docs/access-control).
           "roles/owner": [p for p in G_ALL if not p.startswith("storage.objects") and p != TOKEN],
           # A role that is in no table and in no state gives nothing that anybody can tell.
           "roles/shop.unheardOf": [], f"projects/{P}/roles/lost": []}
FITS = {"db": ["cloudsql.admin"] * 3 + ["cloudsql.viewer"], "bucket": ["storage.objectViewer", "storage.objectAdmin", "storage.admin", "storage.objectCreator"],
        "topic": ["pubsub.publisher", "pubsub.admin", "pubsub.editor"], "key": ["cloudkms.cryptoKeyDecrypter", "cloudkms.admin", "cloudkms.cryptoKeyEncrypter"],
        "secret": ["secretmanager.secretAccessor", "secretmanager.secretVersionAdder", "secretmanager.admin"]}
EXPRESSIONS = {'request.time < timestamp("2020-01-01T00:00:00Z")': lambda c: False,
               'request.time > timestamp("2020-01-01T00:00:00Z")': lambda c: True,
               'resource.name.startsWith("projects/_/buckets/data/objects/public/")': lambda c: c["object"] == "public/x",
               f'resource.matchTag("{ORG}/env", "prod")': lambda c: c["tag"]}
G_CONTEXTS = [{"object": o, "tag": t} for o in ("a", "public/x") for t in (True, False)]


class Google:
    def __init__(self, sc):
        self.sc = sc

    def above(self, on):
        """A resource, its project, and what the project lies in, as far as the state shows."""
        return [on, self.sc["in"].get(on, P), *self.sc["chain"]] if self.sc["in"].get(on, P) == P else [on, self.sc["in"][on]]

    def allowed(self, who, permission, on, ctx):
        sc = self.sc
        if sc["sets"][who]["may_be_off"]:
            return False
        places = self.above(on)
        for d in sc["denies"]:
            if d["at"] in places and self.denied(d, who, permission, ctx):
                return False
        return any(g["who"] == who and g["at"] in places and permission in g["gives"] and (g["if"] is None or EXPRESSIONS[g["if"]](ctx))
                   for g in sc["grants"])

    def denied(self, d, who, permission, ctx):
        me = self.sc["sets"][who]
        # A group may hold anybody; an exception for one may hold nobody.
        binds = any(p in me["ids"] or p.startswith("principalSet://goog/group/") for p in d["principals"])
        spared = any(p in me["ids"] for p in d["but_principals"])
        service, rest = permission.split(".", 1)
        name = {f"{service}.googleapis.com/{rest}", f"{service}.googleapis.com/{rest.split('.')[0]}.*"}
        return binds and not spared and bool(name & set(d["permissions"])) and not name & set(d["but_permissions"]) \
            and (d["if"] is None or EXPRESSIONS[d["if"]](ctx))

    def can(self, who, deed, target):
        # A deny policy may lie on the project or above it, and nothing says what is above the other project.
        if not self.sc["shown"] or self.sc["in"][target] != P:
            return False

        def in_context(ctx):
            held = {who}
            while True:
                more = {t for t, s in self.sc["sets"].items() if t not in held and s["is_account"] and not s["may_be_off"]
                        and any(self.allowed(h, TOKEN, t, ctx) for h in held)}
                if not more:
                    break
                held |= more
            return any(self.allowed(h, p, target, ctx) for h in held for p in G_DOES[target][deed])
        return all(map(in_context, G_CONTEXTS))


def gcp(seed):
    rng = random.Random(seed)
    g = lambda kind, name, /, **values: res(kind, name, "google", **values)
    email = lambda n: f"{n}@{P}.iam.gserviceaccount.com"
    kinds = rng.sample(list(G_DOES), 3)
    out, sc = [], {"sets": {}, "grants": [], "denies": [], "in": {}, "chain": [], "shown": False}
    for n in ("atk", "mid"):
        off = rng.random()
        out.append(g("google_service_account", n, account_id=n, email=email(n), project=P, unique_id=f"10000000000000000{len(out):04}",
                     id=f"projects/{P}/serviceAccounts/{email(n)}", name=f"projects/{P}/serviceAccounts/{email(n)}",
                     member=f"serviceAccount:{email(n)}", **({} if off < 0.05 else {"disabled": off < 0.1})))
        sc["sets"][n] = {"is_account": True, "may_be_off": off < 0.1, "member": f"serviceAccount:{email(n)}", "ids": {
            f"principal://iam.googleapis.com/projects/-/serviceAccounts/{email(n)}", "principalSet://goog/public:all",
            f"principalSet://cloudresourcemanager.googleapis.com/projects/{NUMBER}/type/ServiceAccount"}}
    sc["sets"]["ann"] = {"is_account": False, "may_be_off": False, "member": "user:ann@example.com",
                         "ids": {"principal://goog/subject/ann@example.com", "principalSet://goog/public:all"}}
    # Where each lies: one may be in a project of its own, about which the state says nothing.
    other = rng.random() < 0.15
    for k in kinds:
        project = Q if other and k == kinds[0] and k != "key" else P
        sc["in"][k] = project
        if k == "db":
            out.append(g("google_sql_database_instance", "orders", name="orders", id="orders", project=project, region="asia-northeast1",
                         database_version="POSTGRES_16", master_instance_name=None, replica_names=[], deletion_protection=False,
                         settings=[{"availability_type": "ZONAL", "tier": "db-f1-micro", "ip_configuration": [], "deletion_protection_enabled": False}]))
        elif k == "bucket":
            out.append(g("google_storage_bucket", "data", name="data", id="data", project=project, location="ASIA-NORTHEAST1", versioning=[],
                         uniform_bucket_level_access=True, encryption=[], public_access_prevention="enforced"))
        elif k == "topic":
            out.append(g("google_pubsub_topic", "news", name="news", id=f"projects/{project}/topics/news", project=project, kms_key_name=""))
        elif k == "secret":
            out.append(g("google_secret_manager_secret", "login", secret_id="login", id=f"projects/{project}/secrets/login",
                         name=f"projects/{NUMBER}/secrets/login", project=project, replication=[{"auto": [{"customer_managed_encryption": []}],
                                                                                                 "user_managed": []}]))
        else:
            ring = f"projects/{P}/locations/asia-northeast1/keyRings/ring"
            out.append(g("google_kms_key_ring", "ring", name="ring", id=ring, project=P, location="asia-northeast1"))
            out.append(g("google_kms_crypto_key", "main", name="main", id=f"{ring}/cryptoKeys/main", key_ring=ring, purpose="ENCRYPT_DECRYPT"))
    custom = f"projects/{P}/roles/mine"
    mine = rng.sample([p for k in kinds for ps in G_DOES[k].values() for p in ps], 2) + ["storage.buckets.get"]
    gone = rng.random() < 0.15
    out.append(g("google_project_iam_custom_role", "mine", id=custom, name=custom, role_id="mine", project=P, permissions=mine, deleted=gone, stage="GA"))
    roles = {**G_ROLES, custom: [] if gone else mine}

    def bind(name, who, role, at):
        cond = rng.choice(list(EXPRESSIONS)) if rng.random() < 0.15 else None
        values = dict(role=role, member=sc["sets"][who]["member"], id=f"{name}", etag="e",
                      condition=[] if cond is None else [{"title": "t", "description": "", "expression": cond}])
        kind, more = {"db": (None, {}), P: ("google_project_iam_member", {"project": P}), Q: ("google_project_iam_member", {"project": Q}),
                      FOLDER: ("google_folder_iam_member", {"folder": f"folders/{FOLDER}"}),
                      ORG: ("google_organization_iam_member", {"org_id": ORG}),
                      "bucket": ("google_storage_bucket_iam_member", {"bucket": "b/data"}),
                      "topic": ("google_pubsub_topic_iam_member", {"topic": f"projects/{sc['in'].get('topic')}/topics/news", "project": sc["in"].get("topic")}),
                      "secret": ("google_secret_manager_secret_iam_member", {"secret_id": f"projects/{sc['in'].get('secret')}/secrets/login",
                                                                             "project": sc["in"].get("secret")}),
                      "key": ("google_kms_crypto_key_iam_member",
                              {"crypto_key_id": f"projects/{P}/locations/asia-northeast1/keyRings/ring/cryptoKeys/main"}),
                      "mid": ("google_service_account_iam_member", {"service_account_id": f"projects/{P}/serviceAccounts/{email('mid')}"}),
                      "atk": ("google_service_account_iam_member", {"service_account_id": f"projects/{P}/serviceAccounts/{email('atk')}"})}[at]
        out.append(g(kind, name, **values, **more))
        sc["grants"].append({"who": who, "at": at, "gives": roles[role], "if": cond})

    # The place of the project: in the state or not, and with the states of the organization or without.
    x = rng.random()
    folder = rng.random() < 0.5
    guards = None
    if x < 0.9:
        place = {"folder_id": FOLDER, "org_id": ""} if folder else {"org_id": ORG, "folder_id": ""}
        out.append(g("google_project", "p", id=f"projects/{P}", project_id=P, name=P, number=NUMBER, **place))
        if folder and x < 0.8:
            out.append(g("google_folder", "f", id=f"folders/{FOLDER}", name=f"folders/{FOLDER}", folder_id=FOLDER, display_name="f",
                         parent=f"organizations/{ORG}"))
        sc["chain"] = [FOLDER, ORG] if folder else [ORG]
        if not folder or x < 0.8:
            guards = [] if rng.random() < 0.9 else None
        elif folder:
            sc["chain"] = [FOLDER]
    sc["shown"] = guards is not None
    for n in range(rng.randint(3, 6)):
        who, k = rng.choice(list(sc["sets"])), rng.choice(kinds)
        y = rng.random()
        role = "roles/" + rng.choice(FITS[k]) if y < 0.75 else custom if y < 0.9 else rng.choice(
            ["roles/owner", "roles/shop.unheardOf", f"projects/{P}/roles/lost"])
        wide = [P] + ([ORG] if ORG in sc["chain"] else []) + ([FOLDER] if FOLDER in sc["chain"] else []) + ([Q] if other else [])
        at = rng.choice(wide) if k == "db" or role == "roles/owner" or rng.random() < 0.5 else k
        if at in (Q, ORG, FOLDER) and role.startswith("projects/") or at == ORG and role == "roles/owner":
            at = P
        bind(f"g{n}", who, role, at)
    if rng.random() < 0.7:
        bind("way", rng.choice(["atk", "ann"]), rng.choice(["roles/iam.serviceAccountTokenCreator"] * 4 + ["roles/iam.serviceAccountUser"]),
             rng.choice(["mid", "mid", P]))
    if rng.random() < 0.4:
        k = rng.choice(kinds)
        some = rng.sample([p for ps in G_DOES[k].values() for p in ps] + [TOKEN, "storage.objects.list"], 2)
        long = lambda p: p.split(".", 1)[0] + ".googleapis.com/" + p.split(".", 1)[1]
        permissions = [long(p) for p in some] if rng.random() < 0.8 else [long(some[0]).rsplit(".", 1)[0] + ".*"]
        ids = [sorted(s["ids"])[0] for s in sc["sets"].values()]
        principals = rng.choice([["principalSet://goog/public:all"], ["principalSet://goog/public:all"], [ids[0]], [ids[2], ids[1]],
                                 ["principalSet://goog/group/devs@example.com"],
                                 [f"principalSet://cloudresourcemanager.googleapis.com/projects/{NUMBER}/type/ServiceAccount"]])
        d = {"at": rng.choice([P, P] + sc["chain"]), "principals": principals, "permissions": permissions,
             "but_principals": rng.choice([[], [], [ids[0]], ["principalSet://goog/group/admins@example.com"]]),
             "but_permissions": rng.choice([[], [], permissions[:1]]), "if": rng.choice([None, None, *EXPRESSIONS])}
        sc["denies"].append(d)
        kind = {P: f"projects/{P}", FOLDER: f"folders/{FOLDER}", ORG: f"organizations/{ORG}"}[d["at"]]
        parent = f"cloudresourcemanager.googleapis.com/{kind}".replace("/", "%2F")
        rule = {"denied_principals": d["principals"], "denied_permissions": permissions, "exception_principals": d["but_principals"],
                "exception_permissions": d["but_permissions"],
                "denial_condition": [] if d["if"] is None else [{"title": "t", "expression": d["if"], "description": "", "location": ""}]}
        policy = g("google_iam_deny_policy", "d", id=f"{parent}/d", name="d", parent=parent, rules=[{"description": "", "deny_rule": [rule]}])
        (guards if guards is not None and rng.random() < 0.5 else out).append(policy)
    return out, guards, sc


# ---- the run ---------------------------------------------------------------------------------------------
def state(resources):
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": resources}}}


def declared(text):
    """The name of each declaration of a resource, by its address."""
    out = {}
    for m in re.finditer(r'^const (\w+): PermissionSet = \{ label: "(user:[^"]*)"', text, re.M):
        out[m[2]] = m[1]
    for m in re.finditer(r'^const (\w+): \w+ = \{.*terraform: "((?:[^"\\]|\\.)*)" \}$', text, re.M):
        out.setdefault(m[2].replace('\\"', '"'), m[1])
    return out


def ask(binary, tmp, name, resources, guards, claims, questions):
    """The verdicts of `can`, by the import and semantics.py: {(set, deed, target): (verdict, what it rests on)}."""
    path = os.path.join(tmp, f"{name}.json")
    with open(path, "w") as f:
        json.dump(state(resources), f)
    args = [binary, "import", "terraform", path]
    if guards is not None:
        with open(os.path.join(tmp, f"{name}.org.json"), "w") as f:
            json.dump(state(guards), f)
        args += ["--guardrails", f.name]
    r = subprocess.run(args, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    names_, text = declared(r.stdout), r.stdout
    lines = claims(text, names_)
    asked, model = [], os.path.join(tmp, f"{name}.infra")
    with open(model, "w") as f:
        f.write(text)
    for who, deed, target in questions:
        if who in names_ and target in names_:
            asked.append(((who, deed, target), f'can({names_[who]}, "{deed}", {names_[target]})'))
    probe = os.path.join(tmp, f"{name}.probe.infra")
    with open(probe, "w") as f:
        f.write("\n".join([f'extends "./{name}.infra"', *lines, *(q for _, q in asked), ""]))
    got = N.evaluate(probe)
    # The binary answers, and semantics.py has to agree. The rules of the providers judge what the binary says.
    said = [v for v, _ in N.binary_can(binary, probe)]
    differ = [f"{t}: the binary says {b}, semantics.py {v}" for b, (t, v) in zip(said, got) if b != v]
    if differ or len(said) != len(got):
        raise AssertionError(f"{probe}: {differ[:1] or 'a verdict is missing'}")
    got = [(t, b) for b, (t, _) in zip(said, got)]
    return {k: v for (k, _), (_, v) in zip(asked, got)}, probe


def override(name, fields):
    return f"override {name} {{ {fields} }}"


def claimed(text, *labels):
    """`noUnseenDenials` on the accounts of these labels."""
    found = re.findall(r'^const (\w+): Account = \{ label: "([^"]*)"', text, re.M)
    return [override(name, "noUnseenDenials: true") for name, label in found if label in labels]


def lose(rng, resource, key):
    """An attribute that a refresh would show, or that nobody can read."""
    lost = json.loads(json.dumps(resource))
    lost["values"][key] = rng.choice([None, "{oops"]) if key != "rules" else None
    return lost


def traces(seed):
    """`aws(seed)` with the organization in the state itself and not whole. The model then says that no denial is missing
    that no state shows (Decision 12). That is true: each policy that may deny leaves a trace, be it the policy, its
    attachment or a list with its id, and each policy of a resource is there, perhaps unread."""
    resources, org, sc = aws(seed)
    rng = random.Random(f"traces {seed}")
    if org is None:
        org, sc["scps"] = [], [[doc({"Effect": "Allow", "Action": "*", "Resource": "*"})]] * 3
    part = lambda r, key: r["values"].get(key)
    full = {part(r, "id") for r in org if r["type"] == "aws_organizations_policy" and '"NotAction"' not in part(r, "content")
            and '"Deny"' not in part(r, "content") and '"Action": "*"' in part(r, "content")}
    kept = []
    for r in org:
        if r["type"] == "aws_organizations_policies_for_target":
            r["values"]["ids"] = ["p-FullAWSAccess" if i in full else i for i in part(r, "ids")]
        elif part(r, "id") in full or part(r, "policy_id") in full:
            continue
        kept.append(r)
    ids = {part(r, "id") for r in kept if r["type"] == "aws_organizations_policy"}
    shows = lambda r, i: i in (part(r, "id"), part(r, "policy_id")) or i in (part(r, "ids") or [])
    if rng.random() < 0.8:
        for r in rng.sample(kept, rng.randint(0, len(kept))):
            rest = [x for x in kept if x is not r]
            if all(any(shows(x, i) for x in rest) for i in ids):
                kept = rest
    kept = [lose(rng, r, "content") if r["type"] == "aws_organizations_policy" and rng.random() < 0.15 else r for r in kept]
    holds = ("aws_sqs_queue", "aws_sns_topic", "aws_secretsmanager_secret", "aws_s3_bucket", "aws_kms_key", "aws_dynamodb_resource_policy", "aws_lambda_resource_policy")
    resources = [lose(rng, r, "policy") if r["type"] in holds and part(r, "policy") and rng.random() < 0.3 else r for r in resources]
    return resources + kept, sc


def one_aws(binary, tmp, seed, word=False):
    resources, org, sc = aws(seed) if not word else (lambda x: (x[0], None, x[1]))(traces(seed))
    who = {f"aws_iam_{s['kind']}.{n}": n for n, s in sc["sets"].items()}
    what = {ADDRESS[k]: k for k in sc["things"]}

    def claims(text, names_):
        out = claimed(text, A, B) if word else []
        policies = not word and re.search(r"^const (UnreadPolicies\w*): ", text, re.M)
        if policies and "function" in sc["things"] and not sc["things"]["function"]["unseen"]:
            out.append(override(policies[1], "deny: []"))
        # It says nothing of a Deny that the state shows and that is read in part.
        if re.search(r"^const UnreadAttachmentsOfUsers: ", text, re.M) and sc["sets"]["usr"]["claim"]:
            out.append(override("UnreadAttachmentsOfUsers", "deny: []"))
        if "bucket" in sc["things"] and not sc["things"]["bucket"]["unseen"]:
            account = re.search(rf'^const (\w+): Account = \{{ label: "{A}"', text, re.M)
            out.append(override(names_[ADDRESS["bucket"]], f"account: {account[1]}"))
        return out
    questions = [(w, d, t) for w in who for t, k in what.items() for d in DOES[k]]
    got, probe = ask(binary, tmp, f"aws-{seed}", resources, org, claims, questions)
    if word:  # what nobody has seen denies nothing, but for the attached policies, which the word leaves open
        for t in sc["things"]:
            sc["things"][t]["unseen"] = t == "bucket" and sc["things"][t]["unseen"]
    truth = Aws(sc)
    return [((what[t], d), v, truth.can(who[w], d, what[t]), f"{who[w]} {d} {what[t]}", probe) for (w, d, t), v in got.items()]


def one_gcp(binary, tmp, seed, word=False):
    resources, guards, sc = gcp(seed)
    if word:
        # The same: a deny policy is there, perhaps without its rules, or without what says where the project lies.
        rng = random.Random(f"traces {seed}")
        resources = [lose(rng, r, "rules") if r["type"] == "google_iam_deny_policy" and rng.random() < 0.2 else r
                     for r in resources + (guards or []) if r["type"] not in ("google_project", "google_folder") or rng.random() < 0.8]
        guards, sc["shown"] = None, True
    who = {"google_service_account.atk": "atk", "google_service_account.mid": "mid", "user:ann@example.com": "ann"}
    what = {G_ADDRESS[k]: k for k in sc["in"]}
    questions = [(w, d, t) for w in who for t, k in what.items() for d in G_DOES[k]]
    got, probe = ask(binary, tmp, f"gcp-{seed}", resources, guards, lambda text, names_: claimed(text, P) if word else [], questions)
    truth = Google(sc)
    return [((what[t], d), v, truth.can(who[w], d, what[t]), f"{who[w]} {d} {what[t]}", probe) for (w, d, t), v in got.items()]


def aws_word(binary, tmp, seed):
    return one_aws(binary, tmp, seed, True)


def gcp_word(binary, tmp, seed):
    return one_gcp(binary, tmp, seed, True)


def main():
    args = sys.argv[1:]
    take = lambda flag, default: args[args.index(flag) + 1] if flag in args else default
    binary, seeds, first, cloud = os.path.abspath(args[0]), int(take("--seeds", 400)), int(take("--first", 0)), take("--cloud", "")
    keep = take("--keep", "")
    tmp = keep or tempfile.mkdtemp(prefix="p52b-sound")
    os.makedirs(tmp, exist_ok=True)
    worlds = {"aws": one_aws, "gcp": one_gcp, "aws-word": aws_word, "gcp-word": gcp_word}
    bad = 0
    for name in [cloud] if cloud else list(worlds):
        with cf.ProcessPoolExecutor(int(take("--jobs", 14))) as ex:
            rows = list(ex.map(worlds[name], [binary] * seeds, [tmp] * seeds, range(first, first + seeds), chunksize=4))
        rows = [r for x in rows for r in x]
        wrong = [r for r in rows if r[1] == "met" and not r[2]]
        table = collections.defaultdict(collections.Counter)
        for cls, v, truth, *_ in rows:
            table[cls][v] += 1
            table[cls]["true"] += truth
            table[cls]["proven"] += truth and v == "met"
        total = collections.Counter()
        for cls, c in sorted(table.items()):
            total.update(c)
            never = c["true"] and not c["proven"]
            missed = never and cls not in UNDECIDED.get(name, ())
            bad += bool(missed)
            print(f"  {name} {' '.join(cls):16} met {c['met']:5} unmet {c['unmet']:5} not decided {c['not decided']:5}  "
                  f"truly {c['true']:5}, of them met {c['proven']:5}{'  FAIL: never met' if missed else ''}")
        for cls, v, truth, text, probe in wrong[:12]:
            print(f"  FAIL {name}: {text} is met, and the provider may refuse it: {probe}")
        lost = [r for r in rows if r[1] == "unmet" and r[2]]
        for cls, v, truth, text, probe in lost[:6]:
            print(f"  (unmet, and truly allowed) {text}: {probe}")
        for want in [w for w in table if " ".join(w) == take("--why", "")]:
            for cls, v, truth, text, probe in [r for r in rows if r[0] == want and r[2] and r[1] != "met"][:12]:
                print(f"  (truly allowed, and {v}) {text}: {probe}")
        bad += len(wrong)
        n = sum(total[k] for k in ("met", "unmet", "not decided"))
        print(f"sound.py {name}: {seeds} states, {n} questions, met {total['met'] / n:.0%}, unmet {total['unmet'] / n:.0%}, "
              f"not decided {total['not decided'] / n:.0%}; truly allowed {total['true']}, of them met {total['proven']}, "
              f"unmet {len(lost)}; wrong {len(wrong)}")
    if not keep and not bad:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if bad else 0)


# Classes that no state can prove today, each with the reason in docs/permission-questions.md.
UNDECIDED = {"gcp": {("bucket", "write"): "to replace an object takes `storage.objects.delete` as well",
                     ("key", "delete"): "a key goes one version at a time"}}
UNDECIDED["gcp-word"] = UNDECIDED["gcp"]


if __name__ == "__main__":
    main()
