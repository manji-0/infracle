"""Who may send to an SQS queue or an SNS topic, read a second time (docs/callers.md, "Senders of queues and topics").

Draws Terraform states with one to three queues, up to two topics and the functions behind them, reads each state by the
memo and the AWS pages alone, and compares with what `infracle import terraform` writes: `sendersAll`, `senders`,
`sendersUnread`, and to whom each queue and topic delivers. Then it asks the verdicts:

  one state     `resistsCompromise(Fn, 0)` with `noUnseenCallers: true` on the accounts is never `met` while the state
                lets anybody, or somebody it does not name, send to what delivers to the function, through chains too
  one more      a right, a role, a statement, a subscription, a redrive or a resource that names a queue is added, and
                no verdict moves toward `met`, but for what the memo excepts, which is counted with its reason

This file was written from the memo and the pages, not from the Rust code. "Choice:" marks what the memo leaves open; the
reading is then the one by which somebody may send. A difference says whether the binary is `narrower` than the state,
from which a wrong `met` comes, or `wider`. What functions have of their own, and all that is the same for them, comes
from callers.py. The memo quotes the page on the keys of a topic's policy:
    https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html

Run: python3 prototype/callers/senders.py BINARY [--seeds N] [--first N] [--jobs N] [--keep DIR]
"""
import collections
import concurrent.futures as cf
import copy
import json
import os
import random
import re
import shutil
import sys
import tempfile

import callers
from callers import A, B, NAMED, OPEN, R, RANK, SOURCE_KEYS, UNREAD, X, Statement, as_list, doc, read

UNKNOWN = "NobodyKnowsThisPolicy"
# In place, since the draw of callers.py takes its attachments from the same table.
callers.MANAGED.update({
    "AmazonSQSFullAccess": [("Allow", ["sqs:*"])],
    "AmazonSNSFullAccess": [("Allow", ["sns:*"])],
    "service-role/AWSLambdaSQSQueueExecutionRole": [("Allow", ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                                                               "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])],
    "PowerUserAccess": None, UNKNOWN: None,  # both are read in `document`
})
QUEUE, TOPIC = "aws_sqs_queue", "aws_sns_topic"
SENDS = {QUEUE: ["sqs:SendMessage", "sqs:SetQueueAttributes", "sqs:AddPermission"],
         TOPIC: ["sns:Publish", "sns:SetTopicAttributes", "sns:AddPermission"]}
# What names a queue without sending to it. The parts of aws_lambda_* that do send are in `mentions`.
INERT = re.compile(r"aws_(iam_|lambda_|sqs_|sns_|kms_|codebuild_|instance$|launch_template$|launch_configuration$|ecs_task_definition$|"
                   r"cloudwatch_dashboard$|cloudwatch_log_group$|ssm_parameter$|secretsmanager_secret(_version|_policy)?$)|local_")


def names_arn(text, arn):
    """`...:jobs` is neither in `...:jobs2` nor in `...:jobs.fifo`.
    Choice: a longer ARN after a colon, as that of a subscription, names the topic."""
    return re.search(re.escape(arn) + r"(?![\w-]|\.fifo)", text) is not None


def texts(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, (list, dict)):
        for y in x.values() if isinstance(x, dict) else x:
            yield from texts(y)


def dead_letters(text):
    """The queue that a redrive policy names; None where the text does not say."""
    try:
        return json.loads(text)["deadLetterTargetArn"]
    except (TypeError, ValueError, KeyError):
        return None


class Model(callers.Model):
    """The import writes a Deny of a queue's policy as a guardrail with the address of the queue. No plain check reads it."""

    def __init__(self, text):
        super().__init__(re.sub(r"^const \w+: (?:Guardrail|Policy) = .*$", "", text, flags=re.M))
        self.text = text


callers.Model = Model  # which `callers.imported` makes


class Channel:
    """A queue or a topic."""

    def __init__(self, r):
        v = r["values"]
        self.kind, self.address, self.arn, self.values = r["type"], r["address"], v["arn"], v
        self.account, self.is_queue = self.arn.split(":")[4], r["type"] == QUEUE
        self.ids = {v.get("id"), v.get("url")} - {None}
        self.what = "queue" if self.is_queue else "topic"
        self.senders, self.all, self.unread, self.why, self.to = set(), False, False, [], set()
        self.statements, self.unknown = [], False


class Reading(callers.Reading):
    """What the state says of who sends to each queue and topic. `hits` counts the rows of this memo alone; those that
    decide of the functions are in `of_functions`."""

    def __init__(self, resources):
        super().__init__(resources)
        self.of_functions, self.hits = self.hits, collections.Counter()
        self.channels = [Channel(r) for r in self.by[QUEUE] + self.by[TOPIC]]
        self.at = {c.arn: c for c in self.channels}
        self.named_channels = {c.address: c for c in self.channels}
        self.principals = {r["values"]["arn"]: r for k in ("role", "user") for r in self.by[f"aws_iam_{k}"]}
        for c in self.channels:
            self.read_policy(c)
        self.identities()
        self.loose()
        for c in self.channels:
            for st in c.statements:
                self.statement(c, st)
        self.subscriptions()
        self.redrives()
        self.mentions()
        for f in self.functions:
            for address in self.delivers[f.address]:
                self.named_channels[address].to.add(f.address)

    def is_open(self, *_):
        return False  # callers.py reads S3b here, which this memo replaces

    def document(self, arn):
        name = arn.split(":policy/")[-1]
        if name == "PowerUserAccess":
            self.hit("policy: an AWS managed one")
            return [Statement({"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"})]
        if name == UNKNOWN:
            self.hit("policy: attached, and its document is not read")
            return [Statement()]
        return super().document(arn)

    def tell(self, c, how, who=None, why=""):
        if how == OPEN:
            c.all = True
        elif how == UNREAD:
            c.unread = True
        else:
            c.senders.add(who)
        c.why.append(f"{how}{' ' + who if who else ''}: {why}")

    # ---- the policy of a queue or a topic
    def read_policy(self, c):
        own = [r["values"].get("policy") for r in self.by[c.kind + "_policy"] if self.of(r) in c.ids]
        for text in [c.values.get("policy")] + own:
            if text == "":
                self.hit(f'{c.what}: "" is no policy')
                continue
            sts = read(text)
            if text is None and own and len(own) and text is c.values.get("policy") and None not in own:
                self.hit("a null beside a policy resource")  # which sets the whole policy
                continue
            if any(st.unread for st in sts):
                self.hit(f"{c.what}: a policy that " + ("is null" if text is None else "is no JSON"))
                c.unknown = True
                self.tell(c, UNREAD, why="a policy that is not read")
                continue
            for st in sts:
                if st.effect != "Allow":  # Choice: as S3b has it, which this section does not repeat
                    self.hit("a Deny in the policy of a queue or a topic is not read")
                elif self.gives(st, c):
                    c.statements.append(st)
        for r in self.by[c.kind + "_policy"]:
            if self.of(r) is None:
                # Choice: as a permission that does not say of which function it is.
                self.hit("a policy that does not say of which queue or topic")
                c.unknown = True
                self.tell(c, UNREAD, why=r["address"])

    @staticmethod
    def of(r):
        return r["values"].get("queue_url", r["values"].get("arn"))

    @staticmethod
    def gives(st, c):
        """The actions after which one can send that a statement has on a queue or a topic."""
        return {a for a in SENDS[c.kind] if st.covers(a, c.arn)}

    def statement(self, c, st):
        """An Allow of the policy of a queue or a topic, but for the roles and the users of the state (`identities`)."""
        p, where = st.st.get("Principal"), f"the policy of {c.address}"
        keys = {k for _, k, _ in st.cond}
        if "NotPrincipal" in st.st:
            self.hit(f"{c.what}: NotPrincipal")
            return self.tell(c, OPEN, why=where)
        if p == "*" or "*" in as_list(p.get("AWS", [])):
            if not keys or not keys <= SOURCE_KEYS:
                self.hit(f"{c.what}: * " + ("under a condition" if keys else "without a condition"))
                return self.tell(c, OPEN, why=where)
            self.hit(f"{c.what}: * under source keys only")
            if any(k == "aws:sourceowner" for _, k, _ in st.cond):
                self.hit(f"{c.what}: * under AWS:SourceOwner")
            return self.from_service(c, st, ["*"])
        for arn in as_list(p.get("AWS", [])):
            m = re.fullmatch(r"arn:aws:iam::(\d{12}):(.*)|(\d{12})", arn)
            if not m:
                self.hit(f"{c.what}: a unique id")
                self.tell(c, UNREAD, why=f"{where} names {arn}")
                continue
            account, whole, known = m[1] or m[3], (m[2] or "root") == "root", arn in self.principals
            if account != c.account:
                # Also where the state holds the role, and beside the parts that take it.
                self.hit(f"{c.what}: another account")
                self.tell(c, NAMED, f"arn:aws:iam::{account}:root", where)
            elif whole:
                self.hit(f"{c.what}: its own account")
            elif not known:
                self.hit(f"{c.what}: a role or a user that is not in the state")
                self.tell(c, UNREAD, why=f"{where} names {arn}")
        if p.get("Federated") or p.get("CanonicalUser"):
            self.hit(f"{c.what}: a federated or a canonical principal")
            self.tell(c, UNREAD, why=where)
        if p.get("Service"):
            self.from_service(c, st, as_list(p["Service"]))

    def from_service(self, c, st, services):
        for how, who in self.service(st, services):
            # Choice: whatever of the three actions the statement gives, as the table says "for one of these actions".
            if how == "topic" and c.is_queue:
                self.hit("queue: a topic of the state that its policy names")
                self.named_channels[who].to.add(c.address)
            elif how == OPEN:
                self.hit(f"{c.what}: a service that is anyone")
                self.tell(c, OPEN, why=f"a service in the policy of {c.address}")
            else:  # Choice: a topic of the state in the policy of a topic is a trace, since none delivers to a topic
                self.hit(f"{c.what}: " + ("a topic of the state in the policy of a topic" if how == "topic" else "a service with a source"))
                self.tell(c, UNREAD, why=f"a service in the policy of {c.address}")

    # ---- rights of their own
    def live(self, sts, c, theirs=()):
        """The actions that somebody has: what an Allow gives and no Deny without a condition takes. Choice: each
        action for itself, so who may no longer send and may set the attributes is a sender. compromise.md holds a Deny against
        both policies; the binary reads it wider, a limit of the memo: what the policy of the queue gives by name stays."""
        given = set().union(*[self.gives(st, c) for st in sts if st.effect == "Allow"])
        named = set().union(*[self.gives(st, c) for st in theirs if st.effect == "Allow"])
        taken = set().union(*[self.gives(st, c) for st in sts if st.effect == "Deny" and not st.cond])
        if given & taken:
            self.hit("a Deny takes " + ("everything" if given <= taken else "one action, and another is left"))
        if any(st.effect == "Deny" and st.cond and self.gives(st, c) & given for st in sts):
            self.hit("a Deny under a condition takes nothing")
        if named & taken:
            self.hit("limit: a Deny of a role against the policy that names it")
        for a in given - taken | named:
            self.hit(f"right: {a}")
        return given - taken | named

    def identities(self):
        for arn, r in self.principals.items():
            v, kind, account = r["values"], r["type"].removeprefix("aws_iam_"), arn.split(":")[4]
            docs = self.policies(kind, v["name"])
            if kind == "user":
                parts, trace = self.logins(v["name"]), "a user, whom a person has"
                for g in sorted(self.groups[v["name"]]):
                    docs += self.policies("group", g)
            else:
                takers = self.takers(r)
                parts, trace = [p for p, _ in takers], self.somebody_else(r, takers)
            own = [st for d in docs for st in d]
            for c in self.channels:
                by_name = [st for st in c.statements if arn in self.arns(st)]
                if account == c.account:
                    rights = self.live(own, c, by_name)
                    if by_name and rights:
                        self.hit(f"{c.what}: a role or a user of its account")
                else:
                    rights = self.live(own, c)
                    let_in = [st for st in c.statements if {arn, account, f"arn:aws:iam::{account}:root"} & set(self.arns(st))]
                    # Choice, and the narrower one: by the same action, since AWS asks both policies about the one request.
                    held = rights if c.unknown else rights & set().union(*[self.gives(st, c) for st in let_in])
                    if rights:
                        self.hit("who: a role of another account, " + ("beside a policy that is not known" if c.unknown else
                                                                       "whom the policy lets in" if held else "whom the policy does not let in"))
                    rights = held
                if not rights:
                    continue
                self.hit("who: " + (trace or "a role that parts take"))
                if any(st.unread for st in own):
                    self.hit("who: a policy of a role or a user that is not read")
                if kind == "user" and parts:
                    self.hit("who: a part with a login of a user")
                for p in parts:
                    self.tell(c, NAMED, p, r["address"])
                if trace:
                    self.tell(c, UNREAD, why=f"{r['address']}, {trace}")

    def loose(self):
        """Policies whose holder is no set of the state. Of which account it is, the state may not say: a trace."""
        roles, users = ({r["values"]["name"] for r in self.by[f"aws_iam_{k}"]} for k in ("role", "user"))
        for r in self.resources:
            m = re.fullmatch(r"aws_iam_(role|user|group)_policy(_attachment)?|aws_ssoadmin_(permission_set_inline_policy|managed_policy_attachment)", r["type"])
            if not m or m[1] == "role" and r["values"]["role"] in roles:
                continue
            v = r["values"]
            arn = v.get("policy_arn") or v.get("managed_policy_arn")
            sts = self.document(arn) if arn else read(v.get("policy", v.get("inline_policy")))
            what = {"role": "a role that is not in the state", "user": "a user that is not in the state", "group": "a group",
                    None: "a permission set of Identity Center"}[m[1]]
            for c in self.channels:
                if self.live(sts, c):
                    self.hit(f"who: a policy on {what}")
                    self.tell(c, UNREAD, why=f"{r['address']} on {what}")

    # ---- messages from elsewhere
    def subscriptions(self):
        for r in self.by["aws_sns_topic_subscription"]:
            v = r["values"]
            topic, queue, protocol = self.at.get(v.get("topic_arn")), self.at.get(v.get("endpoint")), v.get("protocol")
            if protocol in ("sqs", None) and v.get("endpoint") is None:
                # Choice: any queue of the state, from a topic of the state too.
                self.hit("subscription: no endpoint")
                for c in self.channels:
                    if c.is_queue:
                        self.tell(c, UNREAD, why=f"{r['address']} names no endpoint")
            if protocol in ("lambda", None) and v.get("endpoint") is None:
                # Choice: any function too. The memo says it of a permission and of a mapping.
                self.hit("subscription: no endpoint, so perhaps a function")
                for f in self.functions:
                    self.add(self.calls[f.address], UNREAD, why=f"{r['address']} names no endpoint")
            if protocol in ("sqs", None) and queue and queue.is_queue:
                # Choice: without a protocol, the ARN of a queue says that it is sqs.
                if topic:
                    self.hit("subscription: a queue to a topic of the state")
                    topic.to.add(queue.address)
                else:
                    self.hit("subscription: a queue to a topic outside the state")
                    self.tell(queue, UNREAD, why=r["address"])

    def redrives(self):
        """(from which queue or topic, the text, what says so)"""
        found = [(c, c.values["redrive_policy"], c.address, "of a queue") for c in self.channels if c.is_queue and c.values.get("redrive_policy")]
        for r in self.by["aws_sqs_queue_redrive_policy"]:
            source = next((c for c in self.channels if r["values"].get("queue_url") in c.ids), None)
            found.append((source, r["values"].get("redrive_policy"), r["address"], "by a resource of its own"))
        for r in self.by["aws_sns_topic_subscription"]:
            if r["values"].get("redrive_policy"):  # of whatever protocol
                found.append((self.at.get(r["values"].get("topic_arn")), r["values"]["redrive_policy"], r["address"], "of a subscription"))
        for source, text, where, what in found:
            target = dead_letters(text)
            if target is None:
                # Choice: a redrive that does not say to which queue is a trace on each.
                self.hit("redrive: a text that does not say to which queue")
                for c in self.channels:
                    if c.is_queue:
                        self.tell(c, UNREAD, why=f"the redrive policy of {where} is not read")
            elif target not in self.at:
                self.hit("redrive: to a queue outside the state")
            elif source:
                self.hit(f"redrive: {what}")
                source.to.add(self.at[target].address)
            else:
                self.hit(f"redrive: {what}, from outside the state")
                self.tell(self.at[target], UNREAD, why=f"the redrive policy of {where}")

    def mentions(self):
        for r in self.resources:
            kind, v = r["type"], r["values"]
            row = f"{kind} names a queue or a topic"
            # Of what INERT holds, these send. Choice: those of a disabled mapping too.
            if kind == "aws_lambda_function":
                v, row = v.get("dead_letter_config"), "the dead letters of a function"
            elif kind in ("aws_lambda_function_event_invoke_config", "aws_lambda_event_source_mapping"):
                v, row = v.get("destination_config"), "a destination in " + kind
            elif INERT.match(kind):
                if not kind.startswith(("aws_sqs", "aws_sns", "aws_iam")) and any(names_arn(t, c.arn) for c in self.channels for t in texts(v)):
                    self.hit("a resource that only describes a queue or a topic")
                continue
            # Choice: a policy of Identity Center is not of INERT, whatever it allows.
            for c in self.channels:
                if any(names_arn(t, c.arn) for t in texts(v)):
                    self.hit("trace: " + row)
                    self.tell(c, UNREAD, why=r["address"])
                elif any("://" in i and names_arn(t, i) for i in c.ids for t in texts(v)):
                    self.hit("trace: the URL of a queue")
                    self.tell(c, UNREAD, why=r["address"])

    # ---- verdicts
    def before(self, f):
        """The queues and topics from which a message comes to a function, through others too."""
        found, more = set(), {f.address}
        while more:
            more = {c.address for c in self.channels if c.to & more} - found
            found |= more
        return [self.named_channels[a] for a in sorted(found)]

    def verdict(self, f, _=None):
        ways = [self.calls[f.address], *(self.url_channels[u.address] for u in self.urls_of(f)), *self.before(f)]
        return "unmet" if any(w.all for w in ways) else "not decided" if any(w.unread for w in ways) else "met"


# ---- drawing a state -------------------------------------------------------------------------------------
class Draw(callers.Draw):
    """Roles, users, loose policies and attachments are those of callers.py; `statement` puts queues and topics in them."""

    def __init__(self, seed):
        self.rng = rng = random.Random(f"senders {seed}")
        self.out, self.n, self.functions, self.app = [], 0, [], False
        self.networked = rng.random() < 0.4
        if self.networked:
            self.out += copy.deepcopy(callers.NETWORK)
        self.queues, self.topics = [], []
        self.role("run", ["lambda.amazonaws.com"])
        self.function("worker", "worker")
        if rng.random() < 0.35:
            self.function("second", "second")
        self.two = rng.random() < 0.3
        if self.two:
            self.role("runb", ["lambda.amazonaws.com"], account=B)
            self.function("other", "other", account=B, role="runb")
        family = rng.choice([["jobs", "jobs.fifo", "jobs2"], ["jobs.fifo", "jobs", "dlq"], ["jobs", "dlq", "jobs2"]])
        for name in family[:rng.choice([1, 2, 2, 3])]:
            self.channel(QUEUE, name)
        if self.two and rng.random() < 0.5:
            self.channel(QUEUE, "theirs", B)
        for name in rng.choice([["news", "news.fifo"], ["news.fifo", "news"], ["news", "news2"]])[:rng.choice([0, 1, 1, 2])]:
            self.channel(TOPIC, name)
        for q in self.queues:
            if rng.random() < 0.65:
                self.mapping(q)
        for t in self.topics:
            for _ in range(rng.choice([0, 1, 1, 2])):
                self.subscribe(t)
        features = [self.right] * 4 + [self.policy] * 6 + [self.subscribe, self.redrive, self.redrive, self.mention, self.mention, self.user,
                                                           self.loose, self.machine, self.idle, self.attached, self.mapping, self.calls] + [self.across] * (4 if self.two else 0)
        for _ in range(rng.choice([0, 1, 1, 2, 2, 3, 4])):
            rng.choice(features)()

    def values(self, arn):
        return next(r["values"] for r in self.out if r["type"] in (QUEUE, TOPIC) and r["values"]["arn"] == arn)

    def channel(self, kind, name, account=A):
        service = "sqs" if kind == QUEUE else "sns"
        arn = f"arn:aws:{service}:{R}:{account}:{name}"
        url = f"https://sqs.{R}.amazonaws.com/{account}/{name}" if kind == QUEUE else arn
        default = doc({"Sid": "__default_statement_ID", "Effect": "Allow", "Principal": {"AWS": "*"}, "Resource": arn,
                       "Action": ["SNS:GetTopicAttributes", "SNS:SetTopicAttributes", "SNS:AddPermission", "SNS:RemovePermission", "SNS:DeleteTopic",
                                  "SNS:Subscribe", "SNS:ListSubscriptionsByTopic", "SNS:Publish"],
                       "Condition": {"StringEquals": {"AWS:SourceOwner": account}}})
        text = default if kind == TOPIC and self.rng.random() < 0.3 else ""
        if self.rng.random() < 0.06:
            text = self.rng.choice([None, "{oops"])
        self.add(kind, name.replace(".", "_"), name=name, id=url, arn=arn, region=R, policy=text, fifo_queue=name.endswith(".fifo"),
                 **({"url": url, "redrive_policy": None, "redrive_allow_policy": None} if kind == QUEUE else {}))
        (self.queues if kind == QUEUE else self.topics).append(arn)
        if self.rng.random() < 0.3:
            self.policy(arn)

    def pick(self):
        return self.rng.choice(self.queues + self.topics)

    # ---- statements
    def statement(self, effect="Allow", f=None):
        """Of an identity policy."""
        rng, arn = self.rng, self.pick()
        kind = QUEUE if ":sqs:" in arn else TOPIC
        service, base, name = arn.split(":")[2], arn.rsplit(":", 1)[0], arn.rsplit(":", 1)[1]
        r, st = rng.random(), {}
        if r < 0.55:
            st["Action"] = rng.choice(SENDS[kind][:1] * 3 + SENDS[kind])
        elif r < 0.65:
            st["Action"] = rng.choice(["sqs:ReceiveMessage", "sns:Subscribe", ["sqs:GetQueueAttributes", "sqs:PurgeQueue"]])
        elif r < 0.92:
            st["Action"] = rng.choice([f"{service}:*", "*", f"{service}:S*", f"{service}:*Permission", SENDS[kind][0].lower(), SENDS[kind][:2],
                                       "sqs:Sen?Message", "sns:Publis?"])
        else:
            st["NotAction"] = rng.choice(["s3:*", SENDS[kind][:1], f"{service}:*", [f"{service}:S*", f"{service}:P*", "lambda:*"]])
        where = [arn] * 5 + ["*", "*", f"{arn}*", f"{arn}.fifo", f"{base}:{name[:3]}*", f"{base}:{name}?", f"{base}:nobody", f"arn:aws:{service}:*:*:*",
                             [f"{base}:nobody", arn]]
        if rng.random() < 0.94:
            st["Resource"] = rng.choice(where)
        else:
            st["NotResource"] = rng.choice([arn, f"{base}:nobody"])
        if rng.random() < 0.2:
            st["Condition"] = rng.choice([{"Bool": {"aws:MultiFactorAuthPresent": "true"}}, {"StringEquals": {"aws:RequestedRegion": R}}])
        return {"Effect": effect, **st}

    def idle(self):
        """A role that no part takes. Where it trusts Lambda, a function more may take it (`more`)."""
        self.role("idle", [self.rng.choice(["ecs-tasks", "lambda", "lambda"]) + ".amazonaws.com"])
        self.right("idle")

    def document(self, f=None):
        rng = self.rng
        if rng.random() < 0.04:
            return rng.choice([None, "{oops"])
        sts = [self.statement() for _ in range(rng.choice([1, 1, 1, 2]))]
        if rng.random() < 0.3:
            same = {**{k: v for k, v in sts[0].items() if k != "Condition"}, "Effect": "Deny"}
            sts.append(same if rng.random() < 0.4 else {**sts[0], **same, "Action": SENDS[rng.choice([QUEUE, TOPIC])][0]} if rng.random() < 0.3
                       else self.statement("Deny"))
            if "NotAction" in sts[-1]:
                sts[-1].pop("Action", None)
        return doc(*sts)

    def across(self):
        """A role of one account and a queue or a topic of the other: the right, the policy, or both."""
        rng, n = self.rng, self.next()
        if not self.two:
            return
        arn = self.pick()
        role = "app" if f":{B}:" in arn else "runb"
        if role == "app":
            self.instance()
        of = A if role == "app" else B
        name = f"arn:aws:iam::{of}:role/{role}"
        if rng.random() < 0.8:
            action = SENDS[QUEUE if ":sqs:" in arn else TOPIC][0]
            self.add("aws_iam_role_policy", f"p{n}", id=f"p{n}", name=f"p{n}", role=role,
                     policy=doc({"Effect": "Allow", "Action": action, "Resource": rng.choice([arn, "*"])}))
        self.policy(arn, rng.choice([name, name, f"arn:aws:iam::{of}:root", of, f"arn:aws:iam::{of}:role/ghost"]))

    def principal(self):
        rng = self.rng
        return rng.choice([
            f"arn:aws:iam::{A}:role/app", f"arn:aws:iam::{A}:role/run", f"arn:aws:iam::{A}:role/idle", f"arn:aws:iam::{A}:role/ghost",
            f"arn:aws:iam::{A}:user/ann", f"arn:aws:iam::{A}:root", A, f"arn:aws:iam::{X}:root", f"arn:aws:iam::{X}:role/theirs", X,
            f"arn:aws:iam::{B}:root", f"arn:aws:iam::{B}:role/runb", f"arn:aws:iam::{B}:role/ghost", "AIDACKCEVSQ6C2EXAMPLE"])

    def allow(self, arn):
        """An Allow of the policy of a queue or a topic."""
        rng, kind = self.rng, QUEUE if ":sqs:" in arn else TOPIC
        service = arn.split(":")[2]
        st = {"Effect": "Allow", "Action": rng.choice(SENDS[kind][:1] * 6 + [SENDS[kind], SENDS[kind][1], SENDS[kind][2], f"{service}:*", "*",
                                                                            "sqs:ReceiveMessage", "sns:Subscribe"]),
              "Resource": rng.choice([arn] * 7 + ["*", f"{arn}*", f"{arn}.fifo", arn.rsplit(":", 1)[0] + ":nobody"])}
        r, cond = rng.random(), None
        if r < 0.08:
            st["Principal"] = rng.choice(["*", {"AWS": "*"}, {"AWS": ["*"]}])
            cond = rng.choice([None, {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}},
                               {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}, "ArnLike": {"aws:SourceArn": "arn:aws:s3:::bucket"}}])
        elif r < 0.1:
            st["NotPrincipal"] = {"AWS": f"arn:aws:iam::{A}:role/app"}
        elif r < 0.55:
            topics = self.topics + [f"arn:aws:sns:{R}:{X}:theirs"]
            service, own = rng.choice([("sns.amazonaws.com", rng.choice(topics))] * 3 + [
                ("s3.amazonaws.com", "arn:aws:s3:::bucket"), ("s3.amazonaws.com", "arn:aws:s3:::*"),
                ("events.amazonaws.com", f"arn:aws:events:{R}:{A}:rule/tick"), ("events.amazonaws.com", rng.choice(topics))])
            st["Principal"] = rng.choice([{"Service": service}, {"Service": service}, {"Service": [service]}, "*", {"AWS": "*"}])
            cond = rng.choice([{op: {key: own}} for op, key in (("ArnEquals", "aws:SourceArn"), ("ArnLike", "AWS:SourceArn"), ("StringEquals", "aws:SourceArn"))] * 4 + [
                None, {"StringEquals": {"aws:SourceAccount": A}}, {"StringEquals": {"AWS:SourceOwner": A}}, {"StringNotEquals": {"aws:SourceAccount": X}},
                {"ArnLikeIfExists": {"aws:SourceArn": own}}, {"ForAllValues:ArnLike": {"aws:SourceArn": own}}, {"Null": {"aws:SourceArn": "false"}},
                {"StringLike": {"aws:SourceArn": "*"}}, {"ArnLike": {"aws:SourceArn": [own, "arn:aws:s3:::bucket"]}}, {"StringLike": {"aws:SourceArn": "something*"}},
                {"ArnLike": {"aws:SourceArn": "arn:aws:sns:*:*:news"}}, {"ArnLike": {"aws:SourceArn": f"arn:aws:sns:{R}:{A}:new*"}},
                {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::*"}, "StringEquals": {"aws:SourceAccount": A}}])
        else:
            r = rng.random()
            if r < 0.12:
                st["Principal"] = rng.choice([{"Federated": "cognito-identity.amazonaws.com"}, {"CanonicalUser": "79a59df900b949e55d96a1e698fbaced"}])
            else:
                st["Principal"] = {"AWS": self.principal() if r < 0.8 else [self.principal(), self.principal()]}
                if r > 0.95:
                    st["Principal"]["Service"] = "s3.amazonaws.com"
            cond = rng.choice([None, None, {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}])
        return {**st, **({"Condition": cond} if cond else {})}

    def policy(self, arn=None, whom=None):
        """The policy of a queue or a topic, in its own field, in a resource, or in both."""
        rng, arn, n = self.rng, arn or self.pick(), self.next()
        v, kind = self.values(arn), QUEUE if ":sqs:" in arn else TOPIC
        sts = [self.allow(arn) for _ in range(rng.choice([1, 1, 1, 2]))]
        if whom:
            sts.append({"Effect": "Allow", "Principal": {"AWS": whom}, "Action": SENDS[kind][0], "Resource": arn})
        if rng.random() < 0.1:
            sts.append({"Effect": "Deny", "Principal": "*", "Action": SENDS[kind][0], "Resource": arn})
        text = doc(*sts)
        if rng.random() < 0.5:
            v["policy"] = text
            return
        own = [r for r in self.out if r["type"] == kind + "_policy" and self.of(r) == v["id"]]
        r = rng.random()
        text = None if r < 0.03 else "{oops" if r < 0.06 else "" if r < 0.09 else text
        if own:  # there is one policy to each
            own[0]["values"]["policy"] = text
            return
        of = v["id"] if rng.random() < 0.96 else None
        self.add(kind + "_policy", f"q{n}", id=v["id"], policy=text, region=R, **{"queue_url" if kind == QUEUE else "arn": of})
        if of:
            v["policy"] = rng.choice([text, text, "", None if rng.random() < 0.4 else ""])

    @staticmethod
    def of(r):
        return Reading.of(r)

    # ---- messages
    def mapping(self, queue=None):
        rng, n, f = self.rng, self.next(), self.target()
        self.add("aws_lambda_event_source_mapping", f"m{n}", id=f"m{n}", uuid=f"m{n}", event_source_arn=queue or rng.choice(self.queues), region=R,
                 enabled=rng.choice([True] * 8 + [None, False]), self_managed_event_source=[], function_name=f, function_arn=f, state="Enabled",
                 arn=f"arn:aws:lambda:{R}:{f.split(':')[4]}:event-source-mapping:m{n}",
                 destination_config=[{"on_failure": [{"destination_arn": self.pick()}]}] if rng.random() < 0.05 else [])

    def redrive_text(self, but=None):
        rng = self.rng
        if rng.random() < 0.04:
            return "{oops"
        to = [q for q in self.queues if q != but] + [f"arn:aws:sqs:{R}:{A}:gone"]
        return json.dumps({"deadLetterTargetArn": rng.choice(to[:-1] * 4 + to), "maxReceiveCount": 5})

    def subscribe(self, topic=None):
        rng, n = self.rng, self.next()
        topic = topic or rng.choice(self.topics + [f"arn:aws:sns:{R}:{X}:theirs"])
        r = rng.random()
        protocol, endpoint = ("lambda", self.target()) if r < 0.35 else ("sqs", rng.choice(self.queues)) if r < 0.85 else ("https", "https://example.com/")
        if r > 0.97:
            protocol, endpoint = rng.choice([("sqs", None), ("lambda", None), (None, None), (None, rng.choice(self.queues))])
        self.subscription(n, topic, protocol, endpoint)
        self.out[-1]["values"]["redrive_policy"] = self.redrive_text() if rng.random() < 0.15 else None

    def redrive(self):
        """Of a queue that has none, or of one outside the state."""
        rng, n = self.rng, self.next()
        taken = {r["values"]["queue_url"] for r in self.out if r["type"] == "aws_sqs_queue_redrive_policy"}
        free = [q for q in self.queues if not self.values(q)["redrive_policy"] and self.values(q)["id"] not in taken]
        r = rng.random()
        if r < 0.2 or not free:
            of, text = rng.choice([f"https://sqs.{R}.amazonaws.com/{A}/gone"] * 4 + [None]), self.redrive_text()
        else:
            q = rng.choice(free)
            of, text = self.values(q)["id"], self.redrive_text(q)
            if r < 0.6:
                self.values(q)["redrive_policy"] = text
                return
        self.add("aws_sqs_queue_redrive_policy", f"d{n}", id=f"d{n}", queue_url=of, redrive_policy=text if rng.random() < 0.97 else None, region=R)

    def calls(self):
        """What lets somebody call a function itself, which a verdict must still see."""
        if self.topics and self.rng.random() < 0.7:
            n = self.next()
            self.add("aws_lambda_permission", f"s{n}", id=f"s{n}", statement_id=f"s{n}", action="lambda:InvokeFunction", principal="sns.amazonaws.com",
                     source_arn=self.rng.choice(self.topics), source_account=None, function_name=self.rng.choice(self.functions), qualifier=None, region=R)
        else:
            self.permission()

    # ---- what names a queue or a topic
    def mention(self):
        rng, n, on = self.rng, self.next(), self.pick()
        kind, v = rng.choice([
            ("aws_s3_bucket_notification", dict(bucket="b", queue=[{"queue_arn": on, "events": ["s3:ObjectCreated:*"]}], topic=[], lambda_function=[])),
            ("aws_cloudwatch_event_target", dict(rule="tick", target_id="t", arn=on, role_arn=None)),
            ("aws_cloudwatch_event_target", dict(rule="tick", target_id="t", arn=f"arn:aws:ecs:{R}:{A}:cluster/c", dead_letter_config=[{"arn": on}])),
            ("aws_cloudwatch_metric_alarm", dict(alarm_name="a", alarm_actions=[on])),
            ("aws_lambda_function_event_invoke_config", dict(function_name="nobody", qualifier=None, destination_config=[
                {"on_success": [], "on_failure": [{"destination": on}]}])),
            ("aws_pipes_pipe", dict(name="p", source=f"arn:aws:kinesis:{R}:{A}:stream/s", target=on)),
            ("function", None), ("environment", None),
            ("awscc_events_rule", dict(name="r", targets=[{"id": "t", "arn": on}])),
            ("awscc_sqs_queue_policy", dict(queues=[self.values(on)["id"]], policy_document="{}")),
            ("awscc_sns_topic_policy", dict(topics=[on], policy_document="{}")),
            ("null_resource", dict(triggers={"to": on})),
            ("aws_cloudwatch_dashboard", dict(dashboard_name="d", dashboard_body=json.dumps({"widgets": [{"arn": on}]}))),
            ("aws_ssm_parameter", dict(name="/q", type="String", value=on)), ("aws_kms_key", dict(policy=doc({"Resource": on}))),
            ("aws_secretsmanager_secret_version", dict(secret_id="s", secret_string=on)), ("local_file", dict(filename="f", content=on)),
        ])
        if kind in ("function", "environment"):
            of = rng.choice([r for r in self.out if r["type"] == "aws_lambda_function"])["values"]
            if kind == "function" and not of.get("dead_letter_config"):
                of["dead_letter_config"] = [{"target_arn": on}]
            elif kind == "environment" and not of["environment"]:
                of["environment"] = [{"variables": {"TO": on}}]
            return
        self.add(kind, f"x{n}", id=f"x{n}", region=R, **v)

    # ---- one thing more
    def more(self):
        """Adds one thing and says what. Nothing here takes something away, but for the exceptions of `excepted`."""
        rng, n = self.rng, self.next()
        roles = [r["values"]["name"] for r in self.out if r["type"] == "aws_iam_role"]
        what = rng.choice(["right", "right", "role", "role", "statement", "statement", "statement", "subscription", "redrive", "mention", "part", "queue"])
        if what == "right":
            self.add("aws_iam_role_policy", f"p{n}", id=f"p{n}", name=f"p{n}", role=rng.choice(roles), policy=doc(self.statement()))
        elif what == "role":
            name = rng.choice(["late", "ghost", "ghost"])
            self.role(name, ["lambda.amazonaws.com"])
            self.add("aws_iam_role_policy", f"p{n}", id=f"p{n}", name=f"p{n}", role=name, policy=doc(self.statement()))
            if rng.random() < 0.6:
                self.function("late", "late", role=name)
        elif what == "part":
            self.function("late", "late", role="idle" if "idle" in roles else rng.choice([r for r in roles if r != "runb"]))
        elif what == "queue":  # one that nobody uses, of the second account or of the first
            self.channel(QUEUE, "late", rng.choice([A, B]))
            self.values(self.queues[-1])["policy"] = ""
            self.out = [r for r in self.out if not (r["type"] == QUEUE + "_policy" and r["values"].get("id", "").endswith("/late"))]
        elif what == "statement":
            arn = self.pick()
            v, kind = self.values(arn), QUEUE if ":sqs:" in arn else TOPIC
            own = [r["values"] for r in self.out if r["type"] == kind + "_policy" and self.of(r) == v["id"]]
            holder = (own or [v])[0]
            if holder["policy"] in (None, "{oops"):  # a policy that nobody read gains a statement in no state
                return None
            sts = json.loads(holder["policy"])["Statement"] if holder["policy"] else []
            holder["policy"] = doc(*sts, self.allow(arn))
        elif what == "subscription":
            self.subscribe()
        else:
            getattr(self, what)()
        return what


def excepted(before, added):
    """Why one thing more may settle a trace: by the memo it says who the sender is. Asked of the state before."""
    held = json.dumps([r["values"].get("policy") for r in before.resources if r["type"].startswith((QUEUE, TOPIC))])
    for r in added:
        v = r["values"]
        if r["type"] == "aws_iam_role" and v["name"] == "ghost":
            loose = any(x["type"].startswith("aws_iam_role_policy") and x["values"]["role"] == "ghost" for x in before.resources)
            if v["arn"] in held or loose:
                return "the role that a policy names, or on which one lies, is in the state now"
        if r["type"] == "aws_lambda_function" and any(x["values"]["arn"] == v["role"] and not before.takers(x) for x in before.by["aws_iam_role"]):
            return "a part takes a role that no part took"
    return None


def lost(before, after, f):
    """Whether something on a way to the function has a trace or a sender less, the ways through other functions included.
    An exception excuses no verdict without that."""
    here = lambda reading: {**{f"calls {k}": c for k, c in reading.calls.items()}, **reading.named_channels}
    was, now, seen, more = here(before), here(after), set(), {f.address}
    while more - seen:
        seen |= more
        on_way = {k for k, c in was.items() if k.removeprefix("calls ") in seen and k.startswith("calls ") or getattr(c, "to", set()) & seen}
        more = on_way | set().union(*[was[k].senders for k in on_way if k in was])
    return any(set(was[k].why) - set(now[k].why) for k in seen & set(was))


# ---- one state -------------------------------------------------------------------------------------------
def compare(reading, model):
    out = []

    def differ(field, c, binary, mine):
        if binary == mine:
            return
        less, more = (mine - binary, binary - mine) if isinstance(mine, set) else (mine and not binary, binary and not mine)
        why = f"  [{'; '.join(sorted(set(c.why))[:5])}]" if c.why else ""
        for side, part in (("NARROWER", less), ("wider", more)):
            if part:
                shown = lambda x: sorted(x) if isinstance(x, set) else x
                out.append((f"{field} of a {c.what}: the binary is {side}", f"{c.address}: the binary has {shown(binary)}, the state says {shown(mine)}{why}"))
    for c in reading.channels:
        have = model.declared.get(c.address)
        if have is None:
            out.append(("a queue or a topic is missing", c.address))
            continue
        is_true = lambda field: have.get(field) == "true"
        differ("sendersAll", c, is_true("sendersAll"), c.all)
        differ("deliversTo", c, model.readers(c.address), c.to)
        if is_true("sendersAll") and {"senders", "sendersUnread"} & set(have):
            out.append(("sendersAll is not alone", c.address))
        if not c.all and not is_true("sendersAll"):
            has = {model.who(n) for n in model.items(have.get("senders", "[]"))}
            differ("senders", c, has, c.senders)
            differ("sendersUnread", c, is_true("sendersUnread"), c.unread)
            if is_true("sendersUnread") and f"// note: {c.address}:" not in model.text:
                out.append(("sendersUnread without a note", c.address))
    return out


def questions(reading, model):
    return {f"resists {f.address} {n}": f"resistsCompromise({model.declared[f.address]['name']}, {n})" for f in reading.functions for n in (0, 1)}


def one(binary, tmp, seed):
    """One seed: (rows hit, counts, what is wrong)."""
    path, count, bad, hits = os.path.join(tmp, str(seed)), collections.Counter(), [], collections.Counter()
    try:
        draw = Draw(seed)
        base = copy.deepcopy(draw.out)
        reading = Reading(base)
        hits = reading.hits
        model = callers.imported(binary, path, base)
        bad += compare(reading, model)
        asked = questions(reading, model)
        ask = lambda path, model, asked, claim: dict(zip(asked, callers.ask(binary, path, model, list(asked.values()), claim)))
        got = ask(path, model, asked, True)
        for f in reading.functions:
            says, why = got[f"resists {f.address} 0"]
            mine = reading.verdict(f)
            count[f"one state: {says}"] += 1
            count[f"one state, by the reading: {mine}"] += 1
            before = reading.before(f)
            if mine != "met" and before and not any(w.all or w.unread for w in [reading.calls[f.address], *(reading.url_channels[u.address] for u in reading.urls_of(f))]):
                direct = {c.address for c in reading.channels if f.address in c.to}
                through = not any(c.all or c.unread for c in before if c.address in direct)
                count["one state: a queue or a topic alone decides" + (", through a chain" if through else "")] += 1
            if says == "met" and mine != "met":
                bad.append(("FALSE MET", f"resistsCompromise({f.address}, 0) is met, and the state says {mine}: "
                            + "; ".join(sorted({w for c in before for w in c.why})[:4])))
            elif says != mine:
                bad.append((f"verdict: {says}, not {mine}", f"resistsCompromise({f.address}, 0) is {says} ({why}), and the state says {mine}"))

        claim = draw.rng.random() < 0.9
        if not claim:
            got = ask(path, model, asked, False)
        what = draw.more()
        if what is None or draw.out == base:
            count["more: nothing to add to"] += 1
            return seed, hits, count, bad
        old = {r["address"]: r for r in base}
        added = [r for r in draw.out if old.get(r["address"]) != r]
        more = callers.imported(binary, path + "+", draw.out)
        after = Reading(draw.out)
        then = ask(path + "+", more, questions(after, more), claim)
        count[f"more: one {what}"] += 1
        # The reading itself has to keep the rule, or it is the memo that breaks it.
        reason = excepted(reading, added)
        for f in reading.functions:
            g = next(g for g in after.functions if g.address == f.address)
            if claim and RANK[after.verdict(g)] > RANK[reading.verdict(f)]:
                if reason and lost(reading, after, f):
                    count[f"excepted, in the reading: {reason}"] += 1
                else:
                    bad.append(("the memo moves toward met", f"{f.address}: {reading.verdict(f)} became {after.verdict(g)} with {json.dumps(added)[:900]}"))
        for q, (was, _) in got.items():
            now, _ = then[q]
            count["more: asked"] += 1
            count[f"more: {was} before"] += 1
            if RANK[now] <= RANK[was]:
                count["more: away from met" if RANK[now] < RANK[was] else "more: the same"] += 1
            elif reason and lost(reading, after, next(f for f in reading.functions if f.address == q.split()[1])):
                count[f"excepted: {reason}"] += 1
            else:
                bad.append(("toward met", f"{q}: {was} became {now} with one {what}: "
                            + json.dumps([{r['address']: r['values']} for r in added])[:1200]))
    except Exception as e:  # one state that breaks the reading or the binary does not end the run
        bad.append(("error", f"{type(e).__name__}: {e}"))
    return seed, hits, count, bad


# What the draw has to decide at least once. "@" stands for a queue and for a topic.
ROWS = """right: sqs:SendMessage|right: sqs:SetQueueAttributes|right: sqs:AddPermission|right: sns:Publish|right: sns:SetTopicAttributes
right: sns:AddPermission|a Deny takes everything|a Deny takes one action, and another is left|a Deny under a condition takes nothing
policy: an AWS managed one|policy: attached, and its document is not read
who: a role that parts take|who: a role that no part takes|who: a role of a state machine|who: a trust that is not read|who: a trust of *
who: a trust of an account, a role or a user|who: a trust of an identity provider|who: a trust of another service|who: a user, whom a person has
who: a part with a login of a user|who: a policy of a role or a user that is not read|who: a role of another account, whom the policy lets in
who: a role of another account, whom the policy does not let in|who: a role of another account, beside a policy that is not known
who: a policy on a role that is not in the state|who: a policy on a user that is not in the state|who: a policy on a group
who: a policy on a permission set of Identity Center
@: * without a condition|@: * under a condition|@: * under source keys only|@: * under AWS:SourceOwner|@: NotPrincipal
@: a role or a user of its account|@: a role or a user that is not in the state|@: its own account
@: another account|limit: a Deny of a role against the policy that names it|@: a unique id|@: a federated or a canonical principal|@: a service that is anyone
@: a service with a source|queue: a topic of the state that its policy names|topic: a topic of the state in the policy of a topic
service: no condition|service: a condition that does not ask for its key|service: a value * narrows nothing|service: a source of any account
service: a topic of the state|service: another source|service: another condition alone|service: a text that is no ARN
@: a policy that is null|@: a policy that is no JSON|@: "" is no policy|a null beside a policy resource
a policy that does not say of which queue or topic|a Deny in the policy of a queue or a topic is not read
subscription: a queue to a topic of the state|subscription: a queue to a topic outside the state|subscription: no endpoint|subscription: no endpoint, so perhaps a function
redrive: of a queue|redrive: by a resource of its own|redrive: by a resource of its own, from outside the state|redrive: of a subscription
redrive: of a subscription, from outside the state|redrive: to a queue outside the state|redrive: a text that does not say to which queue
trace: aws_s3_bucket_notification names a queue or a topic|trace: aws_cloudwatch_event_target names a queue or a topic
trace: aws_cloudwatch_metric_alarm names a queue or a topic|trace: aws_pipes_pipe names a queue or a topic|trace: null_resource names a queue or a topic
trace: awscc_events_rule names a queue or a topic|trace: awscc_sns_topic_policy names a queue or a topic|trace: the URL of a queue
trace: awscc_sqs_queue_policy names a queue or a topic|trace: aws_ssoadmin_permission_set_inline_policy names a queue or a topic
trace: the dead letters of a function|trace: a destination in aws_lambda_function_event_invoke_config
trace: a destination in aws_lambda_event_source_mapping|a resource that only describes a queue or a topic"""
SEEN = ["one state: met", "one state: unmet", "one state: not decided", "one state, by the reading: met", "one state, by the reading: unmet",
        "one state, by the reading: not decided", "one state: a queue or a topic alone decides", "one state: a queue or a topic alone decides, through a chain",
        "more: one right", "more: one role", "more: one statement", "more: one subscription", "more: one redrive", "more: one mention",
        "more: one part", "more: one queue", "more: unmet before", "more: not decided before", "more: met before", "more: away from met"]


def main():
    args = sys.argv[1:]
    take = lambda flag, default: args[args.index(flag) + 1] if flag in args else default
    binary, seeds, first, jobs = os.path.abspath(args[0]), int(take("--seeds", 8000)), int(take("--first", 0)), int(take("--jobs", 6))
    keep = take("--keep", "")
    tmp = keep or tempfile.mkdtemp(prefix="p54-senders")
    os.makedirs(tmp, exist_ok=True)
    with cf.ProcessPoolExecutor(jobs) as ex:
        rows = list(ex.map(one, [binary] * seeds, [tmp] * seeds, range(first, first + seeds), chunksize=4))
    hits, count, wrong = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    for seed, h, c, bad in rows:
        hits.update(h)
        count.update(c)
        for kind, text in bad:
            wrong[kind].append((seed, text))
    wanted = [r for line in ROWS.splitlines() for row in line.split("|") for r in ([row.replace("@", w) for w in ("queue", "topic")] if row[0] == "@" else [row])]
    for row in wanted + sorted(set(hits) - set(wanted)):
        print(f"  {hits[row]:6}  {row}")
    for row in SEEN + sorted(set(count) - set(SEEN)):
        print(f"  {count[row]:6}  {row}")
    never = [row for row in wanted if not hits[row]] + [row for row in SEEN if not count[row]]
    for row in never:
        print(f"  {'FAIL ' if seeds >= 1000 else ''}never seen: {row}")
    for kind, found in sorted(wrong.items(), key=lambda x: -len(x[1])):
        print(f"  FAIL {kind}: {len(found)}")
        for seed, text in found[:4]:
            print(f"    --first {seed} --seeds 1: {text}")
    n = len({s for found in wrong.values() for s, _ in found})
    bad = n + (len(never) if seeds >= 1000 else 0)
    print(f"senders.py: {seeds} states, {sum(hits.values())} decisions of the memo, {n} states with a difference")
    if not keep and not bad:
        shutil.rmtree(tmp, ignore_errors=True)
    elif bad:
        print(f"  the states and models are in {tmp}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
