"""Who may call through Amazon API Gateway, read a second time (docs/callers.md, "Specification of P54c", "Departures of P54c").

Draws Terraform states with one to three functions, up to two queues and two topics, and one or two APIs (REST, HTTP,
WebSocket) in front of them, reads each state by the memo and the AWS pages alone, and compares with what
`infracle import terraform` writes: the channels of each API, whom they let in, to what they deliver, the VPC links behind
them, and which functions, queues and topics keep a trace. Then it asks the verdicts:

  one state     `resistsCompromise(Fn, 0)` with `noUnseenCallers: true` on the accounts is never `met` while the state lets
                anybody, or somebody it does not name, reach the function: by an API, a queue or a topic behind one, or a
                load balancer behind a VPC link
  one more      a route, an integration, a permission, a right, an API, a statement, a stage, an authorizer or a part of a VPC
                link is added, and no verdict moves toward `met`, but for the exceptions of the memo, counted by reason

This file was written from the memo and the pages, not from the Rust code. `lets_in`, parts that name no API, a null URI, a
`$connect` without an API and an unknown partition were changed later by whoever had read that code. "Choice:" marks what the memo leaves open; the
reading is then the one by which somebody may call. A difference says whether the binary is `NARROWER` than the state, from
which a wrong `met` comes, or `wider`. All about principals, functions, queues and topics is that of callers.py and
senders.py. Pages beside those that the memo names:

  what a document may hold beside the memo: ${AWS::Region} and the like, an integration by $ref, an authorization by itself
    https://docs.aws.amazon.com/apigateway/latest/developerguide/import-api-aws-variables.html
    https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-extensions-integrations.html
    https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-swagger-extensions-auth.html
    https://docs.aws.amazon.com/apigateway/latest/developerguide/openapi-extensions-policy.html
  where a stage variable may stand in a URI
    https://docs.aws.amazon.com/apigateway/latest/developerguide/aws-api-gateway-stage-variables-reference.html

Run: python3 prototype/callers/apis.py BINARY [--seeds N] [--first N] [--jobs N] [--keep DIR] [--shrink SEED]
     --shrink takes resources away from one state for as long as each kind of its differences stays, and writes the rest.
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
import sys
import tempfile
from urllib.parse import quote, unquote

import callers
import senders
from callers import A, B, NAMED, OPEN, R, R2, RANK, SOURCE_KEYS, UNREAD, X, Statement, as_list, doc, like, read, res
from senders import QUEUE, TOPIC, names_arn, texts

V1, V2 = "aws_api_gateway_rest_api", "aws_apigatewayv2_api"
KINDS = {"NONE": "open", "AWS_IAM": "IAM", "JWT": "token", "COGNITO_USER_POOLS": "token", "CUSTOM": "token"}
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace", "x-amazon-apigateway-any-method"}
ANY = "\0"  # what a stage variable, or a part of a path that the client gives, stands for
MANAGE = ["apigateway:POST", "apigateway:PUT", "apigateway:PATCH"]


def kind_of(word):
    return KINDS.get(word, "open")  # null, empty or another word too


def holes(text, also_braces=False):
    """A URI, decoded, with ANY for each part that the state does not say."""
    text = re.sub(r"\$\{stageVariables\.[^}]*\}|\$stageVariables\.\w+", ANY, unquote(text))
    return re.sub(r"\{[^}]*\}", ANY, text) if also_braces else text


def fits(pattern, text, tail=""):
    """Whether a text with holes may be this one. `tail`: a regular expression of what may follow."""
    return re.fullmatch(".*".join(re.escape(p) for p in pattern.split(ANY)) + tail, text, re.S) is not None


def lets_in(pattern, door):
    """Whether a permission for `<api>/<pattern>` lets some request in that comes by the door: ("authorizer", id), ("key", key)
    of a route without a method, or (method, path). None: the state does not say it, and only a `*` covers it for sure.
    Told by examples: the parts that anybody may fill are filled with what the pattern asks for, and with something else."""
    asked = [re.sub(r"[*?]", "x", p) for p in pattern.split("/")]
    if door[0] == "authorizer":
        return any(callers.like(pattern, f"authorizers/{i}") for i in ([door[1]] if door[1] else asked + ["x"]))
    stages = ["prod", asked[0]]
    if door[0] == "key":
        return any(callers.like(pattern, f"{s}/{door[1] or chr(0)}") for s in stages)
    method, path = door
    methods = [m.upper() for m in METHODS if m.isalpha()] + ["ANY"] if method in (None, "ANY") else [method]
    fill = lambda part: ["1", *asked] if "{" in part and not part.endswith("+}") else \
        ["1", "a/b"] + ["/".join(asked[n:]) for n in range(len(asked))] if "{" in part else [part]
    paths = ["/".join(x) for x in itertools.product(*map(fill, path.strip("/").split("/")))] if path else [chr(0)]
    return any(callers.like(pattern, f"{s}/{m}/{p}") for s in stages for m in methods for p in paths)


class Channel:
    """A kind of authorization of an API."""

    def __init__(self, api, kind):
        self.address, self.what, self.kind, self.api = f"{api} ({kind})", "api", kind, api
        self.senders, self.all, self.unread, self.why, self.to = set(), False, False, [], set()


class Api:
    def __init__(self, r):
        v = r["values"]
        self.address, self.values, self.id, self.v1 = r["address"], v, v["id"], r["type"] == V1
        # The ARN of an API names no account; the one to execute it does.
        self.region, self.account = v["execution_arn"].split(":")[3:5]
        self.http, self.socket = v.get("protocol_type") == "HTTP", v.get("protocol_type") == "WEBSOCKET"
        self.private = any("PRIVATE" in (c.get("types") or []) for c in v.get("endpoint_configuration") or [])
        self.of = {kind: Channel(self.address, kind) for kind in ("open", "IAM", "token")}
        self.unread_parts, self.doors, self.statements = [], [], []
        self.texts_left = []  # of its document, what was not read as delivering to something; None where nothing was
        self.fixed = False  # whether what is deployed is what the state holds

    def written(self):
        return [c for c in self.of.values() if c.to]


class Unheld(Api):
    """An API of which the state holds an integration with a VPC link, and not the API."""

    def __init__(self, r, v1, i, channel):
        self.address, self.id, self.v1, self.region, self.account = r["address"], i or "zz", v1, r["values"].get("region") or R, "zz"
        self.of = {"open": channel} if channel else {k: Channel(self.address, k) for k in ("open", "IAM", "token")}
        self.values, self.unread_parts, self.doors, self.statements, self.http, self.private = {}, [], [], [], False, False
        if self.region and r["values"].get("body"):
            self.account = "${AWS::AccountId}"  # which nobody can tell


class Way:
    """What an integration delivers to, and what has a trace of it. `whole`: whether all of it was read."""

    def __init__(self):
        self.to, self.traces, self.whole = set(), set(), True

    def doubt(self, addresses):
        self.traces |= set(addresses)
        self.whole = False


class Reading(senders.Reading):
    def __init__(self, resources):
        self.forms, self.pending, self.ended, self.now = collections.Counter(), [], set(), None
        super().__init__(resources)
        for address, why in self.pending:
            self.tell(self.named_channels[address], UNREAD, why=why)
        self.senders_of_apis()

    def form(self, row):
        self.forms[row] += 1

    # ---- hooks into the readings below
    def read_urls(self, readers):
        self.read_apis()  # before anything there asks what an API delivers to
        super().read_urls(readers)

    def add(self, channel, how, who=None, why="", deed=None):
        f = next((f for f, c in self.calls.items() if c is channel), None)
        if how == UNREAD and (why, f) in self.ended:
            self.form("a trace of a function that ends")
            return
        super().add(channel, how, who, why, deed)

    def tell(self, c, how, who=None, why=""):
        if how == UNREAD and (why, c.address) in self.ended:
            self.form("a trace of a queue or a topic that ends")
            return
        super().tell(c, how, who, why)

    def one_statement(self, f, st):
        self.now = f
        super().one_statement(f, st)
        self.now = None

    def service(self, st, names):
        out = super().service(st, names)
        arns = [v for k, _, values in st.asks() if "*" not in values and k == "aws:sourcearn" for v in values]
        if not arns or self.now is None or not {"apigateway.amazonaws.com", "*"} & set(names):
            return out  # Choice: in the policy of a queue such a service is a trace, as the memo speaks of a function
        kept = []
        for (how, who), arn in zip(out, arns):
            m = re.fullmatch(r"arn:aws:execute-api:([^:]*):([^:]*):([^/]*)(/.*)?", arn)
            if how == UNREAD and m:
                api = next((a for a in self.apis if (a.region, a.account, a.id) == (m[1], m[2], m[3])), None)
                if api is None:
                    # Choice: a wildcard in the Region covers an API of the same id elsewhere, so it is a trace.
                    self.form("permission: " + ("a wildcard" if re.search(r"[*?]", m[1] + m[2] + m[3]) else "an API that is not in the state"))
                elif not any(self.now.address in c.to for c in api.of.values()):
                    self.form("permission: an API that does not deliver to the function")
                elif not any(a == self.now.address and lets_in((m[4] or "")[1:], door) for a, door in api.doors):
                    self.form("permission: " + ("an authorizer that the state does not show" if (m[4] or "").startswith("/authorizers/") else "a route that the state does not show"))
                elif api.unread_parts:
                    self.form("permission: an API of which something is not read")
                else:
                    self.form("permission: an API that delivers to the function")
                    continue
            kept.append((how, who))
        return kept

    # ---- APIs
    def read_apis(self):
        by = self.by
        managed = lambda kind: [r for r in by[kind] if r.get("mode") != "data"]
        self.apis = [Api(r) for kind in (V1, V2) for r in managed(kind)]
        for kind in (V1, V2, "aws_apigatewayv2_vpc_link", "aws_api_gateway_vpc_link"):
            for r in by[kind]:
                if r.get("mode") == "data":
                    self.form(f"data: {kind}")
        self.stores = {r["address"]: r["values"] for r in by[QUEUE] + by[TOPIC]}
        self.links = {r["address"]: r for kind in ("aws_apigatewayv2_vpc_link", "aws_api_gateway_vpc_link") for r in managed(kind)}
        self.forwards = {a: set() for a, r in self.links.items() if r["type"] == "aws_apigatewayv2_vpc_link"}
        self.balancers = {r["values"]["arn"]: r for r in by["aws_lb"]}
        self.listeners = {r["values"]["arn"]: r["values"]["load_balancer_arn"] for r in by["aws_lb_listener"]}
        # Choice, and the narrower one: a load balancer of which the state holds no listener leads to nothing of the state, so no
        # verdict on another part changes, and none delivers to it.
        self.balancers = {arn: r for arn, r in self.balancers.items() if arn in self.listeners.values()}
        self.own, self.unheld = [], []  # the channels of integrations whose API is not in the state
        for api in self.apis:
            self.read_api(api)
        self.outside()

    def names(self, kind):
        return [a for a in self.stores if a.startswith(kind + ".")]

    def everything(self):
        return [f.address for f in self.functions] + list(self.stores)

    def trace(self, addresses, why):
        for a in sorted(addresses):
            if a in self.stores:
                self.pending.append((a, why))
            elif a in self.calls:
                super().add(self.calls[a], UNREAD, why=why)

    def of_api(self, kind, api, key):
        return [r for r in self.by[kind] if r["values"].get(key) == api.id]

    # ---- where an integration delivers
    def functions_in(self, uri, way, what):
        """The functions of a URI that has already been told to be of AWS Lambda, or that is only a hole."""
        text = holes(uri)
        m = re.search(r"functions/(.*?)(?:/(?:response-streaming-)?invocations|/invoke-async/?|$)", text)
        part = m[1] if m else text if ":lambda:" in text and ":apigateway:" not in text else ANY
        for f in self.functions:
            if re.fullmatch(re.escape(f.arn) + r"(:.*)?", part, re.S):
                way.to.add(f.address)
                self.form(f"{what}: a function" + (", its version or alias by a stage variable" if ANY in part else ", of a version or an alias" if part != f.arn else ""))
            elif ANY in part and (fits(part, f.arn) or fits(part, f.arn, r":[\w$-]+") or fits(part, f.arn + ":zz")):
                self.form(f"{what}: a stage variable for a function")
                way.doubt([f.address])
        if ANY in part:
            head = re.match(r"arn:[^:]*:lambda:[^:]*:[^:]*:function:([^:]*)", part)
            if not head or ANY in head[1]:
                way.whole = False  # also where no function of the state fits
        elif not way.to:
            self.form(f"{what}: a function that is not in the state")
        if "%" in uri and way.to:
            self.form(f"{what}: percent encoding")

    def stores_in(self, kind, text):
        """(the queues or topics that a text names, whether it names any at all)"""
        text, found, says = holes(text), set(), False
        if kind == QUEUE:
            for m in re.finditer(r"https?://([^/\s'\"&]+)/(\d{12})/([\w.-]+)(" + ANY + ")?", text):
                if m[4]:
                    continue
                says = True
                host = m[1]
                for a in self.names(QUEUE):
                    region, account, name = self.stores[a]["arn"].split(":")[3:]
                    # The hosts of old: `queue.amazonaws.com` of us-east-1, and `<region>.queue.amazonaws.com`.
                    of = R2 if host == "queue.amazonaws.com" else next((x for x in host.split(".") if re.fullmatch(r"[a-z]{2}-[a-z]+-\d", x)), None)
                    if (m[2], m[3]) == (account, name) and of in (None, region):
                        found.add(a)
        else:
            for m in re.finditer(r"arn:aws:sns:([\w-]+):(\d{12}):([\w-]+(?:\.fifo)?)(" + ANY + ")?", text):
                if m[4]:
                    continue
                says = True
                found |= {a for a in self.names(TOPIC) if self.stores[a]["arn"] == ":".join(["arn:aws:sns", *m.groups()[:3]])}
        return found, says

    def store(self, kind, it, way, what):
        """A queue or a topic that the parameters or the templates name."""
        keys = ("queueurl",) if kind == QUEUE else ("topicarn", "targetarn")
        params = [str(v) for k, v in (it.get("params") or {}).items() if k.lower().split(".")[-1] in keys]
        found = [self.stores_in(kind, v) for v in params]
        if not found or not all(says for _, says in found):
            # Each template has to say it (departure 8). Choice: a parameter that says nothing is not made good by one.
            found = [self.stores_in(kind, v) for v in params + [str(v) for v in (it.get("templates") or {}).values()]]
        noun = "a queue" if kind == QUEUE else "a topic"
        for stores, _ in found:
            way.to |= stores
        if not found or not all(says for _, says in found):
            self.form(f"{what}: {noun} that nothing names" if not found else f"{what}: {noun} that one of its texts does not name")
            if self.names(kind):  # where there is none, what is not read calls no part of the state, a function least of all
                way.doubt(self.names(kind))
        else:
            self.form(f"{what}: {noun}" + (" by its parameters or templates" if way.to else " outside the state"))

    def integrate(self, it, what):
        """`it`: the type, uri, subtype, params, templates, connection, link, target and region of an integration."""
        way, uri = Way(), it.get("uri")
        kind = (it.get("type") or "").upper()
        if kind == "MOCK":
            self.form(f"{what}: MOCK")
            return way
        listener = isinstance(uri, str) and ":listener/" in uri
        # Choice: the id of a link without the word VPC_LINK, too.
        if (it.get("connection") or "").upper() == "VPC_LINK" or it.get("link") or listener:
            self.through_link(it, way, what)
            return way
        if kind in ("HTTP", "HTTP_PROXY"):
            self.form(f"{what}: HTTP")
            return way
        subtype = it.get("subtype")
        if subtype:
            self.form(f"{what}: subtype {subtype}")
            if subtype.lower() == "sqs-sendmessage":
                self.store(QUEUE, it, way, what)
            return way
        lambda_only = kind == "AWS_PROXY"
        if not uri:
            self.form(f"{what}: no URI" + ("" if kind else " and no type"))
            way.doubt(self.everything())  # an HTTP API may have a subtype, which the state gives as null too
            return way
        text = holes(uri)
        m = re.match(r"arn:[^:]*:apigateway:([^:]*):([^:]*)(?::(.*))?$", text, re.S)
        service, rest, region = (m[2], m[3] or "", m[1]) if m else (None, "", it["region"])
        if text.startswith("arn:") and ":lambda:" in text or service == "lambda":
            self.functions_in(uri, way, what)
        elif ANY in (service or "") or service is None and ANY in text and not text.startswith("http"):
            self.form(f"{what}: a stage variable for the whole of a URI")
            way.doubt([f.address for f in self.functions] if lambda_only else self.everything())
        elif service == "sqs":
            self.queue_uri(it, holes(uri, True).split(":sqs:", 1)[1], region, way, what)
        elif service == "sns":
            verb = re.match(r"action/([^?/]*)", rest)
            if verb and ANY not in verb[1] and not verb[1].lower().startswith("publish"):
                self.form(f"{what}: an action that sends nothing")
            else:
                self.store(TOPIC, it, way, what)
        else:
            self.form(f"{what}: another service")
        return way

    def queue_uri(self, it, rest, region, way, what):
        path = re.fullmatch(r"path/([^/?]+)/([^/?]+)/?(?:\?.*)?", rest)
        if path:
            for a in self.names(QUEUE):
                of, account, name = self.stores[a]["arn"].split(":")[3:]
                if (region, *path.groups()) == (of, account, name):
                    self.form(f"{what}: a queue by its path")
                    way.to.add(a)
                elif fits(region, of) and fits(path[1], account) and fits(path[2], name):
                    self.form(f"{what}: a queue by a path with a hole")
                    way.doubt([a])
            return
        verb = re.match(r"action/([^?/]*)", rest)
        # Choice: SendMessageBatch sends as well, though the memo names SendMessage alone.
        if verb and ANY not in verb[1] and not verb[1].lower().startswith("sendmessage"):
            self.form(f"{what}: an action that sends nothing")
        else:
            self.store(QUEUE, it, way, what)

    def balancer(self, text, network_only=False):
        """The load balancers that a listener's or a balancer's ARN may be of: None where nothing says which."""
        if not text or ANY in holes(text):
            return {r["address"] for r in self.balancers.values() if not network_only or r["values"]["load_balancer_type"] == "network"}
        arn = self.listeners.get(text, text)
        # Choice: the ARN of a listener that the state does not hold still says of which load balancer it is.
        m = re.fullmatch(r"(arn:.*):listener/((?:app|net)/[^/]+/[^/]+)/.*", arn)
        arn = f"{m[1]}:loadbalancer/{m[2]}" if m else arn
        return {self.balancers[arn]["address"]} if arn in self.balancers else set()

    def through_link(self, it, way, what):
        link = next((r for r in self.links.values() if it.get("link") and r["values"]["id"] == it["link"]), None)
        to = it.get("target") if it["v1"] else it.get("uri")
        if link is None:
            self.form(f"{what}: a VPC link that " + ("the state does not hold" if it.get("link") else "nothing names"))
            # Without a target the link is one of a REST API of old, which leads to Network Load Balancers only: the provider has
            # `integration_target` as "ALB or NLB ARN to send the request to. Used for private integrations with VPC Link V2".
            way.to |= self.balancer(to, it["v1"])
        elif link["type"] == "aws_api_gateway_vpc_link":
            targets = link["values"].get("target_arns")
            self.form(f"{what}: a VPC link of a REST API" + ("" if targets else " without targets"))
            for t in targets or [None]:
                way.to |= self.balancer(t, True)
        else:
            self.form(f"{what}: a VPC link V2" + ("" if to else ", and no load balancer named"))
            way.to.add(link["address"])
            self.forwards[link["address"]] |= self.balancer(to)

    def from_v1(self, v):
        return dict(type=v.get("type"), uri=v.get("uri"), params=v.get("request_parameters"), templates=v.get("request_templates"),
                    connection=v.get("connection_type"), link=v.get("connection_id"), target=v.get("integration_target"), region=v.get("region"), v1=True)

    def from_v2(self, v):
        return dict(type=v.get("integration_type"), uri=v.get("integration_uri"), subtype=v.get("integration_subtype"), params=v.get("request_parameters"),
                    templates=v.get("request_templates"), connection=v.get("connection_type"), link=v.get("connection_id"), region=v.get("region"), v1=False)

    # ---- the routes of one API
    def deliver(self, api, kinds, way, resource, doors, ends=True):
        """`ends`: whether the trace of this very resource on what it delivers to ends."""
        api.doors += [(a, door) for a in way.to for door in doors]
        for kind in kinds:
            api.of[kind].to |= way.to
            if way.to:
                self.form(f"channel: {kind}")
        if ends:
            self.ended |= {(resource, a) for a in way.to}
        self.trace(way.traces, f"{resource}: not all of it is read")
        if not way.whole:
            api.unread_parts.append(resource)

    def read_api(self, api):
        self.form("API: " + ("REST" if api.v1 else "HTTP" if api.http else "WebSocket") + (", private" if api.private else ""))
        (self.routes_v1 if api.v1 else self.routes_v2)(api)
        documents = [(api.address, api.values.get("body"))] if api.values.get("body") else []
        if api.v1:
            # Choice: a null in the resource whose only purpose is the document is one that is not read.
            documents += [(r["address"], r["values"].get("body")) for r in self.of_api("aws_api_gateway_rest_api_put", api, "rest_api_id")]
        for resource, text in documents:
            self.document_of(api, resource, text)
        if api.http and api.values.get("target"):
            way = Way()
            target = api.values["target"]
            if not target.startswith("http"):
                self.functions_in(target, way, "quick create")
            else:
                self.form("quick create: HTTP")
            texts_left = api.texts_left
            self.deliver(api, ["open"], way, api.address, [("key", api.values.get("route_key") or "$default")], ends=texts_left is not None and not any(
                names_arn(t, f.arn) for t in texts_left for f in self.functions if f.address in way.to))
        self.authorizers(api)
        self.policies_of(api)
        # An integration, an authorizer or a document that does not say of which API it is may be of this one.
        family, key = ("aws_api_gateway_", "rest_api_id") if api.v1 else ("aws_apigatewayv2_", "api_id")
        for kind in ("integration", "authorizer") + (("rest_api_put",) if api.v1 else ()):
            for r in self.by[family + kind]:
                if r["values"].get(key) is None:
                    self.form(f"no API named: a {kind}")
                    api.unread_parts.append(r["address"])
        # So may a route whose integration, or whose authorizer, is not in the state.
        meets = lambda a, b: all(None in pair or pair[0] == pair[1] for pair in zip(a, b))
        keys = lambda v: (v.get("resource_id"), v.get("http_method")) if api.v1 else (v.get("target") if "target" in v else f"integrations/{v['id']}",)
        for r in self.by[family + ("method" if api.v1 else "route")]:
            if r["values"].get(key) is None:
                self.form("no API named: a route")
                goes = api.v1 or r["values"].get("target")
                if goes and not any(meets(keys(r["values"]), keys(i["values"])) for i in self.by[family + "integration"]) or self.asks_unknown(r["values"], api.v1):
                    api.unread_parts.append(r["address"])
        if api.http:
            stages = self.of_api("aws_apigatewayv2_stage", api, "api_id")
            nameless = [r for r in self.by["aws_apigatewayv2_stage"] if r["values"].get("api_id") is None]
            api.fixed = bool(stages) and all(r["values"].get("auto_deploy") is True for r in stages + nameless)
            self.form("stage: " + ("none" if not stages else "each with auto_deploy" if api.fixed else "one without auto_deploy, or of no API"))

    def routes_v1(self, api):
        methods = [r["values"] for r in self.by["aws_api_gateway_method"] if r["values"].get("rest_api_id") in (api.id, None)]
        integrations = self.of_api("aws_api_gateway_integration", api, "rest_api_id")
        key = lambda v: (v.get("resource_id"), v.get("http_method"))
        for r in integrations:
            sure = [m for m in methods if m.get("rest_api_id") and None not in key(m) and key(m) == key(r["values"])]
            maybe = [m for m in methods if m not in sure and all(None in pair or pair[0] == pair[1] for pair in zip(key(m), key(r["values"])))]
            self.route_kinds(api, r, self.from_v1(r["values"]), sure, maybe, "authorization", "REST")
        for m in methods:
            if m.get("rest_api_id") and not any(all(None in pair or pair[0] == pair[1] for pair in zip(key(m), key(r["values"]))) for r in integrations):
                self.form("a method without an integration of the state")
                api.unread_parts.append("a method")

    def route_kinds(self, api, r, it, sure, maybe, field, what, connect=None):
        kinds = connect or {kind_of(m.get(field)) for m in sure + maybe}
        for m in sure + maybe:
            word = m.get(field)
            self.form(f"authorization: {word if word in KINDS else 'null, empty or another word'}")
        if maybe:
            self.form("a route that may lead to an integration")
        if not sure:  # of a WebSocket API as well (departure 4), though only a client that has connected gets there
            self.form("an integration to which no route surely leads")
            kinds = kinds | {"open"}
        doors = [self.door(m, api) for m in sure + maybe] + ([] if sure else [("key", None)])
        self.deliver(api, kinds, self.integrate(it, what), r["address"], doors)

    def door(self, m, api):
        if api.v1:
            at = [r["values"] for r in self.of_api("aws_api_gateway_resource", api, "rest_api_id") if r["values"]["id"] == m.get("resource_id")]
            root = m.get("resource_id") is not None and m["resource_id"] == api.values.get("root_resource_id")
            return m.get("http_method"), "/" if root else at[0]["path"] if at and m.get("rest_api_id") else None
        key = m.get("route_key")
        return tuple(key.split(" ")) if key and " " in key else ("key", key)

    def routes_v2(self, api):
        routes = [r["values"] for r in self.by["aws_apigatewayv2_route"] if r["values"].get("api_id") in (api.id, None)]
        integrations = self.of_api("aws_apigatewayv2_integration", api, "api_id")
        connect = None
        if api.socket:
            on = [r for r in routes if r.get("route_key") == "$connect"]  # one of no API that it names may be of this one
            connect = {kind_of(r.get("authorization_type")) for r in on} | (set() if any(r.get("api_id") for r in on) else {"open"})
            self.form("$connect: " + (", ".join(sorted(connect)) if on else "none"))
        for r in integrations:
            sure = [m for m in routes if m.get("api_id") and m.get("target") == f"integrations/{r['values']['id']}"]
            # Choice: a route that does not say to where it leads makes no part of the API unread, only each integration wider.
            maybe = [m for m in routes if m not in sure and (m.get("target") is None or m["target"] == f"integrations/{r['values']['id']}")]
            self.route_kinds(api, r, {**self.from_v2(r["values"]), "http": api.http}, sure, maybe, "authorization_type", "HTTP" if api.http else "WebSocket", connect)
        for m in routes:
            if m.get("api_id") and m.get("target") and m["target"] not in {f"integrations/{r['values']['id']}" for r in integrations}:
                self.form("a route whose integration is not in the state")
                api.unread_parts.append("a route")

    def authorizer(self, api, kind, uri, resource, what, ends=True, known=None):
        if (kind or "").upper() in ("JWT", "COGNITO_USER_POOLS"):
            self.form(f"{what}: of a user pool or tokens")
            return
        way = Way()
        if uri:
            self.functions_in(uri, way, what)
        else:
            # Choice: departure 5 speaks of the URI of an integration. What an authorizer calls runs on anybody's token.
            self.form(f"{what}: no URI")
            way.doubt([f.address for f in self.functions])
        self.deliver(api, ["open"], way, resource, [("authorizer", known)], ends)
        for a in way.to:
            api.of["token"].senders.add(a)
            api.of["token"].why.append(f"{NAMED} {a}: the authorizer of {resource}")

    def authorizers(self, api):
        for r in self.of_api("aws_api_gateway_authorizer" if api.v1 else "aws_apigatewayv2_authorizer", api, "rest_api_id" if api.v1 else "api_id"):
            v = r["values"]
            self.authorizer(api, v.get("type") if api.v1 else v.get("authorizer_type"), v.get("authorizer_uri"), r["address"], "authorizer", known=v["id"])
        for r in self.of_api("aws_api_gateway_method" if api.v1 else "aws_apigatewayv2_route", api, "rest_api_id" if api.v1 else "api_id"):
            if self.asks_unknown(r["values"], api.v1):
                self.form("an authorizer that is not in the state")
                api.unread_parts.append("an authorizer")

    def asks_unknown(self, route, v1):
        """Its function runs on the token of whoever comes, and the state does not say which it is."""
        known = {r["values"]["id"] for r in self.by["aws_api_gateway_authorizer" if v1 else "aws_apigatewayv2_authorizer"] if r.get("mode") != "data"}
        return route.get("authorization", route.get("authorization_type")) == "CUSTOM" and route.get("authorizer_id") not in known

    # ---- an OpenAPI document
    def document_of(self, api, resource, text):
        what = "document"
        try:
            document = json.loads(text)
            if not isinstance(document, dict) or not isinstance(document.get("paths", {}), dict):
                raise ValueError
        except (TypeError, ValueError):
            self.form(f"{what}: not read")
            if resource == api.address:
                api.texts_left = None
            self.trace(self.everything(), f"{resource}: a document that is not read")
            api.unread_parts.append(resource)
            return
        variables = {"${AWS::Region}": api.region, "${AWS::AccountId}": api.account, "${AWS::Partition}": "aws"}

        def said(x):
            for name, value in variables.items():
                if isinstance(x, str) and name in x:
                    self.form(f"{what}: a variable of AWS")
                    x = x.replace(name, value)
            return x
        schemes = {**(document.get("securityDefinitions") or {}), **((document.get("components") or {}).get("securitySchemes") or {})}
        self.form(f"{what}: version " + ("2" if "swagger" in document else "3"))
        left, delivered, whole = copy.deepcopy(document), set(), True
        shared = (document.get("components") or {}).get("x-amazon-apigateway-integrations") or {}
        for path, item in document.get("paths", {}).items():
            if not isinstance(item, dict) or "$ref" in item:
                self.form(f"{what}: a path that is not read")
                whole = False
                continue
            for method, op in item.items():
                if method.lower() not in METHODS:
                    continue
                if not isinstance(op, dict):
                    whole = False
                    continue
                if "x-amazon-apigateway-integration" not in op:
                    self.form(f"{what}: an operation without an integration")
                    continue
                i, ref = op["x-amazon-apigateway-integration"], None
                if isinstance(i, dict) and "$ref" in i:
                    ref = i["$ref"].rsplit("/", 1)[-1]
                    self.form(f"{what}: an integration by $ref")
                    i = shared.get(ref)
                if not isinstance(i, dict):
                    self.form(f"{what}: an integration that is not read")
                    whole = False
                    continue
                it = dict(type=i.get("type"), uri=said(i.get("uri")), subtype=i.get("integrationSubtype"),
                          params={k: said(v) for k, v in (i.get("requestParameters") or {}).items()},
                          templates={k: said(v) for k, v in (i.get("requestTemplates") or {}).items()}, connection=i.get("connectionType"),
                          link=i.get("connectionId"), target=i.get("integrationTarget"), region=api.region, v1=api.v1, http=api.http)
                way = self.integrate(it, what)
                kind = self.security(op, schemes)
                self.form(f"{what}: an operation of kind {kind}")
                name = "ANY" if method == "x-amazon-apigateway-any-method" else method.upper()
                self.deliver(api, [kind], way, resource, [("key", "$default") if path == "/$default" else (name, path)], ends=False)
                delivered |= way.to
                if way.to:
                    at = left["components"]["x-amazon-apigateway-integrations"][ref] if ref else left["paths"][path][method]["x-amazon-apigateway-integration"]
                    for key in ("uri", "requestParameters", "requestTemplates") if way.to & set(self.stores) else ("uri",):
                        at.pop(key, None)
        for name, scheme in schemes.items():
            authorizer = scheme.get("x-amazon-apigateway-authorizer") if isinstance(scheme, dict) else None
            if isinstance(authorizer, dict):
                uri = said(authorizer.get("authorizerUri"))
                self.authorizer(api, authorizer.get("type"), uri, resource, f"{what}: authorizer", ends=False)
                for f in self.functions:
                    if uri and names_arn(unquote(uri), f.arn):
                        delivered.add(f.address)
                for holder in (left.get("securityDefinitions") or {}, (left.get("components") or {}).get("securitySchemes") or {}):
                    if name in holder:
                        holder[name]["x-amazon-apigateway-authorizer"].pop("authorizerUri", None)
        if not whole:
            self.form(f"{what}: not whole")
            self.trace(self.everything(), f"{resource}: a document that is not whole")
            api.unread_parts.append(resource)
        beside = {k: v for k, v in api.values.items() if k not in ("body", "target")} if resource == api.address else {}
        rest = list(texts([left, beside]))
        if resource == api.address:
            api.texts_left = rest
        arns = {**{f.address: f.arn for f in self.functions}, **{a: v["arn"] for a, v in self.stores.items()}}
        for a in delivered & set(arns):
            urls = [i for i in (self.stores.get(a, {}).get("url"),) if i]
            if any(names_arn(t, n) for t in rest for n in [arns[a], *urls]):
                self.form(f"{what}: a text beside its integrations names a function")
            else:
                self.ended.add((resource, a))
        if isinstance(api, Unheld):
            self.ended -= {(resource, a) for a in set(arns)}
        policy = document.get("x-amazon-apigateway-policy")
        if policy is not None and api.v1:
            self.form(f"{what}: a resource policy")
            api.statements += read(json.dumps(policy))

    def security(self, op, schemes):
        """The most open of the alternatives. The `security` of the document is not read (departure 1)."""
        own = op.get("x-amazon-apigateway-auth")
        if isinstance(own, dict) and str(own.get("type", "")).upper() == "NONE":
            # Choice: AWS says `Specify "NONE" for open access` and `Values are case insensitive`, and not which of the two holds
            # beside a `security`.
            self.form("document: an authorization of its own, NONE")
            return "open"
        kinds = []
        for alternative in op.get("security") or [{}]:
            found = {self.scheme(schemes.get(name)) for name in alternative}
            if any(name not in schemes for name in alternative):
                found = {"open"}  # Choice: also beside another, since nobody can tell what AWS makes of the two
            # Choice: of what one alternative asks together, a token before IAM, as nobody can see who has one.
            kinds.append("token" if "token" in found else "IAM" if "IAM" in found else "open")
        if len(kinds) > 1:
            self.form("document: alternatives")
        return "open" if "open" in kinds else "token" if "token" in kinds else "IAM"

    def scheme(self, s):
        if not isinstance(s, dict):
            self.form("scheme: not in the document")
            return "open"  # Choice: AWS ignores what it does not know
        signed = s.get("x-amazon-apigateway-authtype") == "awsSigv4"
        if "x-amazon-apigateway-authorizer" in s:
            self.form("scheme: an authorizer" + (" and awsSigv4" if signed else ""))
            return "token"
        if signed:
            self.form("scheme: awsSigv4")
            return "IAM"
        if s.get("type") == "apiKey" and "x-amazon-apigateway-authtype" not in s:
            self.form("scheme: an API key")
            return "open"
        self.form("scheme: another")
        return "token"

    # ---- what is of no API of the state
    def outside(self):
        known = {(a.v1, a.id) for a in self.apis}
        for kind, v1, key in (("aws_api_gateway_integration", True, "rest_api_id"), ("aws_apigatewayv2_integration", False, "api_id")):
            for r in self.by[kind]:
                v = r["values"]
                if (v1, v.get(key)) in known:
                    continue
                self.stray(r, v1, v.get(key), self.integrate((self.from_v1 if v1 else self.from_v2)(v), "outside"))
        for r in self.by["aws_api_gateway_rest_api_put"]:
            if (True, r["values"].get("rest_api_id")) not in known:
                # Read as the document of an API of its Region, whose routes are nobody's.
                self.form("outside: a document of no API of the state")
                api = Unheld(r, True, r["values"].get("rest_api_id"), None)
                self.document_of(api, r["address"], r["values"].get("body"))
                way = Way()
                way.to = set().union(*[c.to for c in api.of.values()])
                self.stray(r, True, api.id, way)
        for kind, v1, key in (("aws_api_gateway_authorizer", True, "rest_api_id"), ("aws_apigatewayv2_authorizer", False, "api_id")):
            for r in self.by[kind]:
                v = r["values"]
                word = (v.get("type") if v1 else v.get("authorizer_type")) or ""
                if (v1, v.get(key)) not in known and word.upper() not in ("JWT", "COGNITO_USER_POOLS"):
                    way = Way()
                    if v.get("authorizer_uri"):
                        self.functions_in(v["authorizer_uri"], way, "outside")
                    else:
                        way.doubt([f.address for f in self.functions])
                    self.form("outside: an authorizer of no API of the state")
                    self.trace(way.to | way.traces, f"{r['address']}: of no API of the state")

    def stray(self, r, v1, i, way):
        """What an integration of no API of the state delivers to."""
        parts = way.to & set(self.links) | way.to & {b["address"] for b in self.balancers.values()}
        if parts:
            self.form("outside: an integration with a VPC link")
            c = Channel(r["address"], "open")
            c.unread, c.to, c.why = True, parts, ["unread: of no API of the state"]
            self.own.append(c)
            # Whoever may change the API that the state does not hold is a sender of the channel, as of any other.
            self.unheld.append(Unheld(r, v1, i, c))
        if way.to - parts | way.traces:
            # Choice: as a resource that names them, also by a path or a stage variable.
            self.form("outside: an integration of no API of the state")
            self.trace(way.to - parts | way.traces, f"{r['address']}: of no API of the state")

    # ---- who may send
    def policies_of(self, api):
        if not api.v1:
            return
        for text in [api.values.get("policy")] + [r["values"].get("policy") for r in self.of_api("aws_api_gateway_rest_api_policy", api, "rest_api_id")]:
            if text:
                sts = read(text)
                self.form("policy: " + ("not read" if any(st.unread for st in sts) else "of an API"))
                api.statements += sts
        for r in self.by["aws_api_gateway_rest_api_put"]:  # one that does not say of which API it is may set the policy of this one
            try:
                policy = json.loads(r["values"].get("body") or "").get("x-amazon-apigateway-policy") if r["values"].get("rest_api_id") is None else None
            except (AttributeError, ValueError):
                policy = None
            if policy is not None:
                self.form("policy: in a document of no API that it names")
                api.statements += read(json.dumps(policy))

    def places(self, api, sts, prefix):
        """ARNs of the parts of an API, those that the patterns of the statements tell apart among them."""
        tails = {"prod/GET/orders", "$default/GET/", "zz/POST/zz", "prod/$connect", "zz/zz"} if ":execute-api:" in prefix else \
                {"routes", "routes/zz", "integrations/zz", "authorizers", "deployments", "stages/prod", "resources/zz/methods/GET"}
        for st in sts:
            for p in as_list(st.st.get("Resource", [])) + as_list(st.st.get("NotResource", [])):
                tail = p.split(api.id + "/", 1)[-1] if api.id + "/" in p else p.split("/", 1)[-1]
                tails |= {tail.replace("*", s).replace("?", "z") for s in ("", "zz")}
        return [prefix + "/" + t for t in tails] + ([prefix] if ":apigateway:" in prefix else [])

    def held(self, api, sts, action, prefix):
        """Whether an Allow gives an action on some part of an API that no Deny without a condition takes."""
        # A policy is set on the API itself, by the service reference, and the rest on some part of it.
        places = [prefix] if action.endswith("UpdateRestApiPolicy") else self.places(api, sts, prefix)
        allows, denies = [st for st in sts if st.effect == "Allow"], [st for st in sts if st.effect == "Deny" and not st.cond]
        given = [on for on in places if any(st.covers(action, on) for st in allows)]
        left = [on for on in given if not any(st.covers(action, on) for st in denies)]
        if given and not left:
            self.form("right: a Deny takes it")
        elif len(left) < len(given):
            self.form("right: a Deny takes a part, so nothing")
        return bool(left)

    def rights_on(self, api, sts, theirs):
        # Of an API that the state does not hold it gives no partition either.
        parts = ("aws", "aws-cn") if isinstance(api, Unheld) else ("aws",)
        return set().union(*[self.rights_in(part, api, sts, theirs) for part in parts])

    def rights_in(self, part, api, sts, theirs):
        """The channels of an API to which the holder of these statements may send."""
        run, manage = f"arn:{part}:execute-api:{api.region}:{api.account}:{api.id}", f"arn:{part}:apigateway:{api.region}::/{'restapis' if api.v1 else 'apis'}/{api.id}"
        found = set()
        if self.held(api, sts, "execute-api:Invoke", run) or theirs:
            self.form("right: execute-api:Invoke")
            found.add("IAM")
        # The ARN names no account, and each role acts on the APIs of its own. A role of another account is read as one of the
        # same all the same, as for a function.
        for action in MANAGE + (["apigateway:UpdateRestApiPolicy"] if api.v1 else []):
            if self.held(api, sts, action, manage):
                self.form(f"right: {action}")
                found |= {"IAM"} if action.endswith("Policy") else {"open", "IAM", "token"}
        return found & set(api.of)

    def senders_of_apis(self):
        for api in self.apis:
            c = api.of
            if api.private:
                super().tell(c["open"], UNREAD, why="a private API")
                super().tell(c["IAM"], UNREAD, why="a private API")
            else:
                super().tell(c["open"], OPEN, why="no authorization")
            super().tell(c["token"], UNREAD, why="nobody can see who gets a token")
            if not api.fixed:
                super().tell(c["IAM"], UNREAD, why="what is deployed may not be what the state holds")
            run = f"arn:aws:execute-api:{api.region}:{api.account}:{api.id}"
            sts = []
            for st in api.statements:
                if st.effect != "Allow":
                    self.form("policy: a Deny is not read")
                    continue
                st = copy.deepcopy(st)
                for key in ("Resource", "NotResource"):
                    if key in st.st:
                        st.st[key] = [run + p.removeprefix("execute-api:") if p.startswith("execute-api:/") else p for p in as_list(st.st[key])]
                if any(st.covers("execute-api:Invoke", on) for on in self.places(api, [st], run)):
                    sts.append(st)
            self.of_identities(api, sts)
            for st in sts:
                self.of_statement(api, st)
        for api in self.unheld:
            # One that is not named may be any that a right names.
            named = {i for r in self.resources for t in texts(r["values"]) for i in re.findall(r"(?:/apis/|/restapis/|:execute-api:[^:]*:[^:]*:)([\w*?]+)", t)}
            for i in [api.id] if api.id != "zz" else sorted(named | {"zz"}):
                api.id = i.replace("*", "z").replace("?", "z")
                self.of_identities(api, [])

    def of_identities(self, api, sts):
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
            theirs = [st for st in sts if not st.unread and arn in self.arns(st) and account == api.account]
            if theirs:
                self.form("policy: a role or a user of its account")
            # Choice: a role of another account too, though no API but a REST API lets one in.
            found = self.rights_on(api, [st for d in docs for st in d], theirs)
            if found and account != api.account:
                self.form("who: a role of another account")
            for name in found:
                self.form("who: " + (trace or "a role that parts take"))
                for p in parts:
                    super().tell(api.of[name], NAMED, p, r["address"])
                if trace:
                    super().tell(api.of[name], UNREAD, why=f"{r['address']}, {trace}")
        roles, users = ({r["values"]["name"] for r in self.by[f"aws_iam_{k}"]} for k in ("role", "user"))
        for r in self.resources:
            m = re.fullmatch(r"aws_iam_(role|user|group)_policy(_attachment)?|aws_ssoadmin_(permission_set_inline_policy|managed_policy_attachment)", r["type"])
            if not m or m[1] == "role" and r["values"]["role"] in roles:
                continue
            arn = r["values"].get("policy_arn") or r["values"].get("managed_policy_arn")
            found = self.rights_on(api, self.document(arn) if arn else read(r["values"].get("policy", r["values"].get("inline_policy"))), [])
            for name in found:
                self.form("who: a policy whose holder is no set of the state")
                super().tell(api.of[name], UNREAD, why=r["address"])

    def of_statement(self, api, st):
        c, p, where = api.of["IAM"], st.st.get("Principal"), f"the policy of {api.address}"

        def anyone():
            self.form("policy: anyone" + (", for a private API" if api.private else ""))
            super(Reading, self).tell(c, UNREAD if api.private else OPEN, why=where)  # departure 10
        if st.unread:
            return super().tell(c, UNREAD, why=where)
        if "NotPrincipal" in st.st:
            return anyone()
        services = as_list(p.get("Service", [])) if isinstance(p, dict) else []
        if p == "*" or "*" in as_list(p.get("AWS", [])):
            keys = {k for _, k, _ in st.cond}
            if not keys or not keys <= SOURCE_KEYS:
                return anyone()
            services = ["*"]
        else:
            for arn in as_list(p.get("AWS", [])):
                m = re.fullmatch(r"arn:aws:iam::(\d{12}):(.*)|(\d{12})", arn)
                if not m:
                    super().tell(c, UNREAD, why=f"{where} names {arn}")
                elif (m[1] or m[3]) != api.account:
                    self.form("policy: another account")
                    super().tell(c, NAMED, f"arn:aws:iam::{m[1] or m[3]}:root", where)
                elif (m[2] or "root") != "root" and arn not in self.principals:
                    self.form("policy: a role that is not in the state")
                    super().tell(c, UNREAD, why=f"{where} names {arn}")
            if p.get("Federated") or p.get("CanonicalUser"):
                super().tell(c, UNREAD, why=where)
        for how, _ in self.service(st, services) if services else []:
            anyone() if how == OPEN else super().tell(c, UNREAD, why=where)

    # ---- verdicts
    def ways(self, f):
        """The channels by which a message or a call comes to a function."""
        before = self.before(f)
        aims = {f.address} | {c.address for c in before}
        groups = {g for g, of in self.registered.items() if f.address in of}
        behind = set()
        for r in self.by["aws_lb_listener"]:
            if {a.get("target_group_arn") for a in r["values"].get("default_action") or []} & groups and r["values"]["load_balancer_arn"] in self.balancers:
                behind.add(self.balancers[r["values"]["load_balancer_arn"]]["address"])
        links = {a for a, to in self.forwards.items() for b in to & behind if self.admits(a, b)}
        out = [self.calls[f.address], *(self.url_channels[u.address] for u in self.urls_of(f)), *before]
        return out + [c for api in self.apis for c in api.of.values() if c.to & (aims | behind | links)] + [c for c in self.own if c.to & (behind | links)]

    def admits(self, link, balancer):
        """Whether the firewall of a load balancer lets the interfaces of a VPC link in."""
        groups = next(r for r in self.balancers.values() if r["address"] == balancer)["values"]["security_groups"]
        ours = self.links[link]["values"]["security_group_ids"]
        return not groups or "sg-inside" in groups or "sg-from" in groups and "sg-link" in ours

    def verdict(self, f, _=None):
        ways = self.ways(f)
        return "unmet" if any(w.all for w in ways) else "not decided" if any(w.unread for w in ways) else "met"

    def whys(self, f):
        out = {f"{getattr(w, 'address', 'calls')}: {y}" for w in self.ways(f) for y in w.why}
        balancers = {r["address"] for r in self.balancers.values()}
        return out | {f"{w.address} reaches {b} past its firewall" for w in self.ways(f) if getattr(w, "what", "") == "api" for b in w.to & balancers}


# ---- drawing a state -------------------------------------------------------------------------------------
IDS = {"REST": "a1", "HTTP": "h1b2c3", "WEBSOCKET": "w1b2c3"}  # callers.py draws permissions and integrations for `a1`
LATE = {"REST": "l1rest", "HTTP": "l1http", "WEBSOCKET": "l1sock"}  # named before they are there
LB, NLB = (f"arn:aws:elasticloadbalancing:{R}:{A}:loadbalancer/{x}/1a2b" for x in ("app/inner", "net/wire"))


def listener_of(lb):
    return lb.replace(":loadbalancer/", ":listener/") + "/9f"


class Draw(senders.Draw):
    def __init__(self, seed):
        self.rng = rng = random.Random(f"apis {seed}")
        self.out, self.n, self.functions, self.app, self.apis, self.forms = [], 0, [], False, [], collections.Counter()
        # In some states everything is known and deployed, so that a verdict rests on who may call through an IAM channel.
        self.strict = rng.random() < 0.3
        self.networked, self.queues, self.topics = rng.random() < 0.35, [], []
        if self.networked:
            self.out += copy.deepcopy(callers.NETWORK)
            self.out.append(res("aws_security_group", "link", id="sg-link", arn=f"arn:aws:ec2:{R}:{A}:security-group/sg-link", vpc_id=callers.VPC, name="link", region=R, ingress=[]))
            self.out.append(res("aws_security_group", "from", id="sg-from", arn=f"arn:aws:ec2:{R}:{A}:security-group/sg-from", vpc_id=callers.VPC, name="from", region=R,
                                ingress=[{"cidr_blocks": [], "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": ["sg-link"], "self": False,
                                          "protocol": "tcp", "from_port": 443, "to_port": 443, "description": ""}]))
            self.out.append(res("aws_security_group", "inside", id="sg-inside", arn=f"arn:aws:ec2:{R}:{A}:security-group/sg-inside", vpc_id=callers.VPC, name="inside", region=R,
                                ingress=[{"cidr_blocks": ["10.0.0.0/16"], "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": False,
                                          "protocol": "tcp", "from_port": 443, "to_port": 443, "description": ""}]))
        self.role("run", ["lambda.amazonaws.com"])
        self.function("worker", "worker")
        if rng.random() < 0.5:
            self.function("second", rng.choice(["second", "worker2"]))
        self.two = rng.random() < 0.15
        if self.two:
            self.role("runb", ["lambda.amazonaws.com"], account=B)
            self.function("other", "worker", account=B, role="runb")
        elif rng.random() < 0.1:
            self.function("far", "worker", region=R2)
        for name in ["jobs", "jobs2"][:rng.choice([0, 1, 1, 2])]:
            self.channel(QUEUE, name)
        for name in ["news", "news.fifo"][:rng.choice([0, 0, 1, 2])]:
            self.channel(TOPIC, name)
        for q in self.queues:
            if rng.random() < 0.7:
                self.mapping(q)
        for t in self.topics:
            if rng.random() < 0.7:
                self.subscribe(t)
        if self.networked and rng.random() < 0.8:
            self.balancer_of(LB)
            if rng.random() < 0.4:
                self.balancer_of(NLB)
            self.link()
        for _ in range(rng.choice([1, 1, 1, 2])):
            self.api()
        for _ in range(rng.choice([0, 1, 1, 2, 3])):
            rng.choice([self.right] * 4 + [self.grant] * 3 + [self.call] * 5 + [self.stray, self.stray, self.user, self.loose, self.idle, self.mention, self.across_api])()

    def pick(self):
        return self.rng.choice(self.queues + self.topics) if self.queues + self.topics else None

    def channel(self, kind, name, account=A):
        service = "sqs" if kind == QUEUE else "sns"
        arn = f"arn:aws:{service}:{R}:{account}:{name}"
        url = f"https://sqs.{R}.amazonaws.com/{account}/{name}" if kind == QUEUE else arn
        self.add(kind, name.replace(".", "_"), name=name, id=url, arn=arn, region=R, policy="", fifo_queue=name.endswith(".fifo"),
                 **({"url": url, "redrive_policy": None, "redrive_allow_policy": None} if kind == QUEUE else {}))
        (self.queues if kind == QUEUE else self.topics).append(arn)
        if self.rng.random() < 0.05:
            self.policy(arn)

    def statement(self, effect="Allow", f=None):
        rng, st = self.rng, {}
        r = rng.random()
        if self.queues and r < 0.05:
            return super().statement(effect)
        api = rng.choice(self.apis) if self.apis else None
        run = f"arn:aws:execute-api:{R}:{api['account'] if api else A}:{api['id'] if api else 'a1'}"
        of = "restapis" if api and api["kind"] == "REST" else "apis"
        on = f"arn:aws:apigateway:{R}::/{of}/{api['id'] if api else 'a1'}"
        if r < 0.55:
            st["Action"] = rng.choice(["execute-api:Invoke"] * 5 + ["execute-api:*", "execute-api:Inv*", "execute-api:invoke", "execute-api:ManageConnections",
                                                                   "execute-api:InvalidateCache", ["execute-api:Invoke", "logs:PutLogEvents"], "*"])
            st["Resource"] = rng.choice([f"{run}/*"] * 4 + ["*", f"{run}/prod/GET/orders", f"{run}/*/*/*", f"arn:aws:execute-api:{R}:{A}:*", f"arn:aws:execute-api:*:*:*",
                                                           "arn:aws:execute-api:*:*:*/prod/*", f"arn:aws:execute-api:{R}:{A}:other/*", f"arn:aws:execute-api:{R2}:{A}:*",
                                                           f"{run[:-1]}?/*", f"{run[:-1]}*", f"{run}*", [f"arn:aws:execute-api:{R}:{A}:other/*", f"{run}/*"],
                                                           f"arn:aws:execute-api:{R}:{A}:*/*/GET/*"])
        elif r < 0.9:
            st["Action"] = rng.choice(MANAGE + MANAGE + ["apigateway:UpdateRestApiPolicy", "apigateway:*", "apigateway:P*", "apigateway:GET", "apigateway:DELETE", "apigateway:patch",
                                                         MANAGE, "apigateway:Update*"])
            st["Resource"] = rng.choice([on, f"{on}/*", f"{on}/*", "*", "arn:aws:apigateway:*::/*", f"arn:aws:apigateway:{R}::/{of}/*", f"arn:aws:apigateway:{R}::/{of}/other/*",
                                         f"arn:aws:apigateway:{R}::/{of}", f"{on}/routes/*", f"{on}/stages/prod", f"arn:aws:apigateway:{R2}::/*", f"{on}*",
                                         f"arn:aws:apigateway:{R}::/*/{on.split('/')[-1]}/*", [f"{on}/authorizers", f"{on}/integrations/*"], f"arn:aws:apigateway:{R}::/vpclinks/*"])
        else:
            st["NotAction"] = rng.choice(["s3:*", ["execute-api:*"], ["execute-api:Invoke", "apigateway:*"], ["apigateway:P*", "lambda:*", "sqs:*", "sns:*"], ["iam:*", "lambda:*", "sqs:*", "sns:*"]])
            st["Resource"] = rng.choice(["*", f"{run}/*", f"{on}/*"])
        if st.get("Action", "*") != "*" and rng.random() < 0.06:  # with every action it would speak of functions, which is for callers.py
            st["NotResource"] = rng.choice([st.pop("Resource"), f"arn:aws:s3:::*", f"{run}/*", f"{run}/prod/*"])
        if rng.random() < 0.12:
            st["Condition"] = rng.choice([{"Bool": {"aws:MultiFactorAuthPresent": "true"}}, {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}])
        return {"Effect": effect, **st}

    def document(self, f=None):
        rng = self.rng
        if rng.random() < 0.03:
            return rng.choice([None, "{oops"])
        sts = [self.statement() for _ in range(rng.choice([1, 1, 1, 2]))]
        if rng.random() < 0.25:
            deny = {**{k: v for k, v in sts[0].items() if k != "Condition"}, "Effect": "Deny"}
            if rng.random() < 0.5 and "Resource" in deny:
                deny["Resource"] = rng.choice(["*", "arn:aws:execute-api:*:*:*", as_list(deny["Resource"])[0] + "x"])
            sts.append(deny if rng.random() < 0.8 else self.statement("Deny"))
        return doc(*sts)

    def mapping(self, queue=None):
        if self.queues:
            super().mapping(queue)

    def subscribe(self, topic=None):
        if self.queues:
            return super().subscribe(topic)
        self.subscription(self.next(), topic or self.rng.choice(self.topics), "lambda", self.target())
        self.out[-1]["values"]["redrive_policy"] = None

    def grant(self):
        """A right of a machine or a function on an API."""
        self.right(self.rng.choice(["app", "run", "app"]))

    # ---- parts of a network
    def balancer_of(self, arn):
        rng, name = self.rng, arn.split("/")[2]
        if self.has("aws_lb", name):
            return
        app = arn == LB
        self.add("aws_lb", name, id=arn, arn=arn, name=name, load_balancer_type="application" if app else "network", internal=True, region=R, subnets=["subnet-1"],
                 security_groups=[rng.choice(["sg-from", "sg-from", "sg-inside", "sg-shut"])] if app or rng.random() < 0.5 else [])
        group = f"arn:aws:elasticloadbalancing:{R}:{A}:targetgroup/{name}/1"
        self.add("aws_lb_target_group", name, id=group, arn=group, name=name, target_type="lambda" if app else "ip", region=R,
                 vpc_id=None if app else callers.VPC, port=None if app else 443, protocol=None if app else "TCP")
        if app and rng.random() < 0.85:
            f = rng.choice([f for f in self.functions if f":{A}:" in f and f":{R}:" in f])
            self.add("aws_lb_target_group_attachment", name, id="att-" + name, target_group_arn=group, region=R, port=None, availability_zone=None, target_id=f)
        if rng.random() < 0.9:
            self.add("aws_lb_listener", name, id=listener_of(arn), arn=listener_of(arn), load_balancer_arn=arn, port=443, protocol="HTTPS" if app else "TCP", region=R,
                     default_action=[{"type": "forward", "target_group_arn": group, "forward": []}])

    def link(self):
        rng = self.rng
        if rng.random() < 0.65 and not self.has("aws_apigatewayv2_vpc_link", "link"):
            self.add("aws_apigatewayv2_vpc_link", "link", id="vl2", arn=f"arn:aws:apigateway:{R}::/vpclinks/vl2", name="link", region=R, subnet_ids=["subnet-1"],
                     security_group_ids=[rng.choice(["sg-link", "sg-link", "sg-link", "sg-shut"])])
            if rng.random() < 0.05:
                self.as_data()
        if rng.random() < 0.5 and not self.has("aws_api_gateway_vpc_link", "wire"):
            self.add("aws_api_gateway_vpc_link", "wire", id="vl1", arn=f"arn:aws:apigateway:{R}::/vpclinks/vl1", name="wire", region=R,
                     target_arns=rng.choice([[NLB], [NLB], [NLB], None, [NLB.replace("wire", "gone")]]))
            if rng.random() < 0.05:
                self.as_data()

    def as_data(self):
        r = self.out[-1]
        r["mode"], r["address"] = "data", "data." + r["address"]

    def has_lb(self):
        return self.has("aws_lb", "inner") or self.has("aws_lb", "wire")

    # ---- APIs
    def api(self, late=False):
        rng = self.rng
        kind = "HTTP" if self.strict and rng.random() < 0.8 else rng.choice(["REST", "REST", "HTTP", "HTTP", "HTTP", "WEBSOCKET"])
        if any(a["kind"] == kind for a in self.apis):
            kind = next((k for k in IDS if not any(a["kind"] == k for a in self.apis)), kind)
        of = B if self.two and rng.random() < 0.2 else A
        region = R2 if rng.random() < 0.05 else R
        i = (LATE if late else IDS)[kind]
        name = f"{kind.lower()}{'_late' if late else ''}"
        if self.has(V1 if kind == "REST" else V2, name):
            return None
        api = dict(kind=kind, id=i, account=of, region=region, integrations=[], late=late)
        common = dict(id=i, name=name, region=region, execution_arn=f"arn:aws:execute-api:{region}:{of}:{i}", description=None)
        data = not late and rng.random() < 0.04
        if kind == "REST":
            self.add(V1, name, arn=f"arn:aws:apigateway:{region}::/restapis/{i}", root_resource_id="root", body=None, policy=rng.choice(["", "", None]), put_rest_api_mode=None,
                     endpoint_configuration=[{"types": [rng.choice(["REGIONAL", "REGIONAL", "EDGE", "PRIVATE"])], "vpc_endpoint_ids": []}] if rng.random() < 0.9 else [], **common)
        else:
            self.add(V2, name, arn=f"arn:aws:apigateway:{region}::/apis/{i}", protocol_type=kind, api_endpoint=f"https://{i}.execute-api.{region}.amazonaws.com", body=None,
                     target=None, route_key=None, credentials_arn=None, **common)
        if data:
            for k in ("body", "target", "route_key"):
                self.out[-1]["values"].pop(k, None)
            self.as_data()
        else:
            api["values"] = self.out[-1]["values"]
        self.apis.append(api)
        if late:
            return api
        if kind == "REST" and not data and rng.random() < 0.3:
            self.api_policy(api)
        if kind != "WEBSOCKET" and not data and rng.random() < 0.3:
            self.body(api)
        if kind == "HTTP" and not data and rng.random() < 0.12:
            api["values"].update(target=rng.choice([self.target(), self.target(), self.target(), "https://example.com/", self.functions[0].rsplit(":", 1)[0] + ":gone"]), route_key="$default")
        for _ in range(rng.choice([0, 1, 1, 1, 2, 2, 3])):
            self.integration(api)
        if kind == "WEBSOCKET" and rng.random() < 0.75:
            self.route(api, connect=True)
        if rng.random() < 0.3:
            self.authorizer(api)
        if kind != "REST":
            for _ in range(rng.choice([1, 1, 2]) if self.strict else rng.choice([0, 1, 1, 1, 2])):
                self.stage(api, *([True] if self.strict and rng.random() < 0.95 else []))
        else:
            self.add("aws_api_gateway_stage", f"g{self.next()}", id="ags", rest_api_id=i, stage_name="prod", deployment_id="d1", region=region)
        return api

    def ref(self, api):
        """The id of an API: sometimes null, or of one that is not there."""
        r = self.rng.random()
        if self.strict and r > 0.01:
            return api["id"]
        return None if r < 0.02 else "gone99" if r < 0.05 else LATE[api["kind"]] if r < 0.07 else api["id"]

    def lambda_uri(self, f, bare=False):
        """(the URI of a function in one of its forms, the name of the form)"""
        rng, base, name = self.rng, f.rsplit(":", 1)[0], f.rsplit(":", 1)[1]
        form = rng.choice(["arn"] * 5 + ["alias", "version", "name by a stage variable", "name by a stage variable", "alias by a stage variable", "part by a stage variable",
                                        "all by a stage variable", "percent", "streaming", "another function", "path by a stage variable"])
        on = {"alias": f + ":prod", "version": f + ":3", "name by a stage variable": base + ":${stageVariables.fn}", "alias by a stage variable": f + ":${stageVariables.of}",
              "part by a stage variable": f"{base}:{name[:3]}${{stageVariables.x}}", "percent": quote(f, safe=""), "another function": base + ":gone"}.get(form, f)
        self.forms[f"URI: {form}"] += 1
        if form == "all by a stage variable":
            return "${stageVariables.uri}"
        if bare and form not in ("streaming", "path by a stage variable", "percent") and rng.random() < 0.4:
            self.forms["URI: the ARN of the function alone"] += 1
            return on
        region = f.split(":")[3]
        if form == "path by a stage variable":
            return f"arn:aws:apigateway:{region}:lambda:${{stageVariables.path}}"
        return f"arn:aws:apigateway:{region}:lambda:path/{'2021-11-15' if form == 'streaming' else '2015-03-31'}/functions/{on}/{'response-streaming-' if form == 'streaming' else ''}invocations"

    def store_uri(self):
        """(uri, parameters, templates) of an integration with Amazon SQS or Amazon SNS as a REST or a WebSocket API has it."""
        rng, on = self.rng, self.pick()
        queue = on is None or ":sqs:" in on
        on = on or f"arn:aws:sqs:{R}:{A}:gone"
        account, name = on.split(":")[4:]
        url = f"https://sqs.{R}.amazonaws.com/{account}/{name}" if queue else on
        head = f"arn:aws:apigateway:{R}:{'sqs' if queue else 'sns'}:"
        form = rng.choice((["path", "path", "path", "path percent", "path by a stage variable", "path by the client", "another action", "batch"] if queue else ["another action", "batch"])
                          + ["parameter", "parameter", "parameter percent", "template", "template", "template percent", "two templates", "two templates, one silent", "nothing",
                             "parameter by the client", "service by a stage variable", "outside", "old host"])
        self.forms[f"{'queue' if queue else 'topic'}: {form}"] += 1
        key, verb = ("QueueUrl", "SendMessage") if queue else ("TopicArn", "Publish")
        at = lambda text: {f"integration.request.querystring.{key}": text}
        say = lambda text: f"Action={verb}&{key}={text}&Message$input.body"
        action = head + rng.choice([f"action/{verb}", "path//"])
        types = ["application/json", "application/xml"]
        if form == "old host":
            url = f"https://{R}.queue.amazonaws.com/{account}/{name}" if queue else on
        return {"path": (f"{head}path/{account}/{name}", None, {types[0]: "Action=SendMessage&MessageBody=$input.body"}),
                "path percent": (f"{head}path/{account}/{quote(name[:-1])}%{ord(name[-1]):02x}", None, None),
                "path by a stage variable": (f"{head}path/{account}/${{stageVariables.queue}}", None, None),
                "path by the client": (f"{head}path/{account}/{{queue}}", {"integration.request.path.queue": "method.request.path.queue"}, None),
                "another action": (f"{head}action/{'ReceiveMessage' if queue else 'ListTopics'}", at(f"'{url}'"), None),
                "batch": (f"{head}action/{verb}Batch", at(f"'{url}'"), None),
                "parameter": (action, at(f"'{url}'"), None), "parameter percent": (action, at(f"'{quote(url, safe='')}'"), None),
                "old host": (action, at(f"'{url}'"), None),
                "parameter by the client": (action, at("method.request.querystring.to"), None),
                "template": (action, None, {types[0]: say(url)}), "template percent": (action, None, {types[0]: say(quote(url, safe=""))}),
                "two templates": (action, None, {types[0]: say(url), types[1]: say(url)}),
                "two templates, one silent": (action, None, {types[0]: say(url), types[1]: say("$input.params('to')")}),
                "nothing": (action, None, None), "service by a stage variable": (f"arn:aws:apigateway:{R}:${{stageVariables.all}}", None, None),
                "outside": (action, at(f"'{url[:-1]}zz'"), None)}[form]

    def of_kind(self, api):
        """An integration of an API, by the names of a document: type, uri, subtype, parameters, templates, connection, link, target."""
        rng, kind = self.rng, api["kind"]
        it = dict(type="AWS_PROXY", uri=None, subtype=None, params=None, templates=None, connection="INTERNET", link=None, target=None)
        r = rng.random()
        if self.has_lb() and r < 0.3 and kind != "WEBSOCKET" or self.networked and r < 0.03:
            self.forms["integration: a VPC link"] += 1
            lb = rng.choice([a for a, n in ((LB, "inner"), (NLB, "wire")) if self.has("aws_lb", n)] or [LB])
            it.update(type="HTTP_PROXY", connection="VPC_LINK")
            if kind == "REST":
                it.update(link=rng.choice(["vl1", "vl1", "vl2", "vl2", "gone", "${stageVariables.link}", None]), uri="http://inner.example.com/")
                it["target"] = rng.choice([lb, lb, lb, None]) if it["link"] != "vl1" else None
            else:
                it.update(link=rng.choice(["vl2"] * 5 + ["gone", None]), uri=rng.choice([listener_of(lb)] * 6 + [listener_of(lb) + "0", None, f"arn:aws:servicediscovery:{R}:{A}:service/srv-1"]))
                if rng.random() < 0.08:
                    self.forms["integration: a listener without a word of a link"] += 1
                    it.update(link=None, connection=rng.choice(["INTERNET", None]))
            return it
        if r < 0.4 and kind != "HTTP" and self.pick() or 0.3 < r < 0.33 and kind != "HTTP":
            it["uri"], it["params"], it["templates"] = self.store_uri()
            it["type"] = "AWS"
        elif r < 0.45 and kind == "HTTP":
            queue = rng.choice(self.queues or [f"arn:aws:sqs:{R}:{A}:gone"])
            account, name = queue.split(":")[4:]
            url = f"https://sqs.{R}.amazonaws.com/{account}/{name}"
            it["subtype"] = rng.choice(["SQS-SendMessage"] * 5 + ["SQS-PurgeQueue", "EventBridge-PutEvents", "StepFunctions-StartExecution"])
            it["params"] = rng.choice([{"QueueUrl": url, "MessageBody": "$request.body"}] * 3 + [
                {"QueueUrl": "$request.header.to", "MessageBody": "$request.body"}, {"QueueUrl": "$stageVariables.queue", "MessageBody": "x"},
                {"QueueUrl": "https://sqs." + R + ".amazonaws.com/" + account + "/${stageVariables.queue}"}, None, {"MessageBody": "x"}])
            if not it["subtype"].startswith("SQS"):
                it["params"] = {"Detail": "$request.body"}
        elif r < 0.86:
            f = rng.choice(self.functions)
            it["uri"] = self.lambda_uri(f, bare=kind == "HTTP")
            it["type"] = rng.choice(["AWS_PROXY"] * 4 + ["AWS"]) if kind != "HTTP" else "AWS_PROXY"
        elif r < 0.9:
            self.forms["integration: null URI"] += 1
            it["type"] = rng.choice(["AWS_PROXY", "AWS_PROXY", "AWS", None]) if kind != "HTTP" else rng.choice(["AWS_PROXY", "AWS_PROXY", None])
        elif r < 0.95:
            it.update(type="HTTP_PROXY", uri=rng.choice(["https://example.com/", "https://${stageVariables.host}/"]))
        elif r < 0.97 and kind != "HTTP":
            it.update(type="MOCK")
        else:
            it.update(type="AWS", uri=f"arn:aws:apigateway:{R}:dynamodb:action/PutItem") if kind != "HTTP" else it.update(type="HTTP_PROXY", uri="https://example.org/")
        return it

    AUTHORIZATIONS = {"REST": ["NONE", "NONE", "AWS_IAM", "AWS_IAM", "AWS_IAM", "CUSTOM", "COGNITO_USER_POOLS", None, "", "OTHER"],
                      "HTTP": ["NONE", "NONE", "AWS_IAM", "AWS_IAM", "AWS_IAM", "AWS_IAM", "AWS_IAM", "JWT", "CUSTOM", None, "", "OTHER"],
                      "WEBSOCKET": ["NONE", "AWS_IAM", "AWS_IAM", "CUSTOM", None, "OTHER"]}

    def integration(self, api, routed=True, name=None, at=None):
        rng, n, it, rest = self.rng, self.next(), self.of_kind(api), api["kind"] == "REST"
        i, of = name or f"i{n}", self.ref(api)
        if rest:
            where = at or (f"r{n}", rng.choice(["GET", "POST", "ANY"]))
            self.add("aws_api_gateway_integration", f"i{n}", id=f"agi-{n}", rest_api_id=of, resource_id=where[0], http_method=where[1], type=it["type"], uri=it["uri"], region=api["region"],
                     request_parameters=it["params"], request_templates=it["templates"], connection_type=it["connection"], connection_id=it["link"], integration_target=it["target"],
                     credentials=rng.choice([None, None, None, f"arn:aws:iam::{A}:role/idle"]), integration_http_method="POST", passthrough_behavior="WHEN_NO_MATCH")
            api["integrations"].append(where)
            to = where
            if at is None and rng.random() < 0.8:
                path = rng.choice([f"/{n}", f"/{n}", f"/{n}/{{id}}", f"/{n}/{{proxy+}}"])
                self.add("aws_api_gateway_resource", f"r{n}", id=where[0], rest_api_id=api["id"], parent_id="root", path=path, path_part=path.rsplit("/", 1)[1], region=api["region"])
        else:
            self.add("aws_apigatewayv2_integration", f"i{n}", id=i, api_id=of, integration_type=it["type"], integration_uri=it["uri"], integration_subtype=it["subtype"], region=api["region"],
                     request_parameters=it["params"], request_templates=it["templates"], connection_type=it["connection"], connection_id=it["link"], credentials_arn=None, description=None,
                     payload_format_version="2.0")
            api["integrations"].append(i)
            to = i
        for _ in range((rng.choice([1, 1, 1, 2]) if self.strict else rng.choice([0, 1, 1, 1, 1, 1, 2])) if routed else 0):
            self.route(api, to)

    def route(self, api, to=None, connect=False, word=()):
        rng, n = self.rng, self.next()
        word = "AWS_IAM" if self.strict and rng.random() < 0.75 else rng.choice(self.AUTHORIZATIONS[api["kind"]]) if word == () else word
        r, of = rng.random(), self.ref(api)
        authorizer = rng.choice(["au1", "au1", "au9"]) if word in ("CUSTOM", "JWT", "COGNITO_USER_POOLS") else None
        if api["kind"] == "REST":
            to = to or rng.choice(api["integrations"] or [("late", "GET")])
            where, method = (None, to[1]) if r < 0.03 else (to[0], None) if r < 0.05 else ("late", "GET") if r < 0.1 else to
            if any(x["type"] == "aws_api_gateway_method" and (x["values"]["rest_api_id"], x["values"]["resource_id"], x["values"]["http_method"]) == (of, where, method) for x in self.out):
                return  # AWS has one method for each
            self.add("aws_api_gateway_method", f"t{n}", id=f"agm-{n}", rest_api_id=of, resource_id=where, http_method=method, authorization=word, authorizer_id=authorizer,
                     api_key_required=rng.random() < 0.2, region=api["region"])
            return
        to = to or rng.choice(api["integrations"] or ["ilate"])
        target = None if r < 0.04 or connect and r < 0.6 else "integrations/ilate" if r < 0.08 else f"integrations/{to}"
        key = "$connect" if connect else rng.choice(["$default", "sendmessage"]) if api["kind"] == "WEBSOCKET" else rng.choice([f"GET /{n}", f"GET /{n}", f"ANY /{n}", f"GET /{n}/{{id}}", f"ANY /{n}/{{proxy+}}", "$default"])
        if connect and any(x["type"] == "aws_apigatewayv2_route" and x["values"]["route_key"] == key and x["values"]["api_id"] == of for x in self.out):
            return
        self.add("aws_apigatewayv2_route", f"t{n}", id=f"t{n}", api_id=of, route_key=key, authorization_type=word, target=target, authorizer_id=authorizer, api_key_required=False, region=api["region"])

    def authorizer(self, api):
        rng, n = self.rng, self.next()
        uri = self.lambda_uri(rng.choice(self.functions)) if rng.random() < 0.92 else None
        if api["kind"] == "REST":
            word = rng.choice(["TOKEN", "TOKEN", "REQUEST", "COGNITO_USER_POOLS", None])
            self.add("aws_api_gateway_authorizer", f"z{n}", id="au1", rest_api_id=self.ref(api), name="z", type=word, authorizer_uri=None if word == "COGNITO_USER_POOLS" else uri, region=api["region"])
        else:
            word = rng.choice(["REQUEST", "REQUEST", "JWT"])
            self.add("aws_apigatewayv2_authorizer", f"z{n}", id="au1", api_id=self.ref(api), name="z", authorizer_type=word, authorizer_uri=None if word == "JWT" else uri, region=api["region"])
        self.forms[f"authorizer: {word}"] += 1

    def stage(self, api, auto=()):
        rng, n = self.rng, self.next()
        self.add("aws_apigatewayv2_stage", f"g{n}", id=f"g{n}", api_id=self.ref(api), name=f"s{n}", region=api["region"], stage_variables={},
                 auto_deploy=rng.choice([True] * 7 + [False, None]) if auto == () else auto, deployment_id=None)

    # ---- documents
    def body(self, api):
        """In the API, or for a REST API in a resource of its own."""
        rng, n = self.rng, self.next()
        text = self.openapi(api)
        if api["kind"] == "REST" and rng.random() < 0.4:
            self.forms["document: rest_api_put"] += 1
            self.add("aws_api_gateway_rest_api_put", f"b{n}", rest_api_id=self.ref(api), body=text, region=api["region"], fail_on_warnings=False)
        else:
            api["values"]["body"] = text

    def openapi(self, api):
        rng = self.rng
        if rng.random() < 0.08:
            self.forms["document: YAML"] += 1
            return "openapi: 3.0.1\npaths:\n  /x:\n    get:\n      x-amazon-apigateway-integration:\n        uri: " + str(rng.choice(self.functions)) + "\n"
        three = api["kind"] == "HTTP" or rng.random() < 0.6
        uri = lambda: self.lambda_uri(rng.choice(self.functions))
        schemes = {"key": {"type": "apiKey", "name": "x-api-key", "in": "header"},
                   "iam": {"type": "apiKey", "name": "Authorization", "in": "header", "x-amazon-apigateway-authtype": "awsSigv4"},
                   "fn": {"type": "apiKey", "name": "Authorization", "in": "header", "x-amazon-apigateway-authtype": "custom",
                          "x-amazon-apigateway-authorizer": {"type": rng.choice(["request", "token"]), "authorizerUri": uri()}},
                   "pool": {"type": "oauth2", "x-amazon-apigateway-authorizer": {"type": "jwt", "jwtConfiguration": {"issuer": "https://example.com"}}},
                   "both": {"type": "apiKey", "name": "Authorization", "in": "header", "x-amazon-apigateway-authtype": "awsSigv4",
                            "x-amazon-apigateway-authorizer": {"type": "request", "authorizerUri": uri()}},
                   "plain": {"type": "http", "scheme": "bearer"}}
        kept = {k: v for k, v in schemes.items() if rng.random() < (0.9 if k in ("key", "iam") else 0.35)}
        paths, shared = {}, {}
        for i in range(rng.choice([1, 1, 2, 3])):
            it = self.of_kind(api)
            names = dict(type="type", uri="uri", subtype="integrationSubtype", params="requestParameters", templates="requestTemplates", connection="connectionType",
                         link="connectionId", target="integrationTarget")
            integration = {names[k]: v for k, v in it.items() if v is not None}
            if rng.random() < 0.5 and "type" in integration:
                integration["type"] = integration["type"].lower()
            if rng.random() < 0.12 and "uri" in integration:
                self.forms["document: ${AWS::Region}"] += 1
                integration["uri"] = integration["uri"].replace(f":{R}:", ":${AWS::Region}:").replace(f":{A}:", ":${AWS::AccountId}:")
                if rng.random() < 0.3:
                    integration["uri"] = integration["uri"].replace("arn:aws:", "arn:${AWS::Partition}:")
            op = {"responses": {}, "x-amazon-apigateway-integration": integration}
            if three and rng.random() < 0.1:
                self.forms["document: $ref"] += 1
                shared[f"i{i}"] = integration
                op["x-amazon-apigateway-integration"] = {"$ref": f"#/components/x-amazon-apigateway-integrations/i{i}"}
                if rng.random() < 0.1:
                    shared.pop(f"i{i}")
            elif rng.random() < 0.04:
                op.pop("x-amazon-apigateway-integration")
            r, some = rng.random(), list(kept) or ["key"]
            if r < 0.8:
                iam = "iam" if "iam" in kept else rng.choice(some)
                op["security"] = rng.choice([[{iam: []}]] * 5 + [[{rng.choice(some): []}]] * 4 + [[], [{}], [{iam: []}, {}], [{iam: [], "key": []}], [{iam: []}, {rng.choice(some): []}],
                                                                                              [{rng.choice(some): [], rng.choice(some): []}], [{"missing": []}]])
            if rng.random() < 0.05:
                op["x-amazon-apigateway-auth"] = {"type": rng.choice(["NONE", "none", "AWS_IAM"])}
            if rng.random() < 0.05:
                op["description"] = "calls " + rng.choice(self.functions)
            paths[f"/x{i}"] = {rng.choice(["get", "post", "x-amazon-apigateway-any-method"]): op, **({"parameters": []} if rng.random() < 0.2 else {})}
        if rng.random() < 0.03:
            paths["/ref"] = {"$ref": "#/elsewhere"}
        out = {"info": {"title": "t", "version": "1"}, "paths": paths}
        if rng.random() < 0.2:
            self.forms["document: security of the whole"] += 1
            out["security"] = [{rng.choice(list(kept) or ["key"]): []}]
        if three:
            out.update(openapi="3.0.1", components={"securitySchemes": kept, **({"x-amazon-apigateway-integrations": shared} if shared else {})})
        else:
            out.update(swagger="2.0", securityDefinitions=kept)
        if api["kind"] == "REST" and rng.random() < 0.1:
            out["x-amazon-apigateway-policy"] = json.loads(doc(self.api_allow(api)))
        return json.dumps(out)

    # ---- who
    def api_allow(self, api):
        rng, run = self.rng, f"arn:aws:execute-api:{R}:{api['account']}:{api['id']}"
        p = rng.choice(["*", {"AWS": "*"}] + [{"AWS": self.principal()} for _ in range(6)] + [{"Service": "events.amazonaws.com"}, {"Federated": "cognito-identity.amazonaws.com"}])
        st = {"Effect": "Allow", "Principal": p, "Action": rng.choice(["execute-api:Invoke"] * 5 + ["execute-api:*", "execute-api:ManageConnections"]),
              "Resource": rng.choice([f"{run}/*", "execute-api:/*", "execute-api:/prod/GET/*", "*", f"{run}/prod/GET/orders", f"arn:aws:execute-api:{R}:{A}:other/*"])}
        if rng.random() < 0.35:
            st["Condition"] = rng.choice([{"StringEquals": {"aws:SourceVpce": "vpce-1"}}, {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}, {"StringEquals": {"aws:SourceAccount": A}},
                                          {"ArnLike": {"aws:SourceArn": f"arn:aws:events:{R}:{A}:rule/tick"}}])
        return st

    def api_policy(self, api):
        rng, n = self.rng, self.next()
        sts = [self.api_allow(api) for _ in range(rng.choice([1, 1, 2]))]
        if rng.random() < 0.3:
            sts.append({"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*", "Condition": {"NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"}}})
        text = doc(*sts) if rng.random() < 0.94 else "{oops"
        own = next((r for r in self.out if r["type"] == "aws_api_gateway_rest_api_policy" and r["values"]["rest_api_id"] == api["id"]), None)
        if own:
            return
        if rng.random() < 0.5:
            self.add("aws_api_gateway_rest_api_policy", f"o{n}", id=api["id"], rest_api_id=api["id"], policy=text, region=api["region"])
        elif api.get("values"):
            api["values"]["policy"] = text

    def across_api(self):
        """A role of the other account with a right on an API."""
        if self.two:
            self.right("runb")

    def call(self):
        """A permission of a function for Amazon API Gateway."""
        rng, n = self.rng, self.next()
        api = rng.choice(self.apis) if self.apis else dict(id="a1", account=A, region=R)
        head, i = f"arn:aws:execute-api:{api['region']}:{api['account']}", api["id"]
        form, arn = rng.choice([("exact", f"{head}:{i}/*")] * 5 + [
            ("exact with a path", f"{head}:{i}/*/GET/orders"), ("exact, bare", f"{head}:{i}"), ("an authorizer", f"{head}:{i}/authorizers/au1"), ("an authorizer", f"{head}:{i}/authorizers/au9"), ("a wildcard for the id", f"{head}:*/*"),
            ("a part of the id", f"{head}:{i[:-1]}*/*"), ("a foreign id", f"{head}:zz9zz9/*"), ("late", f"{head}:{rng.choice(list(LATE.values()))}/*"), ("another Region", f"arn:aws:execute-api:{R2}:{A}:{i}/*"),
            ("any account", f"arn:aws:execute-api:{R}:*:{i}/*"), ("any Region", f"arn:aws:execute-api:*:{A}:{i}/*"), ("another account", f"arn:aws:execute-api:{R}:{X}:{i}/*"), ("none", None)])
        if form == "exact" and rng.random() < 0.6:
            keys = [("GET", "/x0"), ("*", "/x1"), ("GET", "/orders"), ("*", "/$default")]
            for r in self.out:
                v = r["values"]
                if r["type"] == "aws_apigatewayv2_route":
                    keys.append(tuple(v["route_key"].split(" ")) if " " in v["route_key"] else (None, v["route_key"]))
                elif r["type"] == "aws_api_gateway_resource":
                    keys += [("GET", v["path"]), ("POST", v["path"])]
            method, path = rng.choice(keys)
            path = re.sub(r"\{\w+\+?\}", rng.choice(["*", "7", "7/8"]), path.lstrip("/"))
            if method is None or path == "$default":
                form, by = "exact, of a route by its word", f"*/{path}"
            else:
                form, by = "exact, of a route", f"{rng.choice(['*', '*', 'prod', 'pr?d'])}/{rng.choice([method, method, '*', 'POST', 'G*'])}/{path}"
            arn = f"{head}:{i}/{by}"
        self.forms[f"permission: {form}"] += 1
        self.add("aws_lambda_permission", f"s{n}", id=f"s{n}", statement_id=f"s{n}", action="lambda:InvokeFunction", principal=rng.choice(["apigateway.amazonaws.com"] * 8 + ["*", "events.amazonaws.com"]),
                 source_arn=arn, source_account=rng.choice([None] * 6 + [A]), function_name=rng.choice(self.functions), qualifier=None, region=None, principal_org_id=None,
                 function_url_auth_type=None, invoked_via_function_url=None, event_source_token=None)

    def stray(self):
        """An integration or an authorizer of an API that is not in the state."""
        rng, kind = self.rng, self.rng.choice(["REST", "HTTP"])
        api = dict(kind=kind, id=rng.choice(["gone99", LATE[kind]]), account=A, region=R, integrations=[])
        self.integration(api) if rng.random() < 0.8 else self.authorizer(api)
        if kind == "HTTP" and rng.random() < 0.5:
            self.stage(api, True)

    def mention(self):
        if self.pick():
            super().mention()

    # ---- one thing more
    def more(self):
        rng, n = self.rng, self.next()
        api = rng.choice(self.apis) if self.apis else self.api()
        rest = api["kind"] == "REST"
        what = rng.choice(["route", "route", "route", "integration", "integration", "integration", "permission", "permission", "right", "right", "API", "API", "API", "statement", "stage", "stage",
                           "authorizer", "part of a link", "put"] + ["part of a link"] * (6 if self.networked else 0))
        if what == "route":
            self.route(api, connect=api["kind"] == "WEBSOCKET" and rng.random() < 0.6)
        elif what == "integration":
            named = rng.random() < 0.5  # that a route names already
            self.integration(api, False, "ilate" if named else None, ("late", "GET") if named else None)
        elif what == "permission":
            self.call()
        elif what == "right":
            roles = [r["values"]["name"] for r in self.out if r["type"] == "aws_iam_role"]
            self.add("aws_iam_role_policy", f"p{n}", id=f"p{n}", name=f"p{n}", role=rng.choice(roles), policy=doc(self.statement()))
        elif what == "API":
            self.api(late=True)
        elif what == "statement":
            of = next((a for a in self.apis if a["kind"] == "REST" and a.get("values")), None)
            if of is None:
                return None
            holder = next((r["values"] for r in self.out if r["type"] == "aws_api_gateway_rest_api_policy" and r["values"]["rest_api_id"] == of["id"]), of["values"])
            if holder["policy"] == "{oops":
                return None
            holder["policy"] = doc(*(json.loads(holder["policy"])["Statement"] if holder["policy"] else []), self.api_allow(of))
        elif what == "stage":
            if rest:
                return None
            self.stage(api)
        elif what == "authorizer":
            self.authorizer(api)
        elif what == "put":
            if not rest or any(r["type"] == "aws_api_gateway_rest_api_put" for r in self.out):
                return None
            self.add("aws_api_gateway_rest_api_put", f"b{n}", rest_api_id=api["id"], body=self.openapi(api), region=api["region"])
        elif self.networked:
            rng.choice([lambda: self.balancer_of(LB), lambda: self.balancer_of(NLB), self.link])()
        else:
            return None
        return what


def excepted(before, added):
    """Which of the exceptions of the memo one thing more is, by the state before. What is of the same kind and does not meet
    the words of the memo has no reason, and is a difference."""
    held = json.dumps([r["values"] for r in before.resources])
    values = lambda kind: [r["values"] for r in before.by[kind]]
    links = [v for kind in ("aws_apigatewayv2_integration", "aws_api_gateway_integration") for v in values(kind) if v["connection_type"] == "VPC_LINK"]
    for text in [v.get("body") for k in (V1, V2, "aws_api_gateway_rest_api_put") for v in values(k)]:
        for i in re.findall(r'"connectionId": "([^"]*)"', text or ""):
            links.append(dict(connection_id=i, integration_uri="in a document"))
    for r in added:
        v, kind = r["values"], r["type"]
        i = v.get("api_id", v.get("rest_api_id"))
        api = next((a for a in before.apis if a.id == i), None)
        by_permission = i is not None and f":{i}/" in json.dumps([x["source_arn"] for x in values("aws_lambda_permission")])
        if kind in (V1, V2):
            return "1: an API that something named" if f'"{v["id"]}"' in held or f":{v['id']}/" in held else None
        if kind == "aws_apigatewayv2_route" and api and api.socket:
            on = any(x["route_key"] == "$connect" and x["api_id"] == i for x in values(kind))
            if v["route_key"] == "$connect":
                return "2: a $connect route with an authorization, for a WebSocket API that had none" if not on and kind_of(v["authorization_type"]) != "open" else None
            if on and kind_of(v["authorization_type"]) == "open":
                return "6: a route of a WebSocket API whose $connect has an authorization"
        if kind in ("aws_apigatewayv2_route", "aws_api_gateway_method"):
            if kind == "aws_apigatewayv2_route":
                bare = v["target"] in {f"integrations/{x['id']}" for x in values("aws_apigatewayv2_integration") if x["api_id"] == i} \
                    and not any(x["target"] == v["target"] and x["api_id"] == i for x in values(kind))
            else:
                key = lambda x: (x["rest_api_id"], x["resource_id"], x["http_method"])
                bare = key(v) in {key(x) for x in values("aws_api_gateway_integration")} and not any(key(x) == key(v) for x in values(kind))
            if bare and kind_of(v.get("authorization_type", v.get("authorization"))) != "open":
                return "3: a route with an authorization, for an integration that had none"
            return "1: a route of an API that something named" if by_permission else None
        if kind.endswith("_integration"):
            named = by_permission or f"integrations/{v.get('id')}" in held or any(
                (x["rest_api_id"], x["resource_id"], x["http_method"]) == (i, v.get("resource_id"), v.get("http_method")) for x in values("aws_api_gateway_method"))
            return "1: an integration that something named, or of an API that something named" if named else None
        if kind == "aws_apigatewayv2_stage":
            return "4: a stage with auto_deploy, for an HTTP API without a stage" if v["auto_deploy"] is True and api and api.http and not before.of_api(kind, api, "api_id") else None
        if kind.endswith("_vpc_link") and links:
            return "5: a VPC link that a null named" if any(x["connection_id"] is None for x in links) else "5: a VPC link that an integration named by its id" \
                if any(x["connection_id"] == v["id"] for x in links) else None
        if kind.startswith("aws_lb") and links:
            null = any(x.get("integration_uri", x.get("integration_target")) is None for x in links) or any(x["target_arns"] is None for x in values("aws_api_gateway_vpc_link"))
            return "5: a load balancer that a null named" if null else "5: a load balancer that something named by its ARN"
    return None


# ---- one state -------------------------------------------------------------------------------------------
def compare(reading, model):
    out = senders.compare(reading, model)

    def differ(field, on, binary, mine, why=()):
        if binary == mine:
            return
        less, more = (mine - binary, binary - mine) if isinstance(mine, set) else (mine and not binary, binary and not mine)
        shown = lambda x: sorted(x) if isinstance(x, set) else x
        for side, part in (("NARROWER", less), ("wider", more)):
            if part:
                out.append((f"{field}: the binary is {side}", f"{on}: the binary has {shown(binary)}, the state says {shown(mine)}  [{'; '.join(sorted(set(why))[:5])}]"))
    for f in reading.functions:
        mine, have = reading.calls[f.address], model.declared.get(f"{f.address} (calls)", {})
        differ("sendersAll of a function", f.address, have.get("sendersAll") == "true", mine.all, mine.why)
        if not mine.all and have.get("sendersAll") != "true":
            differ("senders of a function", f.address, {model.who(n) for n in model.items(have.get("senders", "[]"))}, mine.senders, mine.why)
            differ("a trace of a function", f.address, have.get("sendersUnread") == "true", mine.unread, mine.why)
    known = set()
    for c in [c for api in reading.apis for c in api.of.values()] + reading.own:
        have = model.declared.get(c.address)
        differ("a channel of an API exists", c.address, have is not None, bool(c.to), c.why)
        known.add(c.address)
        if have is None or not c.to:
            continue
        differ("an API delivers to", c.address, model.readers(c.address), c.to, c.why)
        differ("sendersAll of an API", c.address, have.get("sendersAll") == "true", c.all, c.why)
        if not c.all and have.get("sendersAll") != "true":
            who = {model.who(n) for n in model.items(have.get("senders", "[]"))}
            # Of an API that the state does not hold it gives no partition: an Allow counts in one, and its Deny may be of another.
            # The binary asks both of all partitions together, which is wider, beside a trace that is there anyway.
            differ("senders of an API", c.address, who & c.senders if c in reading.own and c.unread else who, c.senders, c.why)
            differ("sendersUnread of an API", c.address, have.get("sendersUnread") == "true", c.unread, c.why)
    for key, have in model.declared.items():
        if have.get("type") == "api" and key not in known:
            out.append(("a channel of an API exists: the binary is wider", f"{key}: a channel that the state does not say"))
    for a, to in reading.forwards.items():
        have = model.declared.get(a)
        if have is None:
            out.append(("a VPC link is missing", a))
            continue
        differ("a VPC link forwards to", a, {model.who(n) for role in model.items(have.get("forwardsTo", "[]")) for n in model.members[role]}, to)
    return out


def questions(reading, model):
    out = {}
    for f in reading.functions:
        name = model.declared[f.address]["name"]
        for n in (0, 1):
            out[f"resists {f.address} {n}"] = f"resistsCompromise({name}, {n})"
        out[f"resists {f.address} 0 with permissions"] = f"resistsCompromise({name}, 0).withPermissions()"
    for r in reading.by["aws_iam_role"]:
        for api in reading.apis:
            for c in api.of.values():
                if r["address"] in model.sets and c.address in model.declared:
                    out[f"cannot {r['address']} {c.address}"] = f'cannot({model.sets[r["address"]]["name"]}, "write", {model.declared[c.address]["name"]})'
    return out


def ask(binary, path, model, asked, claim):
    # callers.ask takes only the kinds of its own order: resistsCompromise first, then cannot.
    return dict(zip(asked, callers.ask(binary, path, model, list(asked.values()), claim)))


def of_state(binary, path, resources, count=None):
    """(the reading, the model, the verdicts, what is wrong) of one state."""
    count = collections.Counter() if count is None else count
    reading = Reading(resources)
    model = callers.imported(binary, path, resources)
    bad = compare(reading, model)
    asked = questions(reading, model)
    got = ask(binary, path, model, asked, True)
    count["verdicts asked"] += len(got)
    for f in reading.functions:
        mine = reading.verdict(f)
        count[f"one state, by the reading: {mine}"] += 1
        if mine == "met" and any(getattr(w, "what", "") == "api" for w in reading.ways(f)):
            count["one state: met behind an API"] += 1
        ways = [w for w in reading.ways(f) if w.all or w.unread]
        if ways and all(getattr(w, "what", "") == "api" for w in ways):
            count["one state: an API alone decides"] += 1
        for how in ("", " with permissions"):
            says, why = got[f"resists {f.address} 0{how}"]
            count[f"one state{how}: {says}"] += 1
            if says == "met" and mine != "met":
                bad.append((f"FALSE MET{how}", f"resistsCompromise({f.address}, 0){how} is met, and the state says {mine}: {'; '.join(sorted(reading.whys(f))[:4])}"))
            elif says != mine and not how:
                bad.append((f"verdict: {says}, not {mine}", f"resistsCompromise({f.address}, 0) is {says} ({why}), and the state says {mine}: {'; '.join(sorted(reading.whys(f))[:4])}"))
    return reading, model, got, bad


def one(binary, tmp, seed):
    """One seed: (rows, counts, what is wrong)."""
    path, count, bad, forms = os.path.join(tmp, str(seed)), collections.Counter(), [], collections.Counter()
    try:
        draw = Draw(seed)
        base = copy.deepcopy(draw.out)
        reading, model, got, bad = of_state(binary, path, base, count)
        forms = reading.forms + collections.Counter({f"drawn: {k}": v for k, v in draw.forms.items()})
        claim = draw.rng.random() < 0.9
        if not claim:
            got = ask(binary, path, model, questions(reading, model), False)
        what = draw.more()
        if what is None or draw.out == base:
            count["more: nothing to add to"] += 1
            return seed, forms, count, bad
        old = {r["address"]: r for r in base}
        added = [r for r in draw.out if old.get(r["address"]) != r]
        more = callers.imported(binary, path + "+", draw.out)
        after = Reading(draw.out)
        then = ask(binary, path + "+", more, questions(after, more), claim)
        count[f"more: one {what}"] += 1
        reason, rose = excepted(reading, added), set()
        shown = json.dumps([{r["address"]: r["values"]} for r in added])[:900]
        for f in reading.functions:
            g = next(g for g in after.functions if g.address == f.address)
            was, now = reading.verdict(f), after.verdict(g)
            if reading.whys(f) - after.whys(g):
                rose.add(f.address)
            if RANK[now] > RANK[was]:
                if reason:
                    count[f"excepted, in the reading: {reason}"] += 1
                else:
                    bad.append(("the memo moves toward met", f"{f.address}: {was} became {now} with one {what}: {shown}"))
        for q, (was, _) in got.items():
            if q not in then:
                count["more: the channel is gone"] += 1
                if reason:
                    count[f"excepted, with its channel: {reason}"] += 1
                    continue
                bad.append(("a channel is gone with one thing more", f"{q}: {shown}"))
                continue
            now, _ = then[q]
            count["more: asked"] += 1
            count[f"more: {was} before"] += 1
            if RANK[now] <= RANK[was]:
                count["more: away from met" if RANK[now] < RANK[was] else "more: the same"] += 1
            elif reason and q.startswith("resists") and (q.split()[1] in rose or q.split()[2] == "1" and rose):  # by another function, taken over
                count[f"excepted: {reason}"] += 1
            else:
                bad.append(("toward met", f"{q}: {was} became {now} with one {what} ({reason}): {shown}"))
    except Exception as e:  # one state that breaks the reading or the binary does not end the run
        import traceback
        bad.append(("error", f"{type(e).__name__}: {e} at {traceback.extract_tb(e.__traceback__)[-1].lineno}"))
    return seed, forms, count, bad


def shrink(binary, tmp, seed):
    """The least state of a seed that shows each kind of its differences."""
    base = Draw(seed).out
    kinds = lambda resources: {k for k, _ in of_state(binary, os.path.join(tmp, f"{seed}-try"), resources)[3]}

    def shows(resources, kind):
        try:
            return kind in kinds(resources)
        except Exception:
            return False
    for kind in sorted(kinds(base)):
        left, again = copy.deepcopy(base), True
        while again:
            again = False
            for r in list(left):
                less = [x for x in left if x is not r]
                if shows(less, kind):
                    left, again = less, True
        for r in left:  # and the parts of a document
            for keys in (("security",), ("paths",), ("securityDefinitions",), ("components", "securitySchemes"), ("components", "x-amazon-apigateway-integrations"), ("info",)):
                try:
                    names = list(json.loads(r["values"]["body"])[keys[0]] if len(keys) == 1 else json.loads(r["values"]["body"])[keys[0]][keys[1]])
                except (KeyError, TypeError, ValueError):
                    continue
                for name in names:
                    text = r["values"]["body"]
                    document = json.loads(text)
                    at = document
                    for k in keys:
                        at = at[k]
                    at.remove(name) if isinstance(at, list) else at.pop(name)
                    r["values"]["body"] = json.dumps(document)
                    if not shows(left, kind):
                        r["values"]["body"] = text
        path = os.path.join(tmp, f"{seed}-{re.sub(r'[^A-Za-z]+', '-', kind)}")
        for k, text in of_state(binary, path, left)[3]:
            if k == kind:
                print(f"{path}.json\n  {k}: {text}\n  {[r['address'] for r in left]}")


# What the draw has to decide at least once in a long run.
ROWS = """$connect: IAM|$connect: none|$connect: open|$connect: token|API: HTTP|API: REST|API: REST, private|API: WebSocket|HTTP: HTTP|HTTP: a VPC link V2
HTTP: a VPC link V2, and no load balancer named|HTTP: a VPC link that nothing names|HTTP: a VPC link that the state does not hold|HTTP: a function
HTTP: a function that is not in the state|HTTP: a function, its version or alias by a stage variable|HTTP: a function, of a version or an alias
HTTP: a queue by its parameters or templates|HTTP: a queue outside the state|HTTP: a queue that nothing names
HTTP: a queue that one of its texts does not name|HTTP: a stage variable for a function|HTTP: a stage variable for the whole of a URI|HTTP: no URI
HTTP: no URI and no type|HTTP: percent encoding|HTTP: subtype EventBridge-PutEvents|HTTP: subtype SQS-PurgeQueue|HTTP: subtype SQS-SendMessage
HTTP: subtype StepFunctions-StartExecution|REST: HTTP|REST: MOCK|REST: a VPC link V2|REST: a VPC link V2, and no load balancer named
REST: a VPC link of a REST API|REST: a VPC link of a REST API without targets|REST: a VPC link that nothing names
REST: a VPC link that the state does not hold|REST: a function|REST: a function that is not in the state
REST: a function, its version or alias by a stage variable|REST: a function, of a version or an alias|REST: a queue by a path with a hole
REST: a queue by its parameters or templates|REST: a queue by its path|REST: a queue outside the state|REST: a queue that nothing names
REST: a queue that one of its texts does not name|REST: a stage variable for a function|REST: a stage variable for the whole of a URI
REST: a topic by its parameters or templates|REST: a topic outside the state|REST: a topic that nothing names
REST: a topic that one of its texts does not name|REST: an action that sends nothing|REST: another service|REST: no URI|REST: no URI and no type
REST: percent encoding|WebSocket: HTTP|WebSocket: MOCK|WebSocket: a VPC link V2|WebSocket: a VPC link that nothing names
WebSocket: a VPC link that the state does not hold|WebSocket: a function|WebSocket: a function that is not in the state
WebSocket: a function, its version or alias by a stage variable|WebSocket: a function, of a version or an alias
WebSocket: a queue by a path with a hole|WebSocket: a queue by its parameters or templates|WebSocket: a queue by its path
WebSocket: a queue outside the state|WebSocket: a queue that nothing names|WebSocket: a queue that one of its texts does not name
WebSocket: a stage variable for a function|WebSocket: a stage variable for the whole of a URI|WebSocket: a topic by its parameters or templates
WebSocket: a topic outside the state|WebSocket: a topic that nothing names|WebSocket: a topic that one of its texts does not name
WebSocket: an action that sends nothing|WebSocket: another service|WebSocket: no URI|WebSocket: no URI and no type|WebSocket: percent encoding
a method without an integration of the state|a route that may lead to an integration|a route whose integration is not in the state
a trace of a function that ends|a trace of a queue or a topic that ends|an authorizer that is not in the state
an integration to which no route surely leads|authorization: AWS_IAM|authorization: COGNITO_USER_POOLS|authorization: CUSTOM|authorization: JWT
authorization: NONE|authorization: null, empty or another word|authorizer: a function|authorizer: a function that is not in the state
authorizer: a function, its version or alias by a stage variable|authorizer: a function, of a version or an alias
authorizer: a stage variable for a function|authorizer: no URI|authorizer: of a user pool or tokens|authorizer: percent encoding|channel: IAM
channel: open|channel: token|data: aws_api_gateway_rest_api|data: aws_apigatewayv2_api|data: aws_apigatewayv2_vpc_link|document: HTTP|document: MOCK
document: a VPC link V2|document: a VPC link V2, and no load balancer named|document: a VPC link of a REST API
document: a VPC link of a REST API without targets|document: a VPC link that nothing names|document: a VPC link that the state does not hold
document: a function|document: a function that is not in the state|document: a function, its version or alias by a stage variable
document: a function, of a version or an alias|document: a path that is not read|document: a queue by a path with a hole
document: a queue by its parameters or templates|document: a queue by its path|document: a queue outside the state|document: a queue that nothing names
document: a queue that one of its texts does not name|document: a resource policy|document: a stage variable for a function
document: a stage variable for the whole of a URI|document: a text beside its integrations names a function
document: a topic by its parameters or templates|document: a topic outside the state|document: a topic that nothing names
document: a topic that one of its texts does not name|document: a variable of AWS|document: alternatives|document: an action that sends nothing
document: an authorization of its own, NONE|document: an integration that is not read|document: an integration by $ref|document: an operation of kind IAM|document: an operation of kind open
document: an operation of kind token|document: an operation without an integration|document: another service|document: authorizer: a function
document: authorizer: a function that is not in the state|document: authorizer: a function, its version or alias by a stage variable
document: authorizer: a function, of a version or an alias|document: authorizer: a stage variable for a function
document: authorizer: of a user pool or tokens|document: authorizer: percent encoding|document: no URI|document: no URI and no type|document: not read
document: not whole|document: percent encoding|document: subtype EventBridge-PutEvents|document: subtype SQS-PurgeQueue
document: subtype SQS-SendMessage|document: subtype StepFunctions-StartExecution|document: version 2|document: version 3|drawn: URI: alias
drawn: URI: alias by a stage variable|drawn: URI: all by a stage variable|drawn: URI: another function|drawn: URI: arn
drawn: URI: name by a stage variable|drawn: URI: part by a stage variable|drawn: URI: path by a stage variable|drawn: URI: percent
drawn: URI: streaming|drawn: URI: the ARN of the function alone|drawn: URI: version|drawn: authorizer: COGNITO_USER_POOLS|drawn: authorizer: JWT
drawn: authorizer: None|drawn: authorizer: REQUEST|drawn: authorizer: TOKEN|drawn: document: $ref|drawn: document: ${AWS::Region}|drawn: document: YAML
drawn: document: rest_api_put|drawn: document: security of the whole|drawn: integration: a VPC link
drawn: integration: a listener without a word of a link|drawn: integration: null URI|drawn: permission: a foreign id
drawn: permission: a part of the id|drawn: permission: a wildcard for the id|drawn: permission: an authorizer|drawn: permission: another Region
drawn: permission: another account|drawn: permission: any Region|drawn: permission: any account|drawn: permission: exact
drawn: permission: exact with a path|drawn: permission: exact, bare|drawn: permission: late|drawn: permission: none|drawn: queue: another action
drawn: queue: batch|drawn: queue: nothing|drawn: queue: old host|drawn: queue: outside|drawn: queue: parameter|drawn: queue: parameter by the client
drawn: queue: parameter percent|drawn: queue: path|drawn: queue: path by a stage variable|drawn: queue: path by the client|drawn: queue: path percent
drawn: queue: service by a stage variable|drawn: queue: template|drawn: queue: template percent|drawn: queue: two templates
drawn: queue: two templates, one silent|drawn: topic: another action|drawn: topic: batch|drawn: topic: nothing|drawn: topic: old host
drawn: topic: outside|drawn: topic: parameter|drawn: topic: parameter by the client|drawn: topic: parameter percent
drawn: topic: service by a stage variable|drawn: topic: template|drawn: topic: template percent|drawn: topic: two templates
drawn: topic: two templates, one silent|no API named: a authorizer|no API named: a integration|no API named: a rest_api_put
no API named: a route|outside: HTTP|outside: MOCK|outside: a VPC link V2|outside: a VPC link V2, and no load balancer named
outside: a VPC link of a REST API|outside: a VPC link of a REST API without targets|outside: a VPC link that nothing names
outside: a VPC link that the state does not hold|outside: a document of no API of the state|outside: a function
outside: a function that is not in the state|outside: a function, its version or alias by a stage variable
outside: a function, of a version or an alias|outside: a queue by a path with a hole|outside: a queue by its parameters or templates
outside: a queue by its path|outside: a queue outside the state|outside: a queue that nothing names
outside: a queue that one of its texts does not name|outside: a stage variable for a function|outside: a stage variable for the whole of a URI
outside: a topic by its parameters or templates|outside: a topic outside the state|outside: a topic that nothing names
outside: a topic that one of its texts does not name|outside: an action that sends nothing|outside: an authorizer of no API of the state
outside: an integration of no API of the state|outside: an integration with a VPC link|outside: another service|outside: no URI
outside: no URI and no type|outside: percent encoding|outside: subtype EventBridge-PutEvents|outside: subtype SQS-PurgeQueue
outside: subtype SQS-SendMessage|outside: subtype StepFunctions-StartExecution|permission: a wildcard|permission: an API of which something is not read
permission: an API that delivers to the function|permission: an API that does not deliver to the function|permission: an API that is not in the state
permission: an authorizer that the state does not show|policy: a Deny is not read|policy: a role or a user of its account
policy: a role that is not in the state|policy: another account|policy: anyone|policy: anyone, for a private API|policy: not read|policy: of an API
quick create: HTTP|quick create: a function|quick create: a function that is not in the state|quick create: a function, of a version or an alias
right: a Deny takes a part, so nothing|right: a Deny takes it|right: apigateway:PATCH|right: apigateway:POST|right: apigateway:PUT
right: apigateway:UpdateRestApiPolicy|right: execute-api:Invoke|scheme: an API key|scheme: an authorizer|scheme: an authorizer and awsSigv4
scheme: another|scheme: awsSigv4|scheme: not in the document|stage: each with auto_deploy|stage: none|stage: one without auto_deploy, or of no API
who: a policy whose holder is no set of the state|who: a role of another account|who: a role that no part takes|who: a role that parts take
who: a trust of *|who: a trust of an account, a role or a user|who: a trust of an identity provider|who: a trust of another service
who: a trust that is not read|who: a user, whom a person has"""
SEEN = ["one state: met", "one state: unmet", "one state: not decided", "one state: an API alone decides", "one state: met behind an API", "more: unmet before", "more: not decided before", "more: met before",
        "more: away from met"] + [f"more: one {x}" for x in ("route", "integration", "permission", "right", "API", "statement", "stage", "authorizer", "part of a link", "put")]


def main():
    args = sys.argv[1:]
    take = lambda flag, default: args[args.index(flag) + 1] if flag in args else default
    binary, seeds, first, jobs = os.path.abspath(args[0]), int(take("--seeds", 4000)), int(take("--first", 0)), int(take("--jobs", 6))
    keep = take("--keep", "")
    tmp = keep or tempfile.mkdtemp(prefix="p54c-apis")
    os.makedirs(tmp, exist_ok=True)
    if "--shrink" in args:
        return shrink(binary, tmp, int(take("--shrink", 0)))
    with cf.ProcessPoolExecutor(jobs) as ex:
        rows = list(ex.map(one, [binary] * seeds, [tmp] * seeds, range(first, first + seeds), chunksize=4))
    forms, count, wrong = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    for seed, h, c, bad in rows:
        forms.update(h)
        count.update(c)
        for kind, text in bad:
            wrong[kind].append((seed, text))
    for row in sorted(forms):
        print(f"  {forms[row]:6}  {row}")
    for row in SEEN + sorted(set(count) - set(SEEN)):
        print(f"  {count[row]:6}  {row}")
    never = [row for row in SEEN if not count[row]] + [row for line in ROWS.splitlines() for row in line.split("|") if not forms[row]]
    for row in never:
        print(f"  {'FAIL ' if seeds >= 8000 else ''}never seen: {row}")
    for kind, found in sorted(wrong.items(), key=lambda x: -len(x[1])):
        print(f"  FAIL {kind}: {len(found)}")
        for seed, text in found[:4]:
            print(f"    --first {seed} --seeds 1: {text}")
    n = len({s for found in wrong.values() for s, _ in found})
    bad = n + (len(never) if seeds >= 8000 else 0)
    print(f"apis.py: {seeds} states, {count['verdicts asked'] + count['more: asked']} verdicts, {sum(forms.values())} decisions of the memo, {n} states with a difference")
    if not keep and not bad:
        shutil.rmtree(tmp, ignore_errors=True)
    elif bad:
        print(f"  the states and models are in {tmp}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
