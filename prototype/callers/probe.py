"""What infracle answers today about functions that the provider calls (docs/callers.md, Findings).

usage: python3 probe.py INFRACLE_BINARY

Each case is a model or a state that is written to a temporary folder and given to the binary. `want` is the
answer that the design asks for, so the script shows the gap and exits 0. With --strict it exits 1 while a
case differs: that is for the implementation.
"""
import copy
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ARGS = [a for a in sys.argv[1:] if a != "--strict"]
BINARY = str(pathlib.Path(ARGS[0]).resolve())
STRICT = "--strict" in sys.argv
TF = pathlib.Path(__file__).resolve().parent.parent / "terraform"
TMP = pathlib.Path(tempfile.mkdtemp())
MET, UNMET, OPEN = "met", "unmet", "not decided"
wrong = []


def run(*args):
    r = subprocess.run([BINARY, *map(str, args)], capture_output=True, text=True)
    return r.stdout + r.stderr


def verdicts(model):
    path = TMP / "m.infra"
    path.write_text(model)
    out = run("compromise", path)
    errors = re.findall(r"error\[\w+\].*", out)
    found = re.findall(r"^(resistsCompromise\(.*?\).*?): (met|unmet|not decided.*)$", out, re.M)
    return found, errors


def show(name, model, want, reading=False):
    found, errors = verdicts(model)
    if errors:
        found = [("model", "invalid: " + errors[0])]
    print(f"\n{name}")
    assert errors or len(found) == len(want), (name, found)
    for (check, got), w in zip(found, want):
        ok = got.startswith(w)
        if not ok and not reading:
            wrong.append(name)
        print(f"  {'    ' if ok else 'GAP '}{check}: {got}" + ("" if ok else f"   (wanted: {w})"))


HEAD = """const R: Region = { label: "r" }
const Internet: Network = { label: "Internet", routes: { Pub: Igw } }
const Vpc: Network = { label: "vpc" }
const Pub: Network = { label: "public", partOf: Vpc }
const Priv: Network = { label: "private", partOf: Vpc }
const Igw: Component = { label: "igw", type: "igw", in: R, attaches: [Vpc, Internet] }
const Web: Component = { label: "web", type: "vm", in: R, attaches: [Pub], guardedBy: [Any] }
const Any: Firewall = { label: "any", allowsAll: true }
const FnSg: Firewall = { label: "function", allows: [] }
const DbSg: Firewall = { label: "db", allows: [FnSg] }
const Db: Component = { label: "db", type: "rds", in: R, attaches: [Priv], guardedBy: [DbSg] }
"""
FN = 'const Fns: Role = { label: "what is called", needs: 1 }\nconst Fn: Component = { label: "fn", type: "function", in: R, %sfulfils: [Fns] }\n'
IN_VPC = FN % "attaches: [Priv], guardedBy: [FnSg], "
NOWHERE = FN % ""
ASK = "resistsCompromise(Fn, 0)\nresistsCompromise(Db, 1)\n"
GATE = 'const Gate: Component = { label: "gateway", type: "gateway", in: R, %s }\n'

print("== Written by hand: a function in a VPC whose firewall admits nobody, and that anyone may call")
show("the gateway as a relay (what permission-questions.md advised)",
     HEAD + IN_VPC + GATE % "attaches: [Internet], forwardsTo: [Fns]" + ASK, [UNMET, UNMET], reading=True)
show("the function on the internet (the other advice)",
     HEAD + IN_VPC.replace("[Priv]", "[Priv, Internet]") + ASK, [UNMET, UNMET], reading=True)
show("the gateway as a channel", HEAD + IN_VPC + GATE % "sendersAll: true, deliversTo: [Fns]" + ASK,
     [UNMET, UNMET])

print("\n== A way in that nobody can use must not settle where the function is")
MARKED = NOWHERE.replace("fulfils", "marked: true, fulfils")
show("no way in is written", HEAD + MARKED + "resistsCompromise(Fn, 0)\n", [OPEN])
show("a channel with no senders", HEAD + MARKED + GATE % "senders: [], deliversTo: [Fns]"
     + "resistsCompromise(Fn, 0)\n", [OPEN])

print("\n== Between calls and connections")
LINK = """const LinkSg: Firewall = { label: "link", allows: [] }
const AppSg: Firewall = { label: "app", allows: [LinkSg] }
const App: Component = { label: "app", type: "vm", in: R, attaches: [Priv], guardedBy: [AppSg], fulfils: [Apps] }
const Apps: Role = { label: "apps", needs: 1 }
const VpcLink: Component = { label: "vpc link", type: "link", in: R, attaches: [Priv], guardedBy: [LinkSg], forwardsTo: [Apps], fulfils: [Links] }
const Links: Role = { label: "links", needs: 1 }
"""
show("a gateway that reaches a VPC through a link (channel -> relay)",
     HEAD + LINK + GATE % "sendersAll: true, deliversTo: [Links]" + "resistsCompromise(App, 0)\n", [UNMET])
ALB = """const Alb: Component = { label: "alb", type: "lb", in: R, attaches: [Pub], guardedBy: [Any], forwardsTo: [Tg] }
const Tg: Role = { label: "target group", needs: 1 }
const Call: Component = { label: "call", type: "call", in: R, senders: [], deliversTo: [Fns], fulfils: [Tg] }
"""
show("a load balancer that calls a function (relay -> channel)",
     HEAD + ALB + IN_VPC + "resistsCompromise(Fn, 0)\n", [UNMET])

# ---- states -----------------------------------------------------------------------------------------------
print("\n== Imported: a tracked state with one resource more")
ACCOUNT, REGION = "111122223333", "ap-northeast-1"


def add(state, ty, name, /, **values):
    state["values"]["root_module"]["resources"].append(dict(
        address=f"{ty}.{name}", mode="managed", type=ty, name=name, values=values, sensitive_values={},
        provider_name="registry.terraform.io/hashicorp/aws", schema_version=0))


def imported(state):
    path = TMP / "s.json"
    path.write_text(json.dumps(state))
    return run("import", "terraform", path)


def case(name, state, checks, want):
    model = imported(state)
    show(name, model + "\n" + "\n".join(checks) + "\n", want)


QSECURE = json.load(open(TF / "qsecure.tfstate.json"))
ASKS = ["resistsCompromise(LambdaFunctionNotifier, 1)", "resistsCompromise(LambdaFunctionWorker, 0)"]
case("qsecure as it is", QSECURE, ASKS, [OPEN, OPEN])

s = copy.deepcopy(QSECURE)
for f in ("notifier", "worker"):
    add(s, "aws_lambda_function_url", f, function_name=f, authorization_type="NONE", qualifier=None,
        function_arn=f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{f}", region=REGION)
    add(s, "aws_lambda_permission", f"{f}_url", function_name=f, action="lambda:InvokeFunctionUrl", principal="*",
        function_url_auth_type="NONE", region=REGION)
case("both functions with a function URL that is open", s, ASKS, [UNMET, UNMET])

s = copy.deepcopy(QSECURE)
add(s, "aws_apigatewayv2_api", "http", id="a1", name="http", protocol_type="HTTP", region=REGION,
    execution_arn=f"arn:aws:execute-api:{REGION}:{ACCOUNT}:a1")
for f in ("notifier", "worker"):
    arn = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{f}"
    add(s, "aws_apigatewayv2_integration", f, id=f"i{f}", api_id="a1", integration_type="AWS_PROXY", region=REGION,
        connection_type="INTERNET",
        integration_uri=f"arn:aws:apigateway:{REGION}:lambda:path/2015-03-31/functions/{arn}/invocations")
    add(s, "aws_apigatewayv2_route", f, id=f"r{f}", api_id="a1", route_key=f"POST /{f}", authorization_type="NONE",
        target=f"integrations/i{f}", region=REGION)
case("both functions behind an HTTP API with open routes (P54c)", s, ASKS, [UNMET, UNMET])

s = copy.deepcopy(QSECURE)
tg = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/fn/1"
lb = next(r for r in s["values"]["root_module"]["resources"] if r["address"] == "aws_lb.alb")["values"]["arn"]
add(s, "aws_lb_target_group", "fn", arn=tg, id=tg, target_type="lambda", region=REGION)
add(s, "aws_lb_target_group_attachment", "fn", target_group_arn=tg, region=REGION,
    target_id=f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:worker")
add(s, "aws_lb_listener", "fn", arn="arn:listener", load_balancer_arn=lb, region=REGION,
    default_action=[dict(type="forward", target_group_arn=tg, forward=[])])
case("a load balancer whose target is a function", s, ASKS[1:], [UNMET])

print("\n== What a caller that the state does not show would change (Decision 4)")
print("The checks of the tracked intents, and each function asked with 0 and 1 takeovers. Beside today's answer: the")
print("answer when anybody may call the functions on no network, and when anybody may call each of them. A `met`")
print("that becomes `unmet` rests on nobody else calling.")
FUNCTION = r"(?m)^const (\w+): (?:Lambda|CloudRun|CloudFunctions) = (\{.*)$"


def opened(model, names):
    """The model with a channel that anybody may send to and that delivers to `names`."""
    def one(m):
        if m[1] not in names:
            return m[0]
        body = m[2]
        body = body.replace("fulfils: [", "fulfils: [Anybody, ") if "fulfils: [" in body else \
            "{ fulfils: [Anybody]," + body[1:]
        return m[0].replace(m[2], body)
    return re.sub(FUNCTION, one, model) + """
const Anybody: Role = { label: "what anybody calls", needs: 1 }
const Unseen: Component = { label: "a caller that is not in the state", type: "call", scope: "global", sendersAll: true, deliversTo: [Anybody] }
"""


for name in ("qsecure", "pgsecure"):
    model = imported(json.load(open(TF / f"{name}.tfstate.json")))
    parts = dict(re.findall(FUNCTION, model))
    nowhere = {n for n, body in parts.items() if "attaches:" not in body}
    intent = open(TF / f"{name}.intent.infra").read()
    sets = {"intent": intent}
    hand = re.sub(r"(?m)^(resistsCompromise|cannot|can)\(.*$", "", intent)
    sets["each function"] = hand + "\n" + "\n".join(f"resistsCompromise({n}, {k})" for n in parts for k in (0, 1))
    for which, rest in sets.items():
        answers = []
        for names in (set(), nowhere, set(parts)):
            found, errors = verdicts((opened(model, names) if names else model) + "\n" + rest)
            assert not errors, errors
            answers.append(found)
        flips = [0, 0]
        for a, b, c in zip(*answers):
            changed = [x[1] != a[1] for x in (b, c)]
            flips = [f + x for f, x in zip(flips, changed)]
            print(f"  {name}, {which}: {a[0]}: {a[1]} | {b[1]} | {c[1]}" + ("   <-" if any(changed) else ""))
        print(f"  {name}, {which}: {flips[0]} of {len(answers[0])} change for those on no network, {flips[1]} for all")

print(f"\n{len(wrong)} answers differ from the design")
sys.exit(1 if STRICT and wrong else 0)
