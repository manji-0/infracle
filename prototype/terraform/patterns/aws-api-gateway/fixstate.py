"""Puts back the identifiers a real apply gives and mockstate.py does not, as aws-function-calls/fixstate.py does: the
ARNs and the ids by which one resource names another. Every old ARN and id is replaced wherever it occurs, inside policies
and OpenAPI documents too. Then it fills in what AWS computes from them.

usage: python3 -I fixstate.py state.mock.json > state.json
"""
import json
import sys

ACCOUNT, REGION = "111111111111", "ap-northeast-1"
s = json.load(open(sys.argv[1]))
rs = [r for r in s["values"]["root_module"]["resources"] if r["mode"] == "managed"]
ELB = "elasticloadbalancing"


def at(service, rest, region=REGION, account=ACCOUNT):
    return f"arn:aws:{service}:{region}:{account}:{rest}"


def api(kind, name):
    """The ARN and the id of an API or a VPC link, whose id has ten letters and digits."""
    id_ = (name + "0" * 10)[:10]
    return at("apigateway", f"/{kind}/{id_}", account=""), id_


def balancer(v):
    kind = "net" if v["load_balancer_type"] == "network" else "app"
    return f"{kind}/{v['name']}/50dc6c495c0c9188"


by_arn = {r["values"]["arn"]: r["values"] for r in rs if r["type"] == "aws_lb"}

# The ARN and the id of each type, from its values and its name in the configuration.
FORMS = {
    "aws_iam_role": lambda v, n: (at("iam", f"role/{v['name']}", ""), v["name"]),
    "aws_iam_instance_profile": lambda v, n: (at("iam", f"instance-profile/{v['name']}", ""), v["name"]),
    "aws_lambda_function": lambda v, n: (at("lambda", f"function:{v['function_name']}"), v["function_name"]),
    "aws_sqs_queue": lambda v, n: (at("sqs", v["name"]), f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/{v['name']}"),
    "aws_sns_topic": lambda v, n: (at("sns", v["name"]),) * 2,
    "aws_lb": lambda v, n: (at(ELB, f"loadbalancer/{balancer(v)}"),) * 2,
    "aws_lb_target_group": lambda v, n: (at(ELB, f"targetgroup/{v['name']}/73e2d6bc24d8a067"),) * 2,
    "aws_lb_listener": lambda v, n: (
        at(ELB, f"listener/{balancer(by_arn[v['load_balancer_arn']])}/f2f7dc8efc522ab2"),) * 2,
    "aws_apigatewayv2_api": lambda v, n: api("apis", n),
    "aws_api_gateway_rest_api": lambda v, n: api("restapis", n),
    "aws_apigatewayv2_vpc_link": lambda v, n: api("vpclinks", "l" + n),
    "aws_api_gateway_vpc_link": lambda v, n: api("vpclinks", "l" + n),
}
IDS = {"aws_vpc": "vpc", "aws_subnet": "subnet", "aws_instance": "i", "aws_security_group": "sg"}
new = {}
for n, r in enumerate(rs):
    v, t = r["values"], r["type"]
    if t in FORMS:
        arn, id_ = FORMS[t](v, r["name"])
    elif t in IDS:
        id_ = f"{IDS[t]}-0{n:016x}"
        arn = at("ec2", f"{t.removeprefix('aws_').replace('_', '-')}/{id_}")
    else:
        continue
    invoke = f"arn:aws:apigateway:{REGION}:lambda:path/2015-03-31/functions/{arn}/invocations"
    for key, value in (("arn", arn), ("id", id_), ("url", id_ if t == "aws_sqs_queue" else None),
                       ("invoke_arn", invoke if t == "aws_lambda_function" else None)):
        if value and v.get(key):
            new[v[key]] = value
text = json.dumps(s)
for old in sorted(new, key=len, reverse=True):
    text = text.replace(json.dumps(old)[1:-1], json.dumps(new[old])[1:-1])
s = json.loads(text)
rs = s["values"]["root_module"]["resources"]
by = {r["address"]: r["values"] for r in rs}
policies = {v["rest_api_id"]: v["policy"] for a, v in by.items() if a.startswith("aws_api_gateway_rest_api_policy.")}
for a, v in by.items():
    kind = a.split(".")[0]
    if kind in ("aws_apigatewayv2_api", "aws_api_gateway_rest_api"):
        v["execution_arn"] = at("execute-api", v["id"])
        if kind == "aws_api_gateway_rest_api":
            # The provider reads the policy back, "" where there is none.
            v["policy"] = policies.get(v["id"], "")
    elif kind == "aws_lambda_event_source_mapping":
        v["function_arn"] = v["function_name"]
    elif kind == "aws_iam_role":
        own = [p for x, p in by.items() if x.startswith("aws_iam_role_policy.") and p["role"] == v["name"]]
        v["inline_policy"] = [{"name": p["name"], "policy": p["policy"]} for p in own]
        v["managed_policy_arns"] = []
    elif kind == "aws_iam_role_policy":
        v["id"] = f"{v['role']}:{v['name']}"
    elif kind == "aws_sqs_queue":
        v["policy"] = ""
    elif kind == "aws_sns_topic":
        v["policy"] = json.dumps({"Version": "2008-10-17", "Id": "__default_policy_ID", "Statement": [{
            "Sid": "__default_statement_ID", "Effect": "Allow", "Principal": {"AWS": "*"},
            "Action": ["SNS:Publish", "SNS:Subscribe", "SNS:SetTopicAttributes", "SNS:DeleteTopic"],
            "Resource": v["arn"], "Condition": {"StringEquals": {"AWS:SourceOwner": ACCOUNT}}}]})
json.dump(s, sys.stdout, indent=1)
print()
