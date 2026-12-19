"""Puts back the identifiers a real apply gives and mockstate.py does not.

mockstate.py gives every ARN the form arn:aws:<service>:<region>:<account>:<type>/<address>, and
every id a made-up string. IAM policies match a `Resource` against real ARNs, and the import finds
a role by name and a VPC by id, so this script writes the forms AWS documents
(https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-arns,
https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html):

- aws_iam_role, _user, _group, _instance_profile: arn:aws:iam::<account>:role/<name> (user/,
  group/, instance-profile/), id = name; aws_iam_policy: policy/<name>, id = ARN.
- aws_sqs_queue: arn:aws:sqs:<region>:<account>:<name>, id = url = https://sqs.<region>.amazonaws.com/<account>/<name>.
- aws_lambda_function: arn:aws:lambda:<region>:<account>:function:<name>, id = name; the event
  source mapping's function_arn, which AWS computes.
- aws_db_instance: arn:aws:rds:<region>:<account>:db:<identifier>.
- aws_instance, aws_vpc, aws_subnet: ids of the form i-…, vpc-…, subnet-…, and ARNs on them.

Every old ARN and id is replaced wherever it occurs, inside policy documents too, so references stay
consistent. usage: python3 -I fixstate.py state.mock.json > state.json
"""
import json
import sys

ACCOUNT = "111111111111"
REGION = "ap-northeast-1"
s = json.load(open(sys.argv[1]))
rs = s["values"]["root_module"]["resources"]
arns, ids = {}, {}
serial = 0


def new_id(prefix):
    global serial
    serial += 1
    return f"{prefix}-0{serial:016x}"


for r in rs:
    v, t = r["values"], r["type"]
    old_arn, old_id = v.get("arn"), v.get("id")
    if t in ("aws_iam_role", "aws_iam_user", "aws_iam_group", "aws_iam_instance_profile"):
        kind = {"aws_iam_role": "role", "aws_iam_user": "user", "aws_iam_group": "group",
                "aws_iam_instance_profile": "instance-profile"}[t]
        v["arn"] = f"arn:aws:iam::{ACCOUNT}:{kind}/{v['name']}"
        v["id"] = v["name"]
        if "unique_id" in v:
            v["unique_id"] = {"role": "AROA", "user": "AIDA", "group": "AGPA",
                              "instance-profile": "AIPA"}[kind] + v["name"].upper().ljust(17, "X")
    elif t == "aws_iam_policy":
        v["arn"] = f"arn:aws:iam::{ACCOUNT}:policy/{v['name']}"
        v["id"] = v["arn"]
    elif t == "aws_sqs_queue":
        v["arn"] = f"arn:aws:sqs:{REGION}:{ACCOUNT}:{v['name']}"
        v["url"] = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/{v['name']}"
        v["id"] = v["url"]
    elif t == "aws_lambda_function":
        v["arn"] = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{v['function_name']}"
        v["id"] = v["function_name"]
    elif t == "aws_db_instance":
        v["arn"] = f"arn:aws:rds:{REGION}:{ACCOUNT}:db:{v['identifier']}"
    elif t in ("aws_instance", "aws_vpc", "aws_subnet"):
        prefix = {"aws_instance": "i", "aws_vpc": "vpc", "aws_subnet": "subnet"}[t]
        v["id"] = new_id(prefix)
        v["arn"] = f"arn:aws:ec2:{REGION}:{ACCOUNT}:{t[4:]}/{v['id']}"
    else:
        continue
    if old_arn and old_arn != v["arn"]:
        arns[old_arn] = v["arn"]
    if old_id and old_id != v["id"]:
        ids[old_id] = v["id"]


def fix(value):
    if isinstance(value, dict):
        return {k: fix(x) for k, x in value.items()}
    if isinstance(value, list):
        return [fix(x) for x in value]
    if isinstance(value, str):
        if value in ids:
            return ids[value]
        for old, new in arns.items():
            value = value.replace(old, new)
        for old, new in ids.items():  # an id quoted inside a policy document
            value = value.replace(f'"{old}"', f'"{new}"')
        return value
    return value


for r in rs:
    keep = {k: r["values"][k] for k in ("arn", "id", "url") if k in r["values"]}
    r["values"] = fix(r["values"])
    r["values"].update(keep)
    if r["type"] == "aws_lambda_event_source_mapping" and r["values"].get("function_arn") is None:
        r["values"]["function_arn"] = r["values"]["function_name"]
json.dump(s, sys.stdout, indent=1)
print()
