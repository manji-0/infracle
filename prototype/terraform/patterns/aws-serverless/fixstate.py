"""Puts back two values a real apply has and mockstate.py does not (see findings.md).

- aws_iam_role: AWS sets `id` to the role name, so aws_iam_role_policy.role (written as
  aws_iam_role.fn[k].id) holds the name. Under the mock, `id` is a made-up string.
- aws_lambda_event_source_mapping: AWS computes `function_arn`. Under the mock it is null.

usage: python3 -I fixstate.py state.mock.json > state.json
"""
import json
import sys

s = json.load(open(sys.argv[1]))
rs = s["values"]["root_module"]["resources"]
name_of = {r["values"]["id"]: r["values"]["name"] for r in rs if r["type"] == "aws_iam_role"}
fn_arn = {r["values"]["function_name"]: r["values"]["arn"] for r in rs if r["type"] == "aws_lambda_function"}
fn_arn.update({a: a for a in fn_arn.values()})
for r in rs:
    v = r["values"]
    if r["type"] == "aws_iam_role":
        v["id"] = v["name"]
    elif r["type"] == "aws_iam_role_policy":
        v["role"] = name_of.get(v["role"], v["role"])
    elif r["type"] == "aws_lambda_event_source_mapping" and v.get("function_arn") is None:
        v["function_arn"] = fn_arn[v["function_name"]]
json.dump(s, sys.stdout, indent=1)
print()
