"""Builds qsecure.tfstate.json: the state of secure.tf and of qsecure.tf in one document.

The method of make_secure_state.py and make_cfsecure_state.py: `terraform plan -refresh=false` on
qsecure.tf (dummy credentials) gives the planned values; this script fills in what `apply` and a
refresh would. The new resources take ARNs, ids and URLs of the form AWS gives them, in account
111122223333, so that a policy's `Resource` can be matched against them. A refresh also writes
what other resources attach: a role's `inline_policy` and `managed_policy_arns`, a queue's
`policy`, and the topic's default policy (the form of the example of `aws sns
get-topic-attributes`, https://docs.aws.amazon.com/cli/latest/reference/sns/get-topic-attributes.html).
That a refresh writes them is an assumption this script cannot check without an account; the
generator reads both sources, so its output does not rest on it. secure.tfstate.json's resources are kept unchanged but
for the `iam_instance_profile` of the app, batch and reports instances.

usage: python3 make_qsecure_state.py QSECURE_PLAN_JSON SECURE_STATE_JSON > qsecure.tfstate.json
"""
import json
import sys

plan = json.load(open(sys.argv[1]))
secure = json.load(open(sys.argv[2]))
res = plan["planned_values"]["root_module"]["resources"]
by = {r["address"]: r for r in res}
FILLED = []
ACCOUNT = "111122223333"
REGION = "ap-northeast-1"


def val(addr):
    return by[addr]["values"]


def fill(addr, attr, value):
    val(addr)[attr] = value
    FILLED.append(f"{addr}.{attr}")


def doc(statement, version="2012-10-17"):
    """A policy as Terraform's jsonencode writes it: keys sorted, no spaces."""
    return json.dumps({"Version": version, "Statement": statement}, sort_keys=True,
                      separators=(",", ":"))


# Channels: ARNs and URLs as SQS and SNS give them; a queue's id is its URL.
for r in res:
    v = r["values"]
    if r["type"] == "aws_sqs_queue":
        v["arn"] = f"arn:aws:sqs:{REGION}:{ACCOUNT}:{v['name']}"
        v["url"] = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/{v['name']}"
        v["id"] = v["url"]
        v["policy"] = ""
    elif r["type"] == "aws_sns_topic":
        v["arn"] = f"arn:aws:sns:{REGION}:{ACCOUNT}:{v['name']}"
        v["id"] = v["arn"]
    elif r["type"] == "aws_lambda_function":
        v["arn"] = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{v['function_name']}"
        v["id"] = v["function_name"]
    elif r["type"] == "aws_iam_role":
        v["arn"] = f"arn:aws:iam::{ACCOUNT}:role/{v['name']}"
        v["id"] = v["name"]
        v["unique_id"] = "AROA" + v["name"].upper().ljust(17, "X")
        v["inline_policy"] = []
        v["managed_policy_arns"] = []
    elif r["type"] == "aws_iam_instance_profile":
        v["arn"] = f"arn:aws:iam::{ACCOUNT}:instance-profile/{v['name']}"
        v["id"] = v["name"]
        v["unique_id"] = "AIPA" + v["name"].upper().ljust(17, "X")
    elif r["type"] == "aws_iam_policy":
        v["arn"] = f"arn:aws:iam::{ACCOUNT}:policy/{v['name']}"
        v["id"] = v["arn"]
    elif r["type"] == "aws_security_group":
        v["id"] = f"sg-{r['name']}"
        v["arn"] = f"arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/{v['id']}"
FILLED.append("arn, id, url of every new resource")


def arn(addr):
    return val(addr)["arn"]


topic = arn("aws_sns_topic.orders")
# The default policy SNS gives a topic: anyone in the account, by a condition on the owner.
fill("aws_sns_topic.orders", "policy", json.dumps({
    "Version": "2008-10-17", "Id": "__default_policy_ID",
    "Statement": [{
        "Sid": "__default_statement_ID", "Effect": "Allow", "Principal": {"AWS": "*"},
        "Action": ["SNS:GetTopicAttributes", "SNS:SetTopicAttributes", "SNS:AddPermission",
                   "SNS:RemovePermission", "SNS:DeleteTopic", "SNS:Subscribe",
                   "SNS:ListSubscriptionsByTopic", "SNS:Publish"],
        "Resource": topic,
        "Condition": {"StringEquals": {"AWS:SourceOwner": ACCOUNT}},
    }],
}, separators=(",", ":")))

# Queue policies: the ones the plan could not write, and the queue's own `policy` on refresh.
fill("aws_sqs_queue_policy.audit", "policy", doc([{
    "Action": "sqs:SendMessage",
    "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
    "Effect": "Allow", "Principal": "*", "Resource": arn("aws_sqs_queue.audit")}]))
fill("aws_sqs_queue_policy.partner_in", "policy", doc([{
    "Action": "sqs:SendMessage", "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::444455556666:root"},
    "Resource": arn("aws_sqs_queue.partner_in")}]))
for q in ["audit", "open", "partner_in"]:
    p = val(f"aws_sqs_queue_policy.{q}")
    p["queue_url"] = val(f"aws_sqs_queue.{q}")["url"]
    p["id"] = p["queue_url"]
    fill(f"aws_sqs_queue.{q}", "policy", p["policy"])

for s, endpoint in [("orders_audit", arn("aws_sqs_queue.audit")),
                    ("orders_notifier", arn("aws_lambda_function.notifier")),
                    ("orders_partner", None)]:
    v = val(f"aws_sns_topic_subscription.{s}")
    v["topic_arn"] = topic
    if endpoint:
        v["endpoint"] = endpoint
    v["arn"] = f"{topic}:{s.replace('_', '-')}-0000"
    v["id"] = v["arn"]
FILLED.append("aws_sns_topic_subscription.*.(topic_arn, endpoint, arn)")

# Functions: roles, the worker's network, mappings and the permission.
for f, role in [("worker", "worker"), ("reporter", "reporter"), ("notifier", "notifier"),
                ("auditor", "consumer"), ("intake", "consumer"), ("partner_sync", "consumer")]:
    fill(f"aws_lambda_function.{f}", "role", arn(f"aws_iam_role.{role}"))
vc = val("aws_lambda_function.worker")["vpc_config"][0]
vc["security_group_ids"] = [val("aws_security_group.worker")["id"]]
vc["vpc_id"] = "vpc-shop"
FILLED.append("aws_lambda_function.worker.vpc_config")
fill("aws_security_group.worker", "vpc_id", "vpc-shop")
for m, q, f in [("worker_jobs", "jobs", "worker"), ("reporter_results", "results", "reporter"),
                ("auditor_audit", "audit", "auditor"), ("intake_open", "open", "intake"),
                ("partner_sync_in", "partner_in", "partner_sync")]:
    v = val(f"aws_lambda_event_source_mapping.{m}")
    v["event_source_arn"] = arn(f"aws_sqs_queue.{q}")
    v["function_arn"] = arn(f"aws_lambda_function.{f}")
    # A mapping keeps the function as the configuration names it: reporter_results by its ARN.
    if v.get("function_name") is None:
        v["function_name"] = v["function_arn"]
    v["id"] = f"{0x300 + len(m):08x}-0000-4000-8000-{m.replace('_', '')[:12]:0>12}"
    v["arn"] = f"arn:aws:lambda:{REGION}:{ACCOUNT}:event-source-mapping:{v['id']}"
FILLED.append("aws_lambda_event_source_mapping.*.(event_source_arn, function_arn, id, arn)")
p = val("aws_lambda_permission.notifier_from_orders")
p["source_arn"] = topic
p["id"] = p["statement_id"]
FILLED.append("aws_lambda_permission.notifier_from_orders.(source_arn, id)")

# IAM: the policies the plan could not write, then what a refresh reads into each role.
fill("aws_iam_role_policy.app_send", "policy", doc([{
    "Action": "sqs:SendMessage", "Effect": "Allow", "Resource": arn("aws_sqs_queue.jobs")}]))
fill("aws_iam_role_policy.notifier_results", "policy", doc([{
    "Action": "sqs:SendMessage", "Effect": "Allow", "Resource": arn("aws_sqs_queue.results")}]))
fill("aws_iam_role_policy.ci_publish", "policy", doc([{
    "Action": "sns:Publish", "Effect": "Allow", "Resource": topic}]))
fill("aws_iam_policy.publish_orders", "policy", doc([{
    "Action": ["sns:Publish"], "Effect": "Allow", "Resource": [topic]}]))
val("aws_iam_policy.publish_orders")["policy_id"] = "ANPAPUBLISHORDERSXXXX"
fill("aws_iam_role_policy_attachment.batch_publish", "policy_arn",
     arn("aws_iam_policy.publish_orders"))
for r in res:
    v = r["values"]
    if r["type"] == "aws_iam_role_policy":
        v["role"] = val(f"aws_iam_role.{r['name'].split('_')[0]}")["name"]
        v["id"] = f"{v['role']}:{v['name']}"
        role = next(x for x in res if x["type"] == "aws_iam_role" and x["values"]["name"] == v["role"])
        role["values"]["inline_policy"].append({"name": v["name"], "policy": v["policy"]})
    elif r["type"] == "aws_iam_role_policy_attachment":
        v["id"] = f"{v['role']}/{v['policy_arn']}"
        role = next(x for x in res if x["type"] == "aws_iam_role" and x["values"]["name"] == v["role"])
        role["values"]["managed_policy_arns"].append(v["policy_arn"])
for r in res:
    if r["type"] == "aws_iam_role":
        r["values"]["inline_policy"].sort(key=lambda p: p["name"])
        r["values"]["managed_policy_arns"].sort()
FILLED.append("aws_iam_role_policy.*.(role, id), aws_iam_role_policy_attachment.*.id, "
              "aws_iam_role.*.(inline_policy, managed_policy_arns) (refresh)")

# secure's instances take the profiles.
old = secure["values"]["root_module"]["resources"]
for r in old:
    if r["type"] == "aws_instance":
        name = r["name"]
        if name in ("app", "batch", "reports"):
            r["values"]["iam_instance_profile"] = val(f"aws_iam_instance_profile.{name}")["name"]
            FILLED.append(f"{r['address']}.iam_instance_profile (secure)")

state = secure
state["values"]["root_module"]["resources"] = old + res
json.dump(state, sys.stdout, indent=2, sort_keys=True)
print()
print("filled:", ", ".join(FILLED), file=sys.stderr)
