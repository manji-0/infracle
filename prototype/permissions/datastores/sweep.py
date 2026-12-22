"""Which tracked states P50 reaches (docs/data-policies.md, Pinned outputs).

Reads every tracked Terraform state and lists the resources and actions the Decisions change, so the
memo's list of pinned outputs is counted, not argued. Imports each with B to see whether it has
permission sets (`shareable` is written only then, as `account` is).

Run from the repository root:  python3 prototype/permissions/datastores/sweep.py B
"""
import json
import re
import subprocess
import sys
from collections import Counter

STORE = re.compile(r"^(aws_s3_bucket|aws_dynamodb_table|aws_kms_key|aws_secretsmanager_secret|google_storage_bucket|"
                   r"google_kms_crypto_key|google_secret_manager_secret)$")
SHARED = re.compile(r"^(aws_sqs_queue|aws_sns_topic|aws_lambda_function)$")
ACTIONS = re.compile(r"rds:Restore\w+|rds-data:\w+|(?:sqs|SQS):(?:SetQueueAttributes|AddPermission)|"
                     r"(?:sns|SNS):(?:SetTopicAttributes|AddPermission)|lambda:(?:AddPermission|PutResourcePolicy)")


def resources(module):
    yield from module.get("resources", [])
    for child in module.get("child_modules", []):
        yield from resources(child)


def main():
    files = subprocess.run(["git", "ls-files", "-z", "*.json"], capture_output=True, text=True).stdout.split("\0")
    states = total = 0
    for f in filter(None, files):
        try:
            root = json.load(open(f))["values"]["root_module"]
        except (ValueError, KeyError, TypeError):
            continue
        states += 1
        found = Counter()
        text = subprocess.run([sys.argv[1], "import", "terraform", f], capture_output=True, text=True).stdout
        sets = ": PermissionSet =" in text
        for r in resources(root):
            v, kind = r["values"], r["type"]
            if STORE.match(kind):
                found[f"store {kind}"] += 1
            if SHARED.match(kind) and sets:
                found[f"shareable {kind}"] += 1
            if kind == "aws_lambda_permission":
                found[f"function policy {v.get('action')} to {v.get('principal')}"] += 1
            if v.get("kms_key_id"):
                found[f"key on {kind}"] += 1
            for name, value in v.items():
                if "policy" in name and isinstance(value, str):
                    for a in ACTIONS.findall(value):
                        found[f"action {a} in {kind}"] += 1
                    if re.search(r'"Effect"\s*:\s*"Deny"', value) and not kind.startswith("aws_iam"):
                        found[f"resource-policy Deny in {kind}"] += 1
        if found:
            total += 1
            print(f"{f}: " + "; ".join(f"{k} {n}" for k, n in sorted(found.items())))
    print(f"sweep.py: {states} states, {total} reached")


if __name__ == "__main__":
    main()
