#!/usr/bin/env python3
"""Which tracked Terraform states hold compute of docs/compute-roles.md, Decision 2, and whether the
state says what it runs as.

Run from the repository root:  python3 prototype/permissions/compute/sweep.py
"""
import json
import re
import subprocess

KINDS = re.compile(r"^(aws_(ecs_(service|task_definition|cluster)|eks_\w+|autoscaling_group|launch_(template|configuration)|codebuild_project|"
                   r"cloudformation_stack|glue_job|batch_job_definition|sfn_state_machine)|"
                   r"google_(compute_(region_)?instance_(template|group_manager)|container_(cluster|node_pool)|cloud_run_v2_job|composer_environment))$")
ROLE = re.compile(r"^(task_role_arn|execution_role_arn|node_role_arn|role_arn|service_role|iam_role_arn|iam_instance_profile|service_account|email)$")


def resources(m):
    yield from m.get("resources", [])
    for c in m.get("child_modules", []):
        yield from resources(c)


def named(v, key=""):
    if isinstance(v, dict):
        return any(named(x, k) for k, x in v.items())
    if isinstance(v, list):
        return any(named(x, key) for x in v)
    return bool(v) and bool(ROLE.match(key))


def main():
    states = 0
    for f in subprocess.run(["git", "ls-files", "-z", "*.json"], capture_output=True, text=True, check=True).stdout.split("\0"):
        if not f:
            continue
        try:
            root = json.load(open(f))["values"]["root_module"]
        except (ValueError, KeyError, TypeError):
            continue
        count = {}
        for r in resources(root):
            if KINDS.match(r["type"]):
                n, k = count.get(r["type"], (0, 0))
                count[r["type"]] = (n + 1, k + named(r["values"]))
        if count:
            states += 1
            print(f"{f}: " + ", ".join(f"{t} {n} (names a role: {k})" for t, (n, k) in sorted(count.items())))
    print(f"sweep.py: {states} tracked states")


if __name__ == "__main__":
    main()
