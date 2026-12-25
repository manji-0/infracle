#!/usr/bin/env python3
"""What compute in the generated file does to every other command (docs/compute-roles.md, Decision 1).

1. For every tracked .infra model that `check` accepts: the model against the same model plus a service
   and a stack that run as a role, and the repository of images and the bucket that the service takes its code
   from (P51g), which nothing requires, on the nine commands of
   ../datastores/availability.py. Every differing line must be of a known kind.
2. The options of Decision 1 on the tracked state aws-ecs-aurora-redis, whose generated file has a
   target group with no member: what each makes of a zone loss, and what it adds to the two tasks an
   intent declares by hand.
3. A service that is exposed to the Internet, written by hand in two ways, and the same scene as a state, which
   the import writes by itself (P51f).

Run from the repository root:  python3 prototype/permissions/compute/availability.py B
"""
import concurrent.futures
import json
import os
import re
import subprocess
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
B = os.path.abspath(sys.argv[1])
sys.path.insert(0, os.path.join(HERE, "..", "datastores"))
import availability as V  # noqa: E402

V.OUT = os.path.join(HERE, "out", "corpus")
# The role is in the generated file today, so both sides of the comparison have it.
ROLE = """const ZzAccount: Account = { label: "zz account" }
const ZzRegion: Region = { label: "zz region" }
const YyRole: PermissionSet = { label: "yy role", allow: [], trusts: [], account: ZzAccount }
"""
V.STORES = """const ZzTask: Component = { label: "zz task", type: "container", in: ZzRegion, runsAs: [YyRole], codeFrom: [ZzImages, ZzCode], account: ZzAccount }
const ZzImages: Component = { label: "zz images", type: "registry", in: ZzRegion, account: ZzAccount }
const ZzCode: Component = { label: "zz code", type: "s3", in: ZzRegion, account: ZzAccount }
const ZzStack: Component = { label: "zz stack", type: "stack", in: ZzRegion, runsAs: [YyRole], compromisable: true, account: ZzAccount }
"""
V.KINDS.append(("a set that may write everything now holds the role of the compute", re.compile(r"^\s+holds: ")))


def one(path):
    """V.one on a model that extends `path` with the role."""
    stem = os.path.splitext(path)[0] + ".zz-role.infra"
    open(stem, "w").write(f'extends "./{os.path.basename(path)}"\n{ROLE}')
    return V.one(stem)


def corpus():
    paths = V.corpus()
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        rows = [r for r in pool.map(one, paths) if r]
    kinds, unknown = Counter(), []
    for path, k, u, _, _ in rows:
        kinds.update(k)
        unknown += [f"{os.path.relpath(path, V.OUT)}: {x}" for x in u]
    print(f"models {len(rows)} of {len(paths)} (the rest do not check on their own), commands {len(V.COMMANDS)}")
    print(f"exit codes that differ, those costs aside: {sum(r[3] for r in rows)}")
    print(f"models whose cost was decided and is not any more: {sum(r[4] for r in rows)}")
    for k, n in sorted(kinds.items()):
        print(f"  {n:6} lines  {k}")
    print(f"lines of any other kind: {len(unknown)}")
    for x in unknown[:12]:
        print(f"  {x[:200]}")
    return not unknown and not sum(r[3] for r in rows)


# ---- the options on one tracked state ---------------------------------------------------------------
HEAD = '''import { EcsTask } from "aws"
extends "./generated.infra"
override ElasticacheReplicationGroupMain { switchover: 30s }
const LoseA: Scenario = { label: "lose 1a", fails: [ApNortheast1a] }
const Shop: Service = { label: "shop", requires: [LbAppEntry] }
const TaskRole: PermissionSet = { label: "the task role", allow: [], trusts: [], account: AwsAccount111111111111 }
'''
GOALS = "survives(Shop, LoseA)\ntolerates(Shop, 1).over(\"zone\")\nresistsCompromise(RdsClusterMain, 2).from(Internet)\n"
MEMBERS = '''const TaskA: EcsTask = { label: "task a", in: ApNortheast1a, attaches: [SubnetPrivateA], guardedBy: [SecurityGroupTask], fulfils: [LbTargetGroupApp] }
const TaskC: EcsTask = { label: "task c", in: ApNortheast1c, attaches: [SubnetPrivateC], guardedBy: [SecurityGroupTask], fulfils: [LbTargetGroupApp] }
'''
ONE = MEMBERS.splitlines()[0] + "\n"
NET = " attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupTask],"
MEMBER = " fulfils: [LbTargetGroupApp],"


def service(extra):
    return (f'const EcsServiceApp: Component = {{ label: "aws_ecs_service.app", type: "container", in: ApNortheast1,{extra} '
            'runsAs: [TaskRole], account: AwsAccount111111111111, terraform: "aws_ecs_service.app" }\n')


OPTIONS = [("nothing (today)", ""), ("plain", service("")), ("plain, attached", service(NET)), ("a member of the target group", service(MEMBER + NET))]
# option -> (generated alone, one task by hand, two tasks by hand): verdicts of GOALS, or the error
WANT = {
    "nothing (today)": ("RoleUnderfilled", "unmet unmet unmet", "met met unmet"),
    "plain": ("RoleUnderfilled", "unmet unmet unmet", "met met unmet"),
    "plain, attached": ("RoleUnderfilled", "unmet unmet unmet", "met met unmet"),
    "a member of the target group": ("met met unmet", "met met unmet", "met met unmet"),
}


def options():
    d = os.path.join(HERE, "out", "options")
    os.makedirs(d, exist_ok=True)
    state = os.path.join(REPO, "prototype/terraform/patterns/aws-ecs-aurora-redis/state.json")
    subprocess.run([B, "import", "terraform", state, "-o", os.path.join(d, "generated.infra")], check=True, capture_output=True)
    # The import writes the service itself since P51b. It is taken out, and each option writes its own.
    with open(os.path.join(d, "generated.infra")) as f:
        lines = f.readlines()
    kept = [x for x in lines if not x.startswith("const EcsServiceApp:")]
    if len(kept) != len(lines) - 1:
        sys.exit("availability.py: the import does not write EcsServiceApp once")
    with open(os.path.join(d, "generated.infra"), "w") as f:
        f.writelines(kept)
    bad = 0
    print(f"{'option':32} {'generated alone':20} {'one task by hand':20} two tasks by hand   ({', '.join(re.findall(r'^\w+', GOALS, re.M))})")
    for name, text in OPTIONS:
        row = []
        for n, hand in enumerate(("", ONE, MEMBERS)):
            path = os.path.join(d, f"probe{n}.infra")
            open(path, "w").write(HEAD + hand + text + GOALS)
            r = subprocess.run([B, "verify", path], capture_output=True, text=True)
            errors = re.findall(r"error\[(\w+)\]", r.stdout + r.stderr)
            row.append(errors[0] if errors else " ".join(re.findall(r"^(?:survives|tolerates|resistsCompromise)\(.*: (met|unmet)", r.stdout, re.M)))
        ok = tuple(row) == WANT[name]
        bad += not ok
        print(f"{name:32} {row[0]:20} {row[1]:20} {row[2]}{'' if ok else '   FAIL want ' + str(WANT[name])}")
    return not bad


def exposed():
    """The service is in the public subnets, behind a firewall that admits every address, and its role
    writes the database cluster's stand-in: is it a foothold?"""
    d, ok = os.path.join(HERE, "out", "options"), True
    want = {"plain": "met", "plain, attached": "unmet"}
    net = " attaches: [SubnetPublicA, SubnetPublicC], guardedBy: [Open],"
    for name, extra in (("plain", ""), ("plain, attached", net)):
        text = HEAD + MEMBERS.replace(", guardedBy: [SecurityGroupTask]", ", guardedBy: [Shut]") + (
            'const Open: Firewall = { label: "every address", allowsAll: true }\n'
            'const Shut: Firewall = { label: "no address", allows: [] }\n'
            'const Db: Component = { label: "a store that admits the service", type: "rdbms", in: ApNortheast1, '
            'attaches: [SubnetPrivateA], guardedBy: [OnlyTasks] }\n'
            'const OnlyTasks: Firewall = { label: "the service", allows: [Open] }\n') + service(extra)
        path = os.path.join(d, "exposed.infra")
        open(path, "w").write(text + "resistsCompromise(Db, 1).from(Internet)\n")
        r = subprocess.run([B, "verify", path], capture_output=True, text=True)
        got = "".join(re.findall(r"^resistsCompromise\(.*: (met|unmet)", r.stdout, re.M)) or (r.stdout + r.stderr)[-600:]
        ok &= got == want[name]
        print(f"exposed service, {name:16} resistsCompromise(Db, 1) {got}{'' if got == want[name] else '   FAIL want ' + want[name]}")
    return ok


def scene(public):
    """The state of a service in a public or a private subnet, behind a group that admits every address, and of an
    instance that admits the service."""
    region, account = "ap-northeast-1", "111111111111"

    def res(address, **values):
        kind, name = address.split(".")
        return {"address": address, "mode": "managed", "type": kind, "name": name, "schema_version": 0, "values": {"region": region, **values}}

    def arn(service, rest):
        return f"arn:aws:{service}:{region}:{account}:{rest}"

    def group(name, **rule):
        rule = {"cidr_blocks": [], "security_groups": [], "self": False, **rule}
        return res(f"aws_security_group.{name}", id=name, name=name, vpc_id="v", ingress=[rule], egress=[], arn=arn("ec2", f"security-group/{name}"))

    out = [res("aws_vpc.v", id="v", cidr_block="10.0.0.0/16", arn=arn("ec2", "vpc/v")),
           res("aws_internet_gateway.g", id="g", vpc_id="v", arn=arn("ec2", "internet-gateway/g"))]
    for name, cidr, route in (("open", "10.0.0.0/24", [{"cidr_block": "0.0.0.0/0", "gateway_id": "g"}]), ("shut", "10.0.1.0/24", [])):
        out += [res(f"aws_subnet.{name}", id=name, vpc_id="v", cidr_block=cidr, availability_zone=region + "a", arn=arn("ec2", f"subnet/{name}")),
                res(f"aws_route_table.{name}", id=f"t-{name}", vpc_id="v", route=route),
                res(f"aws_route_table_association.{name}", id=f"a-{name}", subnet_id=name, route_table_id=f"t-{name}")]
    network = {"subnets": ["open" if public else "shut"], "security_groups": ["web"]}
    role = f"arn:aws:iam::{account}:role/run"
    trust = '{"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ecs-tasks.amazonaws.com"}}]}'
    return out + [
        group("web", cidr_blocks=["0.0.0.0/0"]), group("db", security_groups=["web"]),
        res("aws_iam_role.run", id="run", name="run", arn=role, assume_role_policy=trust),
        res("aws_ecs_task_definition.app", id="app", family="app", revision=1, arn=arn("ecs", "task-definition/app:1"), task_role_arn=role,
            network_mode="awsvpc", requires_compatibilities=["FARGATE"], container_definitions="[]"),
        res("aws_ecs_service.app", id="app", name="app", cluster="c", arn=arn("ecs", "service/c/app"), task_definition="app:1", launch_type="FARGATE",
            deployment_controller=[], capacity_provider_strategy=[], load_balancer=[], network_configuration=[network]),
        res("aws_instance.db", id="i-db", arn=arn("ec2", "instance/i-db"), subnet_id="shut", availability_zone=region + "a", vpc_security_group_ids=["db"])]


def imported():
    """The import writes the exposed service itself."""
    d, ok = os.path.join(HERE, "out", "options"), True
    for public, want in ((True, {"EcsServiceApp, 0": "unmet", "InstanceDb, 0": "met", "InstanceDb, 1": "unmet"}),
                         (False, {"EcsServiceApp, 0": "met", "InstanceDb, 0": "met", "InstanceDb, 1": "met"})):
        state, path = os.path.join(d, "scene.json"), os.path.join(d, "scene.infra")
        with open(state, "w") as f:
            json.dump({"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": scene(public)}}}, f)
        subprocess.run([B, "import", "terraform", state, "-o", os.path.join(d, "scene-generated.infra")], check=True, capture_output=True)
        with open(path, "w") as f:
            f.write('extends "./scene-generated.infra"\n' + "".join(f"resistsCompromise({x}).from(Internet)\n" for x in want))
        r = subprocess.run([B, "verify", path], capture_output=True, text=True)
        got = dict(re.findall(r"^resistsCompromise\((.*?)\) from Internet: (met|unmet|not decided)", r.stdout, re.M))
        ok &= got == want
        print(f"imported service, {'public' if public else 'private'} subnet: {got if got else r.stdout + r.stderr}{'' if got == want else '   FAIL want ' + str(want)}")
    return ok


if __name__ == "__main__":
    good = [options(), exposed(), imported(), corpus()]
    print(f"availability.py: {'ok' if all(good) else 'FAIL'}")
    sys.exit(0 if all(good) else 1)
