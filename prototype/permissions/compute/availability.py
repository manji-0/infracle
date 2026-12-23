#!/usr/bin/env python3
"""What compute in the generated file does to every other command (docs/compute-roles.md, Decision 1).

1. For every tracked .infra model that `check` accepts: the model against the same model plus a service
   and a stack that run as a role and that nothing requires, on the nine commands of
   ../datastores/availability.py. Every differing line must be of a known kind.
2. The options of Decision 1 on the tracked state aws-ecs-aurora-redis, whose generated file has a
   target group with no member: what each makes of a zone loss, and what it adds to the two tasks an
   intent declares by hand.

Run from the repository root:  python3 prototype/permissions/compute/availability.py B
"""
import concurrent.futures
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
V.STORES = """const ZzTask: Component = { label: "zz task", type: "container", in: ZzRegion, runsAs: [YyRole], account: ZzAccount }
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


if __name__ == "__main__":
    good = [options(), exposed(), corpus()]
    print(f"availability.py: {'ok' if all(good) else 'FAIL'}")
    sys.exit(0 if all(good) else 1)
