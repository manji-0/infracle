"""names.py [path/to/infracle] [count] [seed]: one name in several accounts, against AWS's rules.

A name of IAM means one thing within an account only, and most resources that name a role, a user or a
group carry no account. Each random state has two or three accounts and few names, so that they collide:
roles, users and groups, instance profiles, instances and functions that run as a role, inline and
attached policies that allow and deny `ec2:TerminateInstances`, boundaries, memberships, access keys in a
secret. The world is built first, with an account for everything; then the state is written, which leaves
out some ARNs, some groups and some roles, and has an older copy of an inline policy in some roles.

The rules are written out here a second time, on the world:

  - a policy counts for the principals of its own account, by name, and through the groups of a user;
  - an Allow, no Deny, and an Allow of the boundary where there is one; nothing across accounts;
  - who may write an instance or a function holds the role it runs as; who reads the secret holds the
    user of the access key in it.

A check that the world reaches and the binary calls `met` fails the run. One that the world does not
reach and the binary calls `unmet` has to be explained by the silence of the state: some other world, which
writes the same state, reaches it. Those worlds are found by search (`others`). In each of them a resource
whose names the state holds once is there, as the import reads it; one with several candidates may be on
any of them, or in an account the state does not hold. The import looks at each resource on its own and
drops the Denies of what may be on several, where a search over all of them at once tells more; what only
that reading reaches is counted apart (`by_rule`). A state whose import `verify` refuses, or that has a
`drift` against its own import, fails the run.

Not built, since the import reads one thing of a name as the one meant and is wrong there by design: a policy, an
attachment or a membership of a role the state leaves out where it holds one role of the name (but for one of two
inline policies of one name), and a group it leaves out that no user of a known account shows, or that one user
shows beside a group of the name without its ARN. Every user, profile, instance and function is in the state.
"""
import itertools
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../../../target/release/infracle"))
COUNT = int(sys.argv[2]) if len(sys.argv) > 2 else 300
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 4242
IDS = ["111111111111", "222222222222", "333333333333"]
ELSE = "an account the state does not hold"
ZAP = "ec2:TerminateInstances"
TRUST = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]}}]}
KINDS = {"role": ["app", "ops"], "user": ["bob", "eve"], "group": ["dev", "adm"], "profile": ["app", "web"]}
PATH = {"profile": "instance-profile"}
AWS = {"arn:aws:iam::aws:policy/Zap": [("Allow", "*")], "arn:aws:iam::aws:policy/Quiet": [("Allow", "s3"), ("Deny", "*")]}


def target(a):
    return f"arn:aws:ec2:ap-northeast-1:{a}:instance/i-t{a[0]}"


def arn(kind, a, name):
    return f"arn:aws:iam::{a}:{PATH.get(kind, kind)}/{name}"


def document(sts):
    one = lambda e, on: {"Effect": e, "Action": "s3:ListBucket" if on == "s3" else ZAP, "Resource": "*" if on == "s3" else on}
    return json.dumps({"Version": "2012-10-17", "Statement": [one(*s) for s in sts]})


def make(rng):
    """A world: the things of each kind by (kind, account, name) and the resources that name them."""
    accounts = IDS[:rng.choice([2, 2, 3])]
    sts = lambda: [(rng.choice(["Allow", "Allow", "Deny"]), rng.choice(["*", target(rng.choice(accounts)), "s3"]))
                   for _ in range(rng.randint(1, 2))]
    things = {}
    for kind, names in KINDS.items():
        for a in accounts:
            for n in names:
                if rng.random() < 0.6:
                    things[kind, a, n] = {"arn": rng.random() < 0.75, "shown": True}
    of = lambda kind, a: [n for k, b, n in things if (k, b) == (kind, a)]
    for (kind, a, n), t in things.items():
        if kind == "profile":
            t["role"] = rng.choice(of("role", a) or [None])
        if kind in ("role", "group") and rng.random() < 0.2:
            t["shown"] = False
    customer = {}
    for a in accounts:
        customer[f"arn:aws:iam::{a}:policy/own"] = sts()
    for (kind, a, n), t in things.items():
        if kind in ("role", "user") and rng.random() < 0.15:
            t["boundary"] = f"arn:aws:iam::{a}:policy/own"
    resources = []
    add = lambda **r: resources.append(r)
    for _ in range(rng.randint(2, 5)):
        a, kind = rng.choice(accounts), rng.choice(["role", "role", "user", "group"])
        if of(kind, a):
            n, p = rng.choice(of(kind, a)), rng.choice(["p", "p", "q"])
            if not any(r["at"] == a and r.get("policy") == p and r["names"] == [(kind, n)] for r in resources):
                add(what="inline", at=a, names=[(kind, n)], policy=p, sts=sts())
    for _ in range(rng.randint(0, 2)):
        a, kind = rng.choice(accounts), rng.choice(["role", "user", "group"])
        if of(kind, a):
            arns = [f"arn:aws:iam::{a}:policy/own", *AWS]
            add(what="attachment", at=a, names=[(kind, rng.choice(of(kind, a)))], arn=rng.choice(arns))
    if rng.random() < 0.3:
        a = rng.choice(accounts)
        names = [(k, n) for k in ("role", "user", "group") for n in of(k, a) if rng.random() < 0.5]
        if names:
            add(what="attachments", at=a, names=names, arn=rng.choice([f"arn:aws:iam::{a}:policy/own", *AWS]))
    for _ in range(rng.randint(0, 2)):
        a = rng.choice(accounts)
        if of("user", a) and of("group", a):
            if rng.random() < 0.5:
                users, groups = [rng.choice(of("user", a))], rng.sample(of("group", a), rng.randint(1, len(of("group", a))))
            else:
                users, groups = rng.sample(of("user", a), rng.randint(1, len(of("user", a)))), [rng.choice(of("group", a))]
            what = "groups of a user" if len(users) == 1 else "users of a group"
            add(what=what, at=a, names=[("user", u) for u in users] + [("group", g) for g in groups])
    if rng.random() < 0.4:
        a = rng.choice(accounts)
        if of("user", a):
            add(what="key", at=a, names=[("user", rng.choice(of("user", a)))])
    runs = {}
    for a in accounts:
        shown = [n for n in of("role", a) if things["role", a, n]["shown"]]
        runs["instance", a] = rng.choice(of("profile", a) + [None])
        runs["function", a] = rng.choice(shown) if shown else None
    # A role the state leaves out: what is on it has to be left out too, or the state holds one thing of the
    # name and the import reads it there; but of two inline policies of one name, one is elsewhere.
    # A group the state leaves out is known by a user of it, whose account the state gives, or of whose name it
    # holds another: else the user is read as in the group of the name that the state holds. So is a user of one
    # account where the state holds a group of the name without its ARN: one group may be both, and is read so.
    def is_seen(r):
        return any(things["user", r["at"], n]["arn"] or sum(1 for k, _, m in things if (k, m) == (kind, n)) > 1
                   for kind, n in r["names"] if kind == "user")

    def is_apart(n):
        shown = [(k[1], t["arn"]) for k, t in things.items() if (k[0], k[2]) == ("group", n) and t["shown"]]
        users = {s["at"] for s in resources if "group" in s["what"] and ("group", n) in s["names"] and is_seen(s)}
        return all(known for _, known in shown) or len(users - {a for a, known in shown if known}) > 1

    def is_kept(r):
        for kind, n in r["names"]:
            if things[kind, r["at"], n]["shown"]:
                continue
            if kind == "group":
                if not is_apart(n) or not any("group" in s["what"] and s["at"] == r["at"] and (kind, n) in s["names"] and is_seen(s) for s in resources):
                    return False
            elif not (r["what"] == "inline" and len(twins(resources, r)) > 1
                      and any(k == kind and m == n and t["shown"] for (k, _, m), t in things.items())):
                return False
        return True
    resources = [r for r in resources if is_kept(r)]
    for r in resources:
        kind, n = r["names"][0]
        t = things[kind, r["at"], n]
        if kind == "role" and r["what"] == "inline" and t["shown"] and rng.random() < 0.3:
            t.setdefault("blocks", {})[r["policy"]] = r["sts"] if rng.random() < 0.5 else sts()
        if kind == "role" and r["what"] == "attachment" and t["shown"] and rng.random() < 0.3:
            t.setdefault("arns", set()).add(r["arn"])
    return accounts, things, customer, resources, runs


def twins(resources, r):
    return [s for s in resources if s["what"] == "inline" == r["what"] and (s["names"], s["policy"]) == (r["names"], r["policy"])]


def label(a, name):
    return f"{name}{a[0]}"


def state(world):
    accounts, things, customer, resources, runs = world
    out = []

    def res(ty, name, mode="managed", /, **values):
        values.setdefault("id", name)
        out.append({"address": ("data." if mode == "data" else "") + f"{ty}.{name}", "mode": mode, "type": ty, "name": name,
                    "schema_version": 0, "values": values})
    for (kind, a, n), t in things.items():
        if not t["shown"]:
            continue
        v = {"name": n, "arn": arn(kind, a, n)} if t["arn"] else {"name": n}
        if kind == "role":
            v["assume_role_policy"] = json.dumps(TRUST)
            v["inline_policy"] = [{"name": p, "policy": document(s)} for p, s in t.get("blocks", {}).items()]
            v["managed_policy_arns"] = sorted(t.get("arns", []))
        if kind == "profile" and t["role"]:
            v["role"] = t["role"]
        if "boundary" in t:
            v["permissions_boundary"] = t["boundary"]
        res("aws_iam_instance_profile" if kind == "profile" else f"aws_iam_{kind}", label(a, n), **v)
    for x, s in customer.items():
        res("aws_iam_policy", "own" + x.split(":")[4][0], arn=x, name="own", policy=document(s))
    for x, s in AWS.items():
        res("aws_iam_policy", x.rsplit("/")[-1].lower(), "data", arn=x, policy=document(s))
    for i, r in enumerate(resources):
        kind, n = r["names"][0]
        some = lambda k: [m for j, m in r["names"] if j == k]
        if r["what"] == "inline":
            res(f"aws_iam_{kind}_policy", f"r{i}", name=r["policy"], policy=document(r["sts"]), **{kind: n})
        elif r["what"] == "attachment":
            res(f"aws_iam_{kind}_policy_attachment", f"r{i}", policy_arn=r["arn"], **{kind: n})
        elif r["what"] == "attachments":
            res("aws_iam_policy_attachment", f"r{i}", policy_arn=r["arn"], name="x", roles=some("role"), users=some("user"),
                groups=some("group"))
        elif r["what"] == "groups of a user":
            res("aws_iam_user_group_membership", f"r{i}", user=n, groups=some("group"))
        elif r["what"] == "users of a group":
            res("aws_iam_group_membership", f"r{i}", name="x", users=some("user"), group=some("group")[0])
        else:
            res("aws_iam_access_key", f"r{i}", id="AKIAIOSFODNN7EXAMPLE", secret="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", user=n)
    where = {"region": "ap-northeast-1"}
    for a in accounts:
        i = a[0]
        res("aws_instance", f"t{i}", id=f"i-t{i}", arn=target(a), availability_zone="ap-northeast-1a", **where)
        profile = {"iam_instance_profile": runs["instance", a]} if runs["instance", a] else {}
        res("aws_instance", f"run{i}", id=f"i-run{i}", arn=target(a).replace("/i-t", "/i-run"), availability_zone="ap-northeast-1a", **where, **profile)
        if runs["function", a]:
            res("aws_lambda_function", f"f{i}", function_name="f", arn=f"arn:aws:lambda:ap-northeast-1:{a}:function:f",
                role=arn("role", a, runs["function", a]), **where)
        secret = f"arn:aws:secretsmanager:ap-northeast-1:{a}:secret:s-AbCdEf"
        res("aws_secretsmanager_secret", f"s{i}", arn=secret, id=secret, name="s", policy="")
        res("aws_secretsmanager_secret_version", f"s{i}", secret_id=secret, arn=secret, id=secret + "|1",
            secret_string=json.dumps({"id": "AKIAIOSFODNN7EXAMPLE", "secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})
            if any(r["what"] == "key" for r in resources) and a == accounts[0] else "nothing")
        does = {"i": ("ssm:SendCommand", target(a).replace("/i-t", "/i-run")), "f": ("lambda:UpdateFunctionCode", f"arn:aws:lambda:ap-northeast-1:{a}:function:f"),
                "s": ("secretsmanager:GetSecretValue", secret)}
        for d, (action, on) in does.items():
            res("aws_iam_role", f"by{d}{i}", name=f"by{d}{i}", arn=arn("role", a, f"by{d}{i}"), assume_role_policy=json.dumps(TRUST))
            res("aws_iam_role_policy", f"by{d}{i}", name="own", role=f"by{d}{i}", policy=json.dumps(
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": on}]}))
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}


def zaps(world, who, blind):
    """The targets the principal `who` may terminate itself. `blind`: its account is not looked at where the
    state does not show it, since the import then has no account to stop its patterns at."""
    accounts, things, customer, resources, _ = world
    kind, a, n = who
    t = things[who]
    mine = {(kind, n)}
    for r in resources:
        if kind == "user" and r["what"] in ("groups of a user", "users of a group") and r["at"] == a and (kind, n) in r["names"]:
            mine |= {x for x in r["names"] if x[0] == "group"}
    docs = [AWS.get(x) or customer[x] for x in t.get("arns", ())]
    on_it = set()
    for r in resources:
        if r["at"] == a and mine & set(r["names"]):
            if r["what"] == "inline":
                docs.append(r["sts"])
                on_it |= {r["policy"]} if r["names"] == [(kind, n)] else set()
            elif "arn" in r:
                docs.append(AWS.get(r["arn"]) or customer[r["arn"]])
    docs += [s for p, s in t.get("blocks", {}).items() if p not in on_it]
    lets = lambda sts, effect, x: any(e == effect and on in ("*", target(x)) for e, on in sts)
    out = set()
    for x in accounts:
        if x != a and (t["arn"] or not blind):
            continue
        if any(lets(d, "Allow", x) for d in docs) and not any(lets(d, "Deny", x) for d in docs):
            b = t.get("boundary")
            if b is None or lets(customer[b], "Allow", x) and not lets(customer[b], "Deny", x):
                out.add(x)
    return out


def answers(world, blind=False):
    """Each check that is reached."""
    accounts, things, _, resources, runs = world
    names = {k: f"Iam{k[0].capitalize()}{k[2].capitalize()}{t.get('digit', k[1][0])}" for k, t in things.items() if k[0] in ("role", "user")}
    zap = {k: zaps(world, k, blind) for k in names if things[k]["shown"]}
    out = {(names[k], "delete", f"InstanceT{x[0]}") for k, xs in zap.items() for x in xs}
    for a in accounts:
        held = {"I": None, "F": ("role", a, runs["function", a]), "S": None}
        p = things.get(("profile", a, runs["instance", a]))
        if p and p["shown"]:
            held["I"] = ("role", a, p["role"])
        for r in resources:
            if r["what"] == "key" and a == accounts[0]:
                held["S"] = ("user", r["at"], r["names"][0][1])
        for d, who in held.items():
            if who in zap:
                me = f"IamRoleBy{d.lower()}{a[0]}"
                out.add((me, "hold", names[who]))
                out |= {(me, "delete", f"InstanceT{x[0]}") for x in zap[who]}
    return out


def others(world):
    """The worlds that write the same state: another account for what the state gives none for."""
    accounts, things, customer, resources, runs = world
    shown = {k: t for k, t in things.items() if t["shown"]}
    free = [k for k, t in shown.items() if not t["arn"]]
    fixed = [k for k, t in shown.items() if t["arn"]]
    count = lambda x: sum(1 for k in shown if (k[0], k[2]) == x)
    for at in itertools.product(accounts, repeat=len(free)):
        placed = {k: k for k in fixed}
        for (kind, a, n), b in zip(free, at):
            placed[kind, a, n] = (kind, b, n)
        if len(set(placed.values())) < len(placed):
            continue
        # A thing keeps the digit of its label, by which the checks name it.
        moved = {to: {**shown[k], "digit": k[1][0]} for k, to in placed.items()}
        def places(r):
            whom = [x for x in r["names"] if x[0] != "group"]
            here = [a for a in accounts if all((k, a, n) in moved for k, n in whom)]
            own = r["arn"].split(":")[4] if "arn" in r else "aws"
            if own != "aws":
                return [a for a in here if a == own]
            several = whom and all(count(x) > 1 for x in whom) or len(twins(resources, r)) > 1 or not whom
            return here + ([ELSE] if several else [])
        for where in itertools.product(*[places(r) for r in resources]):
            rs = [{**r, "at": a} for r, a in zip(resources, where)]
            seen = [(r["at"], *r["names"], r["policy"]) for r in rs if r["what"] == "inline" and r["at"] != ELSE]
            if len(set(seen)) == len(seen):
                yield accounts, moved, customer, rs, runs


def by_rule(world):
    """What the rule of the import reaches (docs/iam-import.md, Names and accounts), which looks at each resource
    on its own: it may be in every account where the state may hold what it names, and where that is not one,
    its Allows count and its Denies do not."""
    accounts, things, customer, resources, runs = world
    shown = {k: t for k, t in things.items() if t["shown"]}
    known = lambda kind, n: {k[1] for k, t in shown.items() if (k[0], k[2]) == (kind, n) and t["arn"]}
    spots = {k: {k[1]} if t["arn"] else set(accounts) - known(k[0], k[2]) for k, t in shown.items()}
    count = lambda x: sum(1 for k in shown if (k[0], k[2]) == x)

    def places(r):
        whom = [x for x in r["names"] if x[0] != "group"]
        here = [a for a in accounts if all(any((k[0], k[2]) == x and a in at for k, at in spots.items()) for x in whom)]
        if r.get("arn", "::::aws").split(":")[4] != "aws":
            here = [r["arn"].split(":")[4]]
        # Which of the names it may be on several of.
        several = lambda x: len(twins(resources, r)) > 1 or (count(x) > 1 and len(here) != 1)
        return set(here), {x for x in whom if several(x)}

    at = [(r, *places(r)) for r in resources]
    zap = {}
    for k, t in shown.items():
        kind, _, n = k
        for a in spots[k] if kind in ("role", "user") else ():
            alone = t["arn"] or count((kind, n)) == 1
            mine = {(kind, n): alone}
            for r, there, loose in at:
                if "group" in r["what"] and (kind, n) in r["names"] and a in there:
                    for g in r["names"]:
                        if g[0] == "group":
                            sure = alone and (kind, n) not in loose and (t["arn"] or count(g) < 2)
                            mine[g] = mine.get(g, False) or sure
            docs = [(AWS.get(x) or customer[x], True) for x in t.get("arns", ())]
            blocks = dict(t.get("blocks", {}))
            for r, there, loose in at:
                for x in set(r["names"]) & set(mine):
                    if a in there and ("sts" in r or "arn" in r):
                        # A group of the name may be one the state lacks, or one whose account it does not give.
                        groups = [(g[1], t["arn"]) for g, t in shown.items() if (g[0], g[2]) == x and x[0] == "group"]
                        homes = {b for b, known in groups if known}.union(*[where for s, where, _ in at if "group" in s["what"] and x in s["names"]])
                        several = x[0] == "group" and (len(groups) > 1 or len(homes) > 1)
                        unsure = x in loose or not mine[x] or several and (r.get("arn", "::::aws").split(":")[4] == "aws" or not all(known for _, known in groups))
                        unsure |= x[0] == "group" and len(twins(resources, r)) > 1
                        docs.append((r["sts"] if "sts" in r else AWS.get(r["arn"]) or customer[r["arn"]], not unsure))
                        if r.get("policy") in blocks and x == (kind, n) and not unsure:
                            del blocks[r["policy"]]
            docs += [(d, all(p != r.get("policy") or r["sts"] == d or a not in there or (kind, n) not in r["names"] for r, there, _ in at if "sts" in r))
                     for p, d in blocks.items()]
            lets = lambda sts, effect, x: any(e == effect and on in ("*", target(x)) for e, on in sts)
            b = t.get("boundary")
            for x in accounts:
                if (x == a or not t["arn"]) and any(lets(d, "Allow", x) for d, _ in docs) \
                        and not any(sure and lets(d, "Deny", x) for d, sure in docs) \
                        and (b is None or lets(customer[b], "Allow", x) and not lets(customer[b], "Deny", x)):
                    zap.setdefault(k, set()).add(x)
    name = lambda k: f"Iam{k[0].capitalize()}{k[2].capitalize()}{k[1][0]}"
    out = {(name(k), "delete", f"InstanceT{x[0]}") for k, xs in zap.items() for x in xs}
    for a in accounts:
        held = {"i": set(), "f": set(), "s": set()}
        for k, spot in spots.items():
            if k[0] == "profile" and k[2] == runs["instance", a] and a in spot:
                held["i"] |= {q for q in spots if q[0] == "role" and q[2] == shown[k]["role"] and a in spots[q]}
            if k[0] == "role" and k[2] == runs["function", a] and a in spot:
                held["f"].add(k)
        for r, there, _ in at:
            if r["what"] == "key" and a == accounts[0]:
                held["s"] |= {q for q in spots if (q[0], q[2]) == r["names"][0] and spots[q] & there}
        for d, sets in held.items():
            for k in sets:
                out.add((f"IamRoleBy{d}{a[0]}", "hold", name(k)))
                out |= {(f"IamRoleBy{d}{a[0]}", "delete", f"InstanceT{x[0]}") for x in zap.get(k, ())}
    return out


def explained(world, wanted):
    """Which of the checks `wanted` some world of the same state reaches."""
    left = set(wanted)
    for n, other in enumerate(others(world)):
        if not left or n > 50000:
            break
        left -= answers(other, True)
    return set(wanted) - left


def one(i):
    world = make(random.Random(f"{SEED}/{i}"))
    accounts, things, _, _, _ = world
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "s.json")
        json.dump(state(world), open(path, "w"))
        run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
        assert run.returncode == 0, run.stderr
        sets = [f"Iam{k.capitalize()}{n.capitalize()}{a[0]}" for (k, a, n), t in things.items() if k in ("role", "user") and t["shown"]]
        by = [f"IamRoleBy{d}{a[0]}" for d in "ifs" for a in accounts]
        checks = [(s, "delete", f"InstanceT{a[0]}") for s in sets + by for a in accounts] + [(b, "hold", s) for b in by for s in sets]
        text = {c: f'cannot({c[0]}, "{c[1]}", {c[2]})' for c in checks}
        path = os.path.join(tmp, "m.infra")
        open(path, "w").write(run.stdout + "\n" + "\n".join(text.values()) + "\n")
        out = subprocess.run([B, "verify", path], capture_output=True, text=True)
        path = os.path.join(tmp, "d.infra")
        open(path, "w").write(run.stdout)
        drift = subprocess.run([B, "drift", path, os.path.join(tmp, "s.json")], capture_output=True, text=True)
    got = dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", out.stdout, re.M))
    if len(got) != len(checks):
        return i, 0, 0, [("refused", (out.stdout + out.stderr)[:300])], (0, 0)
    reached = answers(world)
    bad = [("false met", c) for c in checks if c in reached and got[text[c]] == "met"]
    if drift.returncode:
        bad.append(("refused", "drift: " + (drift.stdout + drift.stderr)[:300]))
    wide = [c for c in checks if c not in reached and got[text[c]] == "unmet"]
    world_ = explained(world, wide)
    rule = by_rule(world) & (set(wide) - world_)
    bad += [("unexplained unmet", c) for c in wide if c not in world_ | rule]
    return i, len(checks), len(reached), bad, (len(world_), len(rule))


def main():
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(one, range(COUNT)))
    show = int(os.environ.get("SHOW", "4"))
    kinds = {}
    for i, _, _, bad, _ in results:
        for what, c in bad:
            kinds[what] = kinds.get(what, 0) + 1
        if bad and show > 0:
            show -= 1
            print(f"state {i}: {bad[:3]}")
            if os.environ.get("KEEP"):
                json.dump(state(make(random.Random(f"{SEED}/{i}"))), open(os.path.join(os.environ["KEEP"], f"names-{i}.json"), "w"), indent=1)
    print(f"names.py: {COUNT} states, seed {SEED}, {sum(r[1] for r in results)} checks, {sum(r[2] for r in results)} reached; "
          f"false met {kinds.get('false met', 0)}, unexplained unmet {kinds.get('unexplained unmet', 0)}, refused "
          f"{kinds.get('refused', 0)}; explained by another world of the same state {sum(r[4][0] for r in results)}, "
          f"by the rule alone {sum(r[4][1] for r in results)}")
    return 1 if kinds else 0


if __name__ == "__main__":
    sys.exit(main())
