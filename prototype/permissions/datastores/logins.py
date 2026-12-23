"""logins.py [path/to/infracle] [count] [seed]: random secrets, databases and policies against AWS's rules.

What a secret unlocks, what a restore gives and what the Data API needs (docs/data-policies.md, Decisions
9 and 10) all take reach away when they are read wrong, so an error gives a false `met`. Each random world
has two databases (an instance and an Aurora cluster), an IAM user with an access key, two secrets, and
three principals of the databases' account and one of another. What a secret really holds is drawn first;
then what the state shows of it: its value, two values, a null, no version, a rotated value, an ARN or a
`secret_id` known only after apply. The rules of AWS are written out here without the import's table:

  - a role that may write its own policies allows itself everything, within its boundary; without one it
    holds each principal of its account;
  - a role whose trust names another of its account is assumed by it, unless a boundary leaves that out;
  - in one account a request needs an Allow of the principal or of the secret's policy; across accounts
    both; a Deny on either side wins;
  - a secret whose policy names "*" is read by a principal of the attacker's own account;
  - a permissions boundary limits what the principal's own policies allow, and what a secret's policy
    allows a role; it limits neither a user nor a role session the policy names by its ARN;
  - who reads a secret holds what it really holds: a login of a database, or the user's access key;
  - who holds a login, resets the master password, or connects as a database user reads and writes;
  - an Oracle CDB in the multi-tenant configuration has tenant databases, whose master password
    ModifyTenantDatabase resets, of the database or of a copy; the state may not say it is in one;
  - who restores a database makes a copy under a name and a resource id of its own, and reads it when it
    resets that copy's password, connects to it, or, for Oracle, reads the secret RDS makes for it;
  - the Data API needs ExecuteStatement on the cluster and, for the same principal, GetSecretValue on a
    secret that holds a login of it.

A check these rules reach and the binary calls `met` fails the run. The other way it fails unless `wide`
reaches it too: the same rules with a state's silence read as "may", and with the places where the import
errs on purpose. There a Deny is left out, since the import reads one only where it covers every action of
a deed; a copy may have been restored by another principal of the account; and a secret the state does
not have may hold a login for the Data API.
"""
import json
import os
import random
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "../../../target/release/infracle"))
COUNT = int(sys.argv[2]) if len(sys.argv) > 2 else 400
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 4242
HOME, FAR = "111111111111", "222222222222"
R = "ap-northeast-1"
A, U, C, F = ("role", HOME, "a"), ("user", HOME, "u"), ("role", HOME, "c"), ("role", FAR, "f")
WHO = [A, C, U, F]
GET, SHARE, CREATE = (f"secretsmanager:{x}" for x in ("GetSecretValue", "PutResourcePolicy", "CreateSecret"))
RESTORE = {"one": "rds:RestoreDBInstanceFromDBSnapshot", "two": "rds:RestoreDBClusterFromSnapshot"}
RESET = {"one": "rds:ModifyDBInstance", "two": "rds:ModifyDBCluster"}
TENANT = "rds:ModifyTenantDatabase"
CONNECT, QUERY = "rds-db:connect", "rds-data:ExecuteStatement"
SELF = "iam:PutRolePolicy"
DBS = ["one", "two"]
DECL = {"one": "DbInstanceOne", "two": "RdsClusterTwo"}
DB_ARN = {"one": f"arn:aws:rds:{R}:{HOME}:db:one", "two": f"arn:aws:rds:{R}:{HOME}:cluster:two"}
RID = {"one": "db-ONEONEONE", "two": "cluster-TWOTWOTWO"}
COPY = {"one": f"arn:aws:rds:{R}:{HOME}:db:%s", "two": f"arn:aws:rds:{R}:{HOME}:cluster:%s"}
SNAPSHOT = {"one": f"arn:aws:rds:{R}:{HOME}:snapshot:nightly", "two": f"arn:aws:rds:{R}:{HOME}:cluster-snapshot:nightly"}
MADE = f"arn:aws:secretsmanager:{R}:{HOME}:secret:rds!db-new-QwErTy"
PASSWORD = {"one": "fake-password-one", "two": "fake-password-two"}
HOST = {"one": f"one.fake00.{R}.rds.amazonaws.com", "two": f"two.cluster-fake00.{R}.rds.amazonaws.com"}
KEY_ID, KEY_SECRET = "AKIAFAKEFAKEFAKEFAKE", "fakefakefakefakefakefakefakefakefakefake"


def arn(p):
    return f"arn:aws:iam::{p[1]}:{p[0]}/{p[2]}"


def session(p):
    return f"arn:aws:sts::{p[1]}:assumed-role/{p[2]}/one"


def glob(pattern, text, flags=0):
    body = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(body, text, flags) is not None


def secret_arn(name, account):
    return f"arn:aws:secretsmanager:{R}:{account}:secret:{name}-AbCdEf"


# ---- the world ------------------------------------------------------------------------------------------

def value(rng):
    """A value and what it really holds: logins of databases, or "key", the user's access key."""
    db = rng.choice(DBS)
    other = {"host": HOST[db], "username": "report", "password": "fake-of-another-user"}
    two = DBS[1 - DBS.index(db)]
    mixed = {"DB_HOST": HOST[db], "DB_PASSWORD": "fake-of-another-user", "REPORT_PASSWORD": PASSWORD[two]}
    return rng.choice([
        (PASSWORD[db], {db}), (json.dumps({"password": PASSWORD[db]}), {db}),
        (json.dumps({"host": HOST[db], "username": "app", "password": PASSWORD[db]}), {db}),
        (f"postgres://app:{PASSWORD[db]}@db.internal/x", {db}), (json.dumps(other), {db}),
        (json.dumps({"id": KEY_ID, "secret": KEY_SECRET}), {"key"}),
        (json.dumps({"token": "abc"}), set()), (json.dumps({"host": "api.example.test"}), set()),
        (json.dumps({"one": PASSWORD["one"], "two": PASSWORD["two"]}), {"one", "two"}),
        # One value with the settings of a whole application: an address or a key explains one credential.
        (json.dumps(dict(mixed, DB_PASSWORD=PASSWORD[db])), set(DBS)), (json.dumps(mixed), set(DBS)),
        ("".join(f"{k}={v}\n" for k, v in mixed.items()), set(DBS)),
        (json.dumps({"id": KEY_ID, "secret": KEY_SECRET, "db_password": PASSWORD[db]}), {"key", db}),
    ])


def make(rng):
    w = {"db": {}, "secrets": {}, "own": {}, "boundary": {}, "engine": rng.choice(["postgres", "postgres", "oracle-ee", "oracle-ee-cdb", "oracle-ee-cdb"]),
         "tenants": rng.choice([True, None, False])}
    for d in DBS:
        # The state gives the password, does not, or RDS keeps it in a secret whose ARN it may not give.
        w["db"][d] = {"password": rng.choice(["shown", "shown", "hidden", "managed", "managed-null"]),
                      "address": rng.random() < 0.8, "rid": rng.random() < 0.8}
    for s in ("s", "t"):
        account = rng.choice([HOME, HOME, HOME, FAR])
        show = rng.choice(["shown", "shown", "shown", "two", "null", "none", "rotated", "no-arn", "no-id"])
        x = {"account": account, "show": show, "values": [value(rng)], "policy": []}
        if show == "two":
            x["values"].append(value(rng))
        if show == "rotated":
            x["old"] = value(rng)
        if rng.random() < 0.4:
            p = rng.choice(WHO)
            who = [arn(p), f"arn:aws:iam::{p[1]}:root", "*"] + ([session(p)] * 2 if p[0] == "role" else [])
            effect = rng.choice(["Allow", "Allow", "Allow", "Deny"])
            x["policy"].append({"Effect": effect, "Principal": rng.choice(who), "Action": [rng.choice([GET, GET, SHARE])],
                                "Resource": ["*"]})
        w["secrets"][s] = x
    # RDS manages at most the password it made, so no other secret holds that of a managed database.
    names = [secret_arn(s, w["secrets"][s]["account"]) for s in ("s", "t")]
    secrets = ["*", *names, names[0][:-6] + "??????", f"arn:aws:secretsmanager:*:{HOME}:secret:rds!*",
               managed("one"), managed("two")]
    copies = ["*", COPY["one"] % "copy-*", COPY["two"] % "*", DB_ARN["one"], DB_ARN["two"]]
    users = ["*", f"arn:aws:rds-db:{R}:{HOME}:dbuser:{RID['one']}/app", f"arn:aws:rds-db:*:*:dbuser:*/app",
             f"arn:aws:rds-db:{R}:{HOME}:dbuser:cluster-*/app"]
    pool = [([GET], secrets), ([GET], secrets), ([GET, CREATE], secrets), ([SHARE], secrets), ([CREATE], ["*"]),
            (list(RESTORE.values()), ["*", SNAPSHOT["one"], SNAPSHOT["two"]]), ([RESTORE["one"], CREATE], ["*"]), ([RESTORE["one"], CREATE, GET], ["*"]),
            (list(RESET.values()), copies), ([TENANT], copies), ([CONNECT], users), ([QUERY], ["*", DB_ARN["two"]])]

    def statement(effect):
        actions, resources = rng.choice(pool)
        return {"Effect": effect, "Action": actions, "Resource": [rng.choice(resources)]}
    for p in WHO:
        w["own"][p] = [statement("Allow") for _ in range(rng.randint(0, 3))]
        if w["own"][p] and rng.random() < 0.25:
            w["own"][p].append(statement("Deny"))
        if rng.random() < 0.25:
            w["boundary"][p] = [statement("Allow") for _ in range(rng.randint(1, 3))]
        # A role that writes its own policies, within its boundary or with one that shuts this out.
        if p[0] == "role" and rng.random() < 0.08:
            w["own"][p].append({"Effect": "Allow", "Action": [SELF], "Resource": [arn(p)]})
            if p in w["boundary"] and rng.random() < 0.8:
                w["boundary"][p].append({"Effect": "Allow", "Action": [SELF], "Resource": ["*"]})
    w["join"] = rng.random() < 0.3
    return w


def managed(d):
    return f"arn:aws:secretsmanager:{R}:{HOME}:secret:rds!{d}-0000-XyZaBc"


def state(w):
    doc = lambda s: json.dumps({"Version": "2012-10-17", "Statement": s})
    out = []

    def res(ty, name, values):
        values.setdefault("id", name)
        out.append({"address": f"{ty}.{name}", "mode": "managed", "type": ty, "name": name, "schema_version": 0,
                    "values": values})
    for p in WHO:
        kind, account, name = p
        values = {"name": name, "arn": arn(p), "unique_id": f"ID{name}"}
        if kind == "role":
            trust = [{"Effect": "Allow", "Principal": {"AWS": arn(A)}, "Action": "sts:AssumeRole"}]
            values["assume_role_policy"] = doc(trust if p == C and w["join"] else [])
        if p in w["boundary"]:
            at = f"arn:aws:iam::{account}:policy/limit-{name}"
            values["permissions_boundary"] = at
            res("aws_iam_policy", f"limit_{name}", {"arn": at, "name": f"limit-{name}", "policy": doc(w["boundary"][p])})
        res(f"aws_iam_{kind}", name, values)
        res(f"aws_iam_{kind}_policy", name, {"name": name, kind: name, "policy": doc(w["own"][p])})
    res("aws_iam_access_key", "u", {"user": "u", "id": KEY_ID, "secret": KEY_SECRET})
    for d in DBS:
        x = w["db"][d]
        values = {"arn": DB_ARN[d], "id": d, "region": R, "engine": w["engine"] if d == "one" else "aurora-postgresql"}
        if d == "one":
            values.update(identifier=d, availability_zone=R + "a", address=HOST[d] if x["address"] else None,
                          resource_id=RID[d] if x["rid"] else None, multi_tenant=w["tenants"])
        else:
            values.update(cluster_identifier=d, endpoint=HOST[d] if x["address"] else None,
                          cluster_resource_id=RID[d] if x["rid"] else None)
        if x["password"] == "shown":
            values["password" if d == "one" else "master_password"] = PASSWORD[d]
        if x["password"].startswith("managed"):
            values["manage_master_user_password"] = True
            values["master_user_secret"] = [{"secret_arn": managed(d), "secret_status": "active"}] if x["password"] == "managed" else []
        res("aws_db_instance" if d == "one" else "aws_rds_cluster", d, values)
    res("aws_rds_cluster_instance", "m", {"cluster_identifier": "two", "identifier": "two-m", "region": R,
                                          "availability_zone": R + "a", "arn": f"arn:aws:rds:{R}:{HOME}:db:two-m"})
    for s, x in w["secrets"].items():
        at, show = secret_arn(s, x["account"]), x["show"]
        policy = [dict(st, Principal=st["Principal"] if st["Principal"] == "*" else {"AWS": st["Principal"]}) for st in x["policy"]]
        res("aws_secretsmanager_secret", s, {"arn": None if show == "no-arn" else at, "id": None if show == "no-arn" else at,
                                             "name": s, "region": R, "policy": doc(policy) if policy else ""})
        texts = [v[0] for v in x["values"]]
        if show == "rotated":
            texts = [x["old"][0]]
            res("aws_secretsmanager_secret_rotation", s, {"secret_id": at})
        if show == "null":
            texts = [None]
        for i, text in enumerate([] if show == "none" else texts):
            named = None if show in ("no-arn", "no-id") else at
            res("aws_secretsmanager_secret_version", f"{s}{i}", {"secret_id": named, "arn": named, "secret_string": text})
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}


# ---- what the secrets hold --------------------------------------------------------------------------------

def really(w, decided=True):
    """What each secret holds, by its ARN. `decided`: without what Decision 9 leaves out by its own words, a
    second copy of a login, whose place is proven, in a secret whose value the state does not show."""
    out = {}
    placed = shows(w)[2] if decided else set()
    for s, x in w["secrets"].items():
        held = {h for h in set().union(*(v[1] for v in x["values"])) if h == "key" or valid(w, h, x["values"])}
        out[secret_arn(s, x["account"])] = held - placed if x["show"] in SILENT else held
    for d in DBS:
        if w["db"][d]["password"].startswith("managed"):
            out[managed(d)] = {d}
    return out


def valid(w, d, values):
    """The password drawn for `d` is its own unless RDS made another; another user's always is."""
    return not w["db"][d]["password"].startswith("managed") or any("another-user" in v[0] and HOST[d] in v[0] for v in values)


SILENT = ("null", "none", "rotated", "no-arn", "no-id")


def shows(w):
    """What the state shows: the values of each secret, what they hold, and the logins whose place it proves."""
    shown, text = {}, {}
    loose = [v for x in w["secrets"].values() if x["show"] in ("no-arn", "no-id") for v in x["values"]]
    for s, x in w["secrets"].items():
        show = x["show"]
        text[s] = {"null": [], "none": [], "rotated": [x.get("old")]}.get(show, x["values"]) + loose
        shown[s] = set().union(set(), *(v[1] for v in text[s]))
    placed = {d for d in DBS if w["db"][d]["password"].startswith("managed")}
    placed |= {d for d in DBS if w["db"][d]["password"] == "shown" and any(PASSWORD[d] in v[0] for t in text.values() for v in t)}
    if any("key" in x for x in shown.values()):
        placed.add("key")
    return shown, text, placed


def may_hold(w):
    """What each secret may hold as far as the state shows."""
    shown, text, placed = shows(w)
    out = {}
    for s, x in w["secrets"].items():
        held = set(shown[s])
        if x["show"] in SILENT:
            held |= set(DBS + ["key"]) - placed
        # A text the state cannot rule out: that of a database whose password it does not give.
        if any(len(t) >= 8 for v in text[s] for t in re.findall(r"[^\s\"{},:]+", v[0])):
            held |= {d for d in DBS if w["db"][d]["password"] == "hidden"}
        # A password that matches none of the state's.
        if any(d in shown[s] and w["db"][d]["password"] != "shown" for d in DBS):
            held |= set(DBS + ["key"]) - placed
        out[secret_arn(s, x["account"])] = held
    for d in DBS:
        if w["db"][d]["password"].startswith("managed"):
            out[managed(d)] = {d}
    return out


# ---- the rules of AWS ------------------------------------------------------------------------------------------

def says(statements, effect, action, resource):
    return any(st["Effect"] == effect and any(glob(a, action, re.I) for a in st["Action"]) and
               any(glob(r, resource) for r in st["Resource"]) for st in statements)


ALL = [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]


def may(w, p, action, resource, policy=(), account=HOME, wide=False):
    """One request of `p`."""
    own, limit = ALL if p in w["free"] else w["own"][p], w["boundary"].get(p)
    if not wide:
        if says(own, "Deny", action, resource):
            return False
        if any(names(st, p) and says([st], "Deny", action, resource) for st in policy):
            return False
    inside = limit is None or says(limit, "Allow", action, resource)
    if wide and limit is not None and not inside:
        # The import reads a boundary by deed: another action of the same deed keeps this one.
        same = [[GET, SHARE]] + [[*resets(w, d), CONNECT, QUERY] for d in DBS]
        inside = any(any(glob(a, x, re.I) for a in st["Action"]) for g in same if action in g for x in g for st in limit)
    mine = says(own, "Allow", action, resource) and inside
    hits = {names(st, p) for st in policy if says([st], "Allow", action, resource)} - {None}
    if account and p[1] != account:
        return mine and bool(hits)
    if "session" in hits or "user" in hits:
        return True
    return mine or bool(hits & {"role", "all"}) and inside


def names(st, p):
    who = st["Principal"]
    if who == "*":
        return "all"
    if who == arn(p):
        return p[0]
    if p[0] == "role" and who == session(p):
        return "session"
    return "account" if who == f"arn:aws:iam::{p[1]}:root" else None


def outsider(action, at, policy, wide):
    """A principal of an account of the attacker's own, which only "*" names."""
    named = [st for st in policy if st["Principal"] == "*"]
    return says(named, "Allow", action, at) and (wide or not says(named, "Deny", action, at))


def reach(w, start, wide=False, decided=True):
    holds, logins = {start}, set()
    writes = lambda p: says(w["own"][p], "Allow", SELF, arn(p)) and (
        p not in w["boundary"] or says(w["boundary"][p], "Allow", SELF, arn(p)))
    # Where one role of an account may be granted rights, the import reads each set of it as granted them.
    w = dict(w, boundary=dict(w["boundary"]), free={p for p in WHO if wide and any(q[1] == p[1] and says(w["own"][q], "Allow", SELF, arn(q)) for q in WHO)})
    contents = may_hold(w) if wide else really(w, decided)
    policies = {secret_arn(s, x["account"]): (x["policy"], x["account"]) for s, x in w["secrets"].items()}
    if wide:
        # A secret with no ARN is in no account the state names, and the policy of one RDS made is not known.
        policies.update({secret_arn(s, x["account"]): (x["policy"], None) for s, x in w["secrets"].items() if x["show"] == "no-arn"})
        policies.update({managed(d): ((), None) for d in DBS})

    def reads(p, at):
        policy, account = policies.get(at, ((), HOME))
        # The secret RDS makes under an ARN the state does not give may have any of these.
        unsaid = wide and any(at == managed(d) and w["db"][d]["password"] == "managed-null" for d in DBS)
        return any(may(w, p, a, x, policy, account, wide) for a in ([GET, SHARE] if unsaid else [GET])
                   for x in ([managed("one"), managed("two")] if unsaid else [at]))
    for _ in range(6):
        for p in [p for p in holds if writes(p)]:
            w["free"].add(p)
            if p not in w["boundary"]:
                # Everything in its account: each principal there, without its boundary and its Denies.
                mine = {q for q in WHO if q[1] == p[1]}
                holds |= mine
                w["free"] |= mine
                w["boundary"] = {q: b for q, b in w["boundary"].items() if q not in mine}
        # C's trust names A by its ARN, which is enough in one account, and no boundary here allows sts.
        if w["join"] and A in holds and A not in w["boundary"]:
            holds.add(C)
        for at in contents:
            policy, account = policies.get(at, ((), HOME))
            if outsider(SHARE, at, policy, wide) or any(may(w, p, SHARE, at, policy, account, wide) for p in holds):
                # The policy it writes names the caller's session or user, whom no boundary then limits; a
                # Deny of its own still does.
                lets = [{"Effect": "Allow", "Principal": x, "Action": ["*"], "Resource": ["*"]}
                        for p in holds for x in ([arn(p), session(p)] if p[0] == "role" else [arn(p)])]
                policies[at] = (lets + [dict(lets[0], Principal="*")], account)
            if outsider(GET, at, policies.get(at, ((), HOME))[0], wide) or any(reads(p, at) for p in holds):
                logins |= contents[at] - {"key"}
                if "key" in contents[at]:
                    holds.add(U)
    out = {}
    for d in DBS:
        # The state gives no resource id: the import matches any.
        ids = [RID[d]] + (["db-X", "cluster-X", RID["one"], RID["two"]] if wide and not w["db"][d]["rid"] else [])
        user = [f"arn:aws:rds-db:{R}:{HOME}:dbuser:{i}/app" for i in ids]
        full = d in logins
        full |= any(p[1] == HOME and (any(may(w, p, a, DB_ARN[d], wide=wide) for a in resets(w, d)) or any(may(w, p, CONNECT, u, wide=wide) for u in user))
                    for p in holds)
        if d == "two":
            usable = lambda p: any(d in contents[at] and reads(p, at) for at in contents) or wide and asks_elsewhere(w, p)
            full |= any(p[1] == HOME and may(w, p, QUERY, DB_ARN[d], wide=wide) and usable(p) for p in holds)
        out["read", d] = full or copied(w, holds, d, wide)
        out["write", d] = full
    return out


def resets(w, d):
    """The actions that set a master password of the database, or of a copy of it."""
    tenants = d == "one" and w["engine"].startswith("oracle") and w["engine"].endswith("-cdb") and w["tenants"] is not False
    return [RESET[d]] + [TENANT] * tenants


def asks_elsewhere(w, p):
    """It may ask for a secret, whatever the answer: the import reads the Allow alone."""
    return p in w["free"] or any(st["Effect"] == "Allow" and GET in st["Action"] for st in w["own"][p]) or any(
        x["policy"] and x["policy"][0]["Effect"] == "Allow" for x in w["secrets"].values())


def copied(w, holds, d, wide):
    oracle = d == "one" and w["engine"].startswith("oracle")
    if wide:
        # The import reads who restores by its own policies alone, and a boundary that leaves one way into a
        # copy open as leaving each of them.
        ways = [CONNECT, *RESET.values(), *resets(w, d), *([GET, SHARE] if oracle else [])]
        shut = {p for p, limit in w["boundary"].items() if not any(glob(a, x, re.I) for st in limit for a in st["Action"] for x in ways)}
        holds, w = holds - shut, dict(w, boundary={})
    home = [p for p in WHO if p[1] == HOME and (wide or p in holds)]
    makers = [p for p in home if may(w, p, RESTORE[d], SNAPSHOT[d], wide=wide)]
    # Either restore, of the other kind too: an instance of a cluster snapshot is an Aurora one.
    if wide:
        makers = [p for p in home if any(may(w, p, r, s, wide=True) for r in RESTORE.values() for s in SNAPSHOT.values())]
    if not makers:
        return False
    for p in (p for p in holds if p[1] == HOME):
        kinds = DBS if wide else [d]
        for k in kinds:
            for name in ("copy-1", "zz", "one", "two") if wide else ("copy-1", "zz"):
                if any(may(w, p, a, COPY[k] % name, wide=wide) for a in (resets(w, d) if k == d else [RESET[k]])):
                    return True
            new = {"one": "db-NEWNEW", "two": "cluster-NEWNEW"}[k]
            if may(w, p, CONNECT, f"arn:aws:rds-db:{R}:{HOME}:dbuser:{new}/app", wide=wide):
                return True
        # The import takes the ARN of any secret RDS makes for one the copy may have.
        for made in (MADE, managed("one"), managed("two")) if wide else (MADE,):
            if oracle and any(may(w, m, CREATE, x, wide=wide) for m in makers for x in {made, MADE, *([managed("one"), managed("two")] if wide else [])}):
                if may(w, p, GET, made, wide=wide) or may(w, p, SHARE, made, wide=wide):
                    return True
    return False


def main():
    rng = random.Random(SEED)
    checks = reached = purpose = 0
    left = set()
    bad = []
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(COUNT):
            w = make(rng)
            path = os.path.join(tmp, "s.json")
            json.dump(state(w), open(path, "w"))
            run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
            assert run.returncode == 0, run.stderr
            assert "fake-" not in run.stdout + run.stderr and KEY_SECRET not in run.stdout, "a value is printed"
            want = {}
            for p in WHO:
                name = f"Iam{p[0].capitalize()}{p[2].upper()}"
                wide, every = reach(w, p, True), reach(w, p, decided=False)
                for at, v in reach(w, p).items():
                    want[f'cannot({name}, "{at[0]}", {DECL[at[1]]})'] = (v, wide[at], every[at])
            path = os.path.join(tmp, "m.infra")
            open(path, "w").write(run.stdout + "\n" + "\n".join(want) + "\n")
            out = subprocess.run([B, "verify", path], capture_output=True, text=True)
            got = dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", out.stdout, re.M))
            assert len(got) == len(want), out.stdout + out.stderr
            for c, (v, wide, every) in want.items():
                checks += 1
                if every and not v and got[c] == "met":
                    left.add((i, c))
                    continue
                reached += v
                purpose += wide and not v and got[c] == "unmet"
                if v and got[c] == "met":
                    bad.append(("false met", i, c, w, run.stdout))
                if not v and not wide and got[c] == "unmet":
                    bad.append(("wider", i, c, w, run.stdout))
    bad.sort(key=lambda x: x[0])
    for what, i, c, w, text in bad[:int(os.environ.get("SHOW", "3"))]:
        print(f"{what}: state {i} {c}\n" + "\n".join(f"  {k}: {v}" for k, v in w.items()))
        if os.environ.get("MODEL"):
            print(text)
    n = sum(1 for x in bad if x[0] == "false met")
    print(f"logins.py: {COUNT} states, seed {SEED}, {checks} checks, {reached} reached by AWS's rules; false met {n}; "
          f"wider than the rules {purpose} on purpose and {len(bad) - n} otherwise; "
          f"left out by the words of Decision 9 {len(left)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
