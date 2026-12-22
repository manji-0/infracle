"""keys.py [path/to/infracle] [count] [seed]: random key policies, grants and secrets against AWS's rules.

`admits` takes reach away, so an error in its import gives a false `met`. Each random Terraform state
has one KMS key with a policy, sometimes a grant, a secret of RDS that the key encrypts, and roles and
a user of the key's account and of another. The rules of AWS are written out here a second time, on
the JSON of the policies and without the import's action table:

  - in the key's account a principal acts when the key policy or a grant names it (or "*"), or when the
    key policy names the account and its own policy allows it;
  - of another account it needs its own policy and an entry for it, its account or "*"; or a grant;
  - a Deny on either side wins; one that lacks an Action or a Resource does nothing;
  - who may write the key policy may do everything, unless a Deny for everyone is all that is left:
    it goes with the policy it is in;
  - who may create a grant gives the key to a principal of its choice, which a Deny for everyone
    still binds;
  - the reader of the secret needs the secret and the key, as one principal.

A check the rules reach and the binary calls `met` fails the run. So does one the other way, but where
the import errs toward reachable on purpose, which `wide` writes out: it matches the two sides by deed
and not by action; it reads a principal the state lacks as its account, and what KMS allows to no other
account as allowed; whoever may create a grant reads a secret whose reader needs the key; whoever's own
policies allow kms:PutKeyPolicy lifts the Denies of the key policy; and a set of another account
needs no entry in the policy of such a secret.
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
COUNT = int(sys.argv[2]) if len(sys.argv) > 2 else 300
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 4242
HOME, FAR = "111111111111", "222222222222"
KEY = f"arn:aws:kms:ap-northeast-1:{HOME}:key/k1"
SECRET = f"arn:aws:secretsmanager:ap-northeast-1:{HOME}:secret:db-AbCdEf"
WHO = [("role", HOME, "a"), ("role", HOME, "b"), ("user", HOME, "u"), ("role", FAR, "f"), ("role", FAR, "g")]
READ, DELETE = ["kms:Decrypt", "kms:ReEncryptFrom"], ["kms:ScheduleKeyDeletion", "kms:DeleteImportedKeyMaterial"]
GET = "secretsmanager:GetSecretValue"
ACTIONS = [["kms:*"], ["kms:*", "secretsmanager:*"], ["kms:Decrypt"], READ, ["kms:ScheduleKeyDeletion"], DELETE, ["kms:PutKeyPolicy"],
           ["kms:CreateGrant"], ["kms:Encrypt"], ["kms:Decrypt*", "kms:Create*"]]


def arn(p):
    kind, account, name = p
    return f"arn:aws:iam::{account}:{kind}/{name}"


def glob(pattern, text):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), text, re.I) is not None


def covers(st, action):
    if "Action" in st:
        return any(glob(a, action) for a in st["Action"])
    return "NotAction" in st and not any(glob(a, action) for a in st["NotAction"])


def principals(rng, deny=False):
    named = [arn(rng.choice(WHO)) for _ in range(rng.randint(1, 2))]
    pool = [named, named, [f"arn:aws:iam::{HOME}:root"], [HOME], [f"arn:aws:iam::{FAR}:root"], ["*"]]
    if not deny:
        pool += [[f"arn:aws:iam::{HOME}:role/gone"], ["AIDAGONE"], None]
        p = rng.choice(WHO)
        if p[0] == "role":
            pool.append([f"arn:aws:sts::{p[1]}:assumed-role/{p[2]}/session"])
    return rng.choice(pool)


def statement(rng, effect):
    st = {"Effect": effect, "Resource": rng.choice(["*", "*", KEY])}
    who = principals(rng, effect == "Deny")
    st["Principal"] = {"Service": "logs.amazonaws.com"} if who is None else "*" if who == ["*"] else {"AWS": who}
    if rng.random() < 0.1:
        st["NotAction"] = rng.choice([["kms:Encrypt"], ["kms:Decrypt"]])
    else:
        st["Action"] = rng.choice(ACTIONS)
    if effect == "Deny" and rng.random() < 0.2:
        del st["Resource"]
    return st


def make(rng):
    policy = [statement(rng, "Allow") for _ in range(rng.randint(1, 3))]
    if rng.random() < 0.3:
        policy.append(statement(rng, "Deny"))
    own = {}
    for p in WHO:
        sts = []
        for _ in range(rng.randint(0, 2)):
            sts.append({"Effect": "Allow", "Action": rng.choice(ACTIONS + [[GET], [GET, "kms:Decrypt"]]), "Resource": "*"})
        if sts and rng.random() < 0.15:
            sts.append({"Effect": "Deny", "Action": rng.choice([READ, ["kms:*"], ["kms:CreateGrant"]]), "Resource": "*"})
        own[p] = sts
    grant = None
    if rng.random() < 0.3:
        grant = (rng.choice(WHO), rng.choice([["Decrypt"], ["CreateGrant"], ["Encrypt"], ["Decrypt", "CreateGrant"]]))
    secret = []
    if rng.random() < 0.5:
        secret.append({"Effect": "Allow", "Resource": "*", "Action": [GET],
                       "Principal": rng.choice(["*", {"AWS": arn(rng.choice(WHO))}, {"AWS": f"arn:aws:iam::{FAR}:root"}])})
    return policy, own, grant, secret


def state(model):
    policy, own, grant, secret = model
    doc = lambda s: json.dumps({"Version": "2012-10-17", "Statement": s})
    out = []

    def res(ty, name, values):
        values.setdefault("id", name)
        out.append({"address": f"{ty}.{name}", "mode": "managed", "type": ty, "name": name, "schema_version": 0,
                    "values": values})
    for p, sts in own.items():
        kind, _, name = p
        values = {"name": name, "arn": arn(p)}
        if kind == "role":
            values["assume_role_policy"] = doc([])
        res(f"aws_iam_{kind}", name, values)
        if sts:
            res(f"aws_iam_{kind}_policy", name, {"name": name, kind: name, "policy": doc(sts)})
    res("aws_kms_key", "k", {"arn": KEY, "key_id": "k1", "id": "k1", "policy": doc(policy)})
    if grant:
        res("aws_kms_grant", "g", {"key_id": "k1", "grantee_principal": arn(grant[0]), "operations": grant[1]})
    res("aws_secretsmanager_secret", "s", {"arn": SECRET, "name": "s", "kms_key_id": KEY,
                                           "policy": doc(secret) if secret else ""})
    res("aws_db_instance", "d", {
        "arn": f"arn:aws:rds:ap-northeast-1:{HOME}:db:d", "identifier": "d", "region": "ap-northeast-1",
        "availability_zone": "ap-northeast-1a", "multi_az": False, "engine": "postgres",
        "master_user_secret": [{"secret_arn": SECRET, "kms_key_id": KEY}]})
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}


ANYONE = ("anyone", "", "")


def names(st, p):
    """How a statement names `p`: "self", "account", "all" or None."""
    who = st["Principal"]
    if who == "*":
        return "all"
    best = None
    for w in who.get("AWS", []) if isinstance(who.get("AWS", []), list) else [who["AWS"]]:
        if p == ANYONE:
            continue
        if w == arn(p) or w == f"arn:aws:sts::{p[1]}:assumed-role/{p[2]}/session" and p[0] == "role":
            return "self"
        if w in (p[1], f"arn:aws:iam::{p[1]}:root"):
            best = "account"
    return best


def group(action):
    """The actions of the same deed."""
    return next((g for g in (READ, DELETE) if action in g), [action])


def may(model, p, action, policy, wide=False):
    """AWS's evaluation of one request of `p` on the key (or the secret) that has `policy`. `wide`: the
    places where the import errs toward reachable."""
    _, own, grant, _ = model
    # "Cross-account use: No" (AWS KMS permissions reference).
    if p != ANYONE and p[1] != HOME and action in DELETE + ["kms:PutKeyPolicy"] and not wide:
        return False
    mine = own.get(p, [])
    effective = [s for s in policy if s["Effect"] == "Allow" or ("Resource" in s and ("Action" in s or "NotAction" in s))]
    if any(s["Effect"] == "Deny" and covers(s, action) and names(s, p) for s in effective):
        return False
    if any(s["Effect"] == "Deny" and covers(s, action) for s in mine):
        return False
    given = group(action) if wide else [action]
    if policy is model[0] and grant and p == grant[0] and any(a.split(":")[1] in grant[1] for a in given):
        return True
    lets = lambda s: s["Effect"] == "Allow" and any(covers(s, a) for a in given)
    how = {names(s, p) for s in effective if lets(s)}
    if wide and p[1] == HOME and any(lets(s) and "GONE" in json.dumps(s).upper() for s in effective):
        how.add("account")
    allowed = any(lets(s) for s in mine)
    if p == ANYONE:
        return "all" in how
    if p[1] != HOME:
        return allowed and (bool(how - {None}) or wide and action == GET)
    if how & {"self", "all"}:
        return True
    return allowed and ("account" in how or not action.startswith("kms:"))


def reach(model, p, wide=False):
    """What an attacker that holds `p` reads and deletes, as `p` and as the anonymous caller."""
    policy, own, _, secret = model
    holds = [p, ANYONE]
    puts = any(may(model, x, "kms:PutKeyPolicy", policy, wide) for x in holds)
    mine = own.get(p, [])
    if wide and p[1] == HOME and any(s["Effect"] == "Allow" and covers(s, "kms:PutKeyPolicy") for s in mine):
        # Its own policies allow the rewrite, so it is read as lifting the Denies of the key policy.
        policy = [s for s in policy if s["Effect"] == "Allow"]
        model = (policy, *model[1:])
    if puts:
        # The new policy: everyone, and no Deny.
        policy = [{"Effect": "Allow", "Principal": "*", "Action": ["kms:*"], "Resource": "*"}]
        model = (policy, *model[1:])
    if any(may(model, x, "secretsmanager:PutResourcePolicy", secret) for x in holds):
        secret = [{"Effect": "Allow", "Principal": "*", "Action": ["secretsmanager:*"], "Resource": "*"}]
    lets = lambda x, a: may(model, x, a, policy, wide)
    uses = {x: any(lets(x, a) for a in READ) for x in holds}
    grants = [x for x in holds if lets(x, "kms:CreateGrant")]
    # The grantee is a principal of the caller's choice: one that no Deny but one for everyone binds.
    free = any(not any(s["Effect"] == "Deny" and "Resource" in s and s["Principal"] == "*" and covers(s, a)
                       for s in policy) for a in READ)
    opened = any((uses[x] or grants and granted(model, x)) and may(model, x, GET, secret, wide) for x in holds)
    return {("read", "KmsKeyK"): any(uses.values()) or bool(grants) and free,
            ("delete", "KmsKeyK"): any(lets(x, a) for x in holds for a in DELETE),
            ("read", "SecretsmanagerSecretS"): opened or wide and bool(grants) and free}


def granted(model, p):
    """A grant to `p` works: no Deny of its own or of the key policy binds the use."""
    denies = [s for s in model[0] if s["Effect"] == "Deny" and "Resource" in s and names(s, p)]
    denies += [s for s in model[1].get(p, []) if s["Effect"] == "Deny"]
    return p != ANYONE and any(not any(covers(s, a) for s in denies) for a in READ)


def main():
    rng = random.Random(SEED)
    checks = reached = purpose = 0
    bad = []
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(COUNT):
            model = make(rng)
            path = os.path.join(tmp, "s.json")
            json.dump(state(model), open(path, "w"))
            run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
            assert run.returncode == 0, run.stderr
            want = {}
            for p in WHO:
                name = f"Iam{p[0].capitalize()}{p[2].upper()}"
                wide = reach(model, p, True)
                for at, v in reach(model, p).items():
                    want[f'cannot({name}, "{at[0]}", {at[1]})'] = (v, wide[at])
            path = os.path.join(tmp, "m.infra")
            open(path, "w").write(run.stdout + "\n" + "\n".join(want) + "\n")
            out = subprocess.run([B, "verify", path], capture_output=True, text=True)
            got = dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", out.stdout, re.M))
            assert len(got) == len(want), out.stdout + out.stderr
            for c, (v, wide) in want.items():
                checks += 1
                reached += v
                purpose += wide and not v and got[c] == "unmet"
                if v and got[c] == "met":
                    bad.append(("false met", i, c, model))
                if not v and not wide and got[c] == "unmet":
                    bad.append(("wider", i, c, model))
    bad.sort(key=lambda x: x[0])
    for what, i, c, model in bad[:int(os.environ.get("SHOW", "6"))]:
        print(f"{what}: state {i} {c}\n  key " + json.dumps(model[0]) + f"\n  own {model[1]}\n  grant {model[2]} secret {model[3]}")
    n = sum(1 for x in bad if x[0] == "false met")
    print(f"keys.py: {COUNT} states, seed {SEED}, {checks} checks, {reached} reached by AWS's rules; false met {n}; "
          f"wider than the rules {purpose} on purpose and {len(bad) - n} otherwise")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
