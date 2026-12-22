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

A role may also write its own policies, so that it holds every principal of its account, each with every
right and none of its own Denies; a role of the key's account may assume one of the other; and the
secret is in either account. Here too the import errs on purpose: where one role of an account can do
that, each set of the account is read as allowed to use a key, and such a secret, of the other account.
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
SECRET = "arn:aws:secretsmanager:ap-northeast-1:%s:secret:db-AbCdEf"
SELF, JOIN = "iam:PutRolePolicy", "sts:AssumeRole"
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
    for p in WHO:
        if p[0] == "role" and rng.random() < 0.12:
            own[p].append({"Effect": "Allow", "Action": [SELF], "Resource": arn(p)})
        if p in WHO[:2] and rng.random() < 0.25:
            own[p].append({"Effect": "Allow", "Action": [JOIN], "Resource": arn(WHO[3])})
    return policy, own, grant, secret, rng.choice([HOME, HOME, FAR])


def can(statements, action):
    return any(st["Effect"] == "Allow" and covers(st, action) for st in statements)


def state(model):
    policy, own, grant, secret, at = model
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
            joins = [arn(q) for q in WHO[:2] if p == WHO[3] and can(own[q], JOIN)]
            values["assume_role_policy"] = doc([{"Effect": "Allow", "Principal": {"AWS": joins}, "Action": JOIN}] if joins else [])
        res(f"aws_iam_{kind}", name, values)
        if sts:
            res(f"aws_iam_{kind}_policy", name, {"name": name, kind: name, "policy": doc(sts)})
    res("aws_kms_key", "k", {"arn": KEY, "key_id": "k1", "id": "k1", "policy": doc(policy)})
    if grant:
        res("aws_kms_grant", "g", {"key_id": "k1", "grantee_principal": arn(grant[0]), "operations": grant[1]})
    res("aws_secretsmanager_secret", "s", {"arn": SECRET % at, "name": "s", "kms_key_id": KEY,
                                           "policy": doc(secret) if secret else ""})
    res("aws_db_instance", "d", {
        "arn": f"arn:aws:rds:ap-northeast-1:{HOME}:db:d", "identifier": "d", "region": "ap-northeast-1",
        "availability_zone": "ap-northeast-1a", "multi_az": False, "engine": "postgres",
        "master_user_secret": [{"secret_arn": SECRET % at, "kms_key_id": KEY}]})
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


class World:
    """A state, as an attacker changes it: the two policies, and the roles whose own policies it wrote."""

    def __init__(self, model, wide):
        self.key, self.own, self.grant, self.secret, self.at = model
        self.free = set()
        # The accounts where some role writes itself a policy: each of their sets may be given one.
        self.granted = {p[1] for p in WHO if wide and can(self.own[p], SELF)}

    def statements(self, p, home):
        """What the policies of `p` itself say to a request in the account `home`."""
        mine = self.own.get(p, [])
        if p not in self.free:
            far = p[1] in self.granted and p[1] != home
            return mine + [{"Effect": "Allow", "Action": READ + ["secretsmanager:*"]}] if far else mine
        return [{"Effect": "Allow", "Action": ["*"]}]


def may(w, p, action, wide=False, granted=False):
    """AWS's evaluation of one request of `p` on the key or, by the action's name, on the secret. `wide`:
    the places where the import errs toward reachable. `granted`: a grant gives `p` the action."""
    kms = action.startswith("kms:")
    policy, home = (w.key, HOME) if kms else (w.secret, w.at)
    # "Cross-account use: No" (AWS KMS permissions reference).
    if p != ANYONE and p[1] != home and action in DELETE + ["kms:PutKeyPolicy"] and not wide:
        return False
    mine = w.statements(p, home)
    effective = [s for s in policy if s["Effect"] == "Allow" or ("Resource" in s and ("Action" in s or "NotAction" in s))]
    if any(s["Effect"] == "Deny" and covers(s, action) and names(s, p) for s in effective):
        return False
    if any(s["Effect"] == "Deny" and covers(s, action) for s in mine):
        return False
    given = group(action) if wide else [action]
    if granted or kms and w.grant and p == w.grant[0] and any(a.split(":")[1] in w.grant[1] for a in given):
        return True
    lets = lambda s: s["Effect"] == "Allow" and any(covers(s, a) for a in given)
    how = {names(s, p) for s in effective if lets(s)}
    if wide and p[1] == HOME and any(lets(s) and "GONE" in json.dumps(s).upper() for s in effective):
        how.add("account")
    allowed = any(lets(s) for s in mine)
    if p == ANYONE:
        return "all" in how
    if p[1] != home:
        return allowed and (bool(how - {None}) or wide and action == GET)
    if how & {"self", "all"}:
        return True
    return allowed and ("account" in how or not kms)


EVERYONE = [{"Effect": "Allow", "Principal": "*", "Action": ["*"], "Resource": "*"}]


def reach(model, p, wide=False):
    """What an attacker that holds `p` reads and deletes, as each principal it comes to hold and as the
    anonymous caller."""
    w = World(model, wide)
    holds = {p}
    for _ in range(3):
        # One that allows itself everything in its account takes over every principal there.
        w.free |= {q for q in WHO for r in holds if can(w.own[r], SELF) and q[1] == r[1]}
        holds |= w.free | {WHO[3] for r in holds if can(w.own[r], JOIN)}
    holds = sorted(holds)
    holds.append(ANYONE)
    some = lambda action: any(may(w, x, action, wide) for x in holds)
    if wide and any(x != ANYONE and x[1] == HOME and can(w.statements(x, HOME), "kms:PutKeyPolicy") for x in holds):
        # Its own policies allow the rewrite, so it is read as lifting the Denies of the key policy.
        w.key = [s for s in w.key if s["Effect"] == "Allow"]
    if some("kms:PutKeyPolicy"):
        w.key = EVERYONE
    if some("secretsmanager:PutResourcePolicy"):
        w.secret = EVERYONE
    grants = some("kms:CreateGrant")
    uses = lambda x: any(may(w, x, a, wide) or grants and may(w, x, a, wide, granted=True) for a in READ)
    # The grantee is a principal of the caller's choice: one that no Deny but one for everyone binds.
    free = grants and any(may(w, ANYONE, a, granted=True) for a in READ)
    return {("read", "KmsKeyK"): any(may(w, x, a, wide) for x in holds for a in READ) or free,
            ("delete", "KmsKeyK"): any(some(a) for a in DELETE),
            ("read", "SecretsmanagerSecretS"): any(uses(x) and may(w, x, GET, wide) for x in holds) or wide and free}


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
        print(f"{what}: state {i} {c}\n  key " + json.dumps(model[0]) + f"\n  own {model[1]}\n  grant {model[2]} secret {model[3]} in {model[4]}")
    n = sum(1 for x in bad if x[0] == "false met")
    print(f"keys.py: {COUNT} states, seed {SEED}, {checks} checks, {reached} reached by AWS's rules; false met {n}; "
          f"wider than the rules {purpose} on purpose and {len(bad) - n} otherwise")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
