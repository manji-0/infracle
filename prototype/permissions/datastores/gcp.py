"""gcp.py [path/to/infracle] [count] [seed]: random secrets, keys, grants and deny policies of Google
Cloud against Google's rules.

Who reaches a secret, a key, what a key encrypts and what a secret opens (docs/data-policies.md,
Implemented (P50e)). Each random world has an organization, two folders, perhaps one in the other, and two projects; three service
accounts, a person and anyone; two secrets, one of them perhaps regional or of no resource of the state;
three keys in two rings; two Cloud SQL instances and a bucket, each perhaps under a key; a service account
key and a signing key; an AlloyDB instance. The world is drawn first, then what the state shows of it. Google's rules are
written out here, from its pages and the whole role data of ../templates/data, without the import's table:

  - an allow policy of a resource, its ring, its project, its folder or its organization gives a member the
    permissions of a role, where the condition holds; `allUsers` is everyone;
  - a deny rule of the project or above takes a permission from the principals it denies, the exceptions
    left out, where its condition holds, whatever allows it;
  - who sets the policy of a resource gives any principal of the attacker's any role on it and below;
  - who gets a token, signs, makes a key or sets the policy of a service account acts as it; who builds or
    deploys acts as the agent of that service; who gets a token or the like of every account of a project
    acts as its Compute Engine default account too, an Editor (docs/compute-roles.md, Decision 11); who updates a custom role adds permissions to its members;
  - who reads a secret holds every credential in its versions: a login of a database, a service account by
    its key, or its deeds on buckets by its signing key;
  - who destroys the versions of a key deletes what is under it. A service agent uses the key, so who reads
    the data needs no right on it;
  - a permission of AlloyDB is on the project: who exports the cluster reads it, who imports or makes a user
    writes it, and who deletes the cluster or the instance deletes it. Who logs in is a user of the database: one
    that the state lists reads and writes, and where it lists some, no other does;
  - a backup of a secret takes `backups.create` and `secrets.backup`, a restore `backups.restore` and
    `secrets.restore`, perhaps in a project of the attacker's own.

A check these rules reach and the binary calls `met` fails the run. The other way it fails unless `wide`
reaches it too: the same rules with the state's silence read as "may". There a condition of a grant holds and
one of a rule does not; a rule closes a deed only when it alone denies every permission that gives it; an
unknown project may be any, as that of an AlloyDB instance by a number, and so may the default account of
one; a project or a folder that the state does not place may lie in any folder that is
not below it; each half of a backup is enough; and a secret whose value shows a credential the
state does not explain, or is not shown, may hold every one.
Also there: a rule closes nothing in a project the state does not prove to lie under it; one with exceptions
binds only the principals the state names; whom an exception may hold is left out; who updates a custom role gives its members every deed in their
own accounts; who owns the organization sets its policy; and who sets the policy of a key writes it, though
Google has no such permission.

Never drawn, and left to the tests in Rust: replicas, clones and restores; managed rotation; root, write-only
and dual passwords; keys of accounts outside the state; signing keys of no resource; Cloud DNS and Private
Service Connect; more than two folders; a state that holds AWS too.

Counted apart: a login whose own place another secret proves is not read into a secret of unknown value
(Decision 9).
"""
import base64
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
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 5151
# Each AlloyDB instance has the number of its project and no cluster.
LOST = bool(os.environ.get("LOST"))
ORG = "999"
FOLDERS = {"folder": "77", "sub": "88"}
P1, P2 = "shop-prod", "shop-dev"
# A project that the state shows by nothing but an AlloyDB instance.
P3 = "shop-far"
NUM = {P1: "111000111000", P2: "222000222000", P3: "333000333000"}
L = "asia-northeast1"
ROLE_DATA = {}
for _line in open(os.path.join(HERE, "../templates/data/gcp-predefined-roles.tsv")):
    if not _line.startswith("#"):
        _f = _line.rstrip("\n").split("\t")
        ROLE_DATA[_f[0]] = set(_f[4].split())
EVERY = set().union(*ROLE_DATA.values())

SAS = {"a": P1, "b": P1, "c": P2}
EVE, MALLORY, ANYONE = "user:eve@example.com", "user:mallory@evil.example", "allUsers"
DECL = {"a": "ServiceAccountA", "b": "ServiceAccountB", "c": "ServiceAccountC", EVE: "IdentityEveExample"}
RINGS = {"r1": P1, "r2": P2}
KEYS = {"k1": "r1", "k2": "r1", "k3": "r2"}
DBS = {"orders": P1, "ledger": P2}
TARGETS = {"s1": "SecretManagerSecretS1", "s2": None, "k1": "KmsCryptoKeyK1", "k2": "KmsCryptoKeyK2",
           "k3": "KmsCryptoKeyK3", "orders": "SqlDatabaseInstanceOrders", "ledger": "SqlDatabaseInstanceLedger",
           "data": "StorageBucketData", "alloy": "AlloydbInstanceAlloy"}
KIND = {"s1": "secret", "s2": "secret", "k1": "key", "k2": "key", "k3": "key", "orders": "sql", "ledger": "sql",
        "data": "bucket", "alloy": "alloy"}
PASSWORDS = {"orders": ["fake-word-app", "pw7"], "ledger": ["fake-word-ledger"]}
IP = {"orders": "10.1.2.3", "ledger": "10.4.5.6"}
PEM = "-----BEGIN PRIVATE KEY-----\nZmFrZS1rZXktb2YtYi1mb3ItdGVzdHM=\n-----END PRIVATE KEY-----\n"
HMAC_ID, HMAC = "GOOG1EFAKEFAKEFAKEFAKEB", "ZmFrZS1obWFjLW9mLWItZm9yLXRlc3RzLW9ubHkh"

# What each permission does, by the pages quoted in data/gcp-rows.tsv and in docs/managed-templates.md.
SECRET = {"read": {"secretmanager.versions.access"},
          "write": {"secretmanager.versions.add", "secretmanager.secrets.update", "secretmanager.secrets.rotate",
                    "secretmanager.secrets.enableManagedRotation"},
          "delete": {"secretmanager.secrets.delete", "secretmanager.versions.destroy", "secretmanager.secrets.update"}}
BACKUP, RESTORE = "secretmanager.secrets.backup", "secretmanager.backups.restore"
KEY = {"read": {"cloudkms.cryptoKeyVersions.useToDecrypt", "cloudkms.cryptoKeyVersions.useToDecryptViaDelegation"},
       "write": set(), "delete": {"cloudkms.cryptoKeyVersions.destroy"}}
SQL = {"read": {"cloudsql.instances.export", "cloudsql.users.create", "cloudsql.users.update"},
       "write": {"cloudsql.instances.import", "cloudsql.users.create", "cloudsql.users.update"},
       "delete": {"cloudsql.instances.delete"}}
GCS = {"read": {"storage.objects.get"}, "write": {"storage.objects.create"},
       "delete": {"storage.objects.delete", "storage.buckets.update"}}
ALLOY = {"read": {"alloydb.clusters.export", "alloydb.users.create", "alloydb.users.update"},
         "write": {"alloydb.clusters.import", "alloydb.users.create", "alloydb.users.update"},
         "delete": {"alloydb.instances.delete", "alloydb.clusters.delete"}}
SESSION = {"read": {"alloydb.users.login", "alloydb.instances.executeSql", "alloydb.instances.executeSqlReadOnly"},
           "write": {"alloydb.users.login", "alloydb.instances.executeSql"}, "delete": set()}
TABLE = {"secret": SECRET, "key": KEY, "sql": SQL, "bucket": GCS, "alloy": ALLOY}
LOGIN = "cloudsql.instances.login"
ACT = ["iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
       "iam.serviceAccounts.implicitDelegation", "iam.serviceAccountKeys.create", "iam.serviceAccounts.setIamPolicy"]
SETS = {"secret": "secretmanager.secrets.setIamPolicy", "key": "cloudkms.cryptoKeys.setIamPolicy",
        "ring": "cloudkms.keyRings.setIamPolicy", "bucket": "storage.buckets.setIamPolicy",
        "project": "resourcemanager.projects.setIamPolicy", "folder": "resourcemanager.folders.setIamPolicy",
        "org": "resourcemanager.organizations.setIamPolicy"}
POOL = sorted(set().union(*SECRET.values(), *KEY.values()) | {
    BACKUP, RESTORE, "cloudkms.cryptoKeyVersions.useToDecapsulate", SETS["secret"], SETS["key"], SETS["ring"],
    "iam.serviceAccounts.getAccessToken", "secretmanager.versions.list", "cloudkms.cryptoKeyVersions.useToEncrypt",
    "secretmanager.versions.disable", "cloudkms.singleTenantHsmInstanceProposals.execute"})
ALLOY_POOL = sorted(set().union(*ALLOY.values(), *SESSION.values()) | {"alloydb.instances.connect", "alloydb.clusters.get"})
ROLES = (["secretmanager." + x for x in ("admin", "secretAccessor", "secretAccessor", "secretVersionAdder",
                                         "secretVersionManager", "viewer", "editor")]
         + ["cloudkms." + x for x in ("admin", "cryptoKeyDecrypter", "cryptoKeyEncrypter", "cryptoOperator",
                                      "cryptoKeyDecrypterViaDelegation")]
         + ["iam.serviceAccountTokenCreator", "iam.serviceAccountKeyAdmin", "iam.securityAdmin", "editor", "viewer",
            "owner", "cloudsql.admin", "storage.objectViewer", "storage.hmacKeyAdmin", "storage.objectAdmin",
            "alloydb.admin", "alloydb.viewer", "alloydb.databaseUser", "alloydb.databaseUser", "alloydb.client"])
DENIABLE = ["secretmanager.googleapis.com/" + x for x in (
    "*.*", "versions.*", "secrets.*", "versions.access", "secrets.backup", "backups.restore", "secrets.delete",
    "versions.destroy", "secrets.update", "versions.add", "secrets.rotate", "secrets.enableManagedRotation",
    "secrets.setIamPolicy")] + ["cloudkms.googleapis.com/" + x for x in (
        "cryptoKeyVersions.useToDecrypt", "cryptoKeyVersions.destroy", "cryptoKeys.setIamPolicy",
        "keyRings.setIamPolicy", "cryptoKeys.*", "singleTenantHsmInstanceProposals.*")] + [
            "alloydb.googleapis.com/" + x for x in ("instances.*", "clusters.delete", "clusters.export")]
SHUT = {  # deny lists that close a deed whole
    "read": ["versions.access", "secrets.backup", "backups.restore"],
    "write": ["versions.add", "secrets.update", "secrets.rotate", "secrets.enableManagedRotation"],
    "delete": ["secrets.delete", "versions.destroy", "secrets.update"]}


def email(s):
    return f"{s}@{SAS[s]}.iam.gserviceaccount.com"


def mem(p):
    return f"serviceAccount:{email(p)}" if p in SAS else p


def b64(t):
    return base64.b64encode(t.encode()).decode()


def key_file(s="b"):
    return json.dumps({"type": "service_account", "project_id": SAS[s], "private_key_id": "abcd" * 10,
                       "private_key": PEM, "client_email": email(s)})


# ---- the world -------------------------------------------------------------------------------------------

def up(w, x):
    """What holds `x`, itself first: the resources whose allow policies cover it."""
    if x in ("org",):
        return ["org"]
    if x == "folder":
        return ["folder", "org"]
    if x == "sub":
        return ["sub", *up(w, w["sub in"])]
    if x == P1:
        return [P1, *up(w, w["in"])]
    if x == P2:
        return [P2, "org"]
    if x == P3:
        return [P3, *up(w, w["far in"])]
    if x in KEYS:
        return [x, KEYS[x], *up(w, RINGS[KEYS[x]])]
    if x in RINGS:
        return [x, *up(w, RINGS[x])]
    if x in SAS:
        return [x, *up(w, SAS[x])]
    return [x, *up(w, w["home"][x])]


def proven(w, x):
    """The part of `up` that the state shows."""
    out = []
    if x == "alloy" and not placed(w):
        return [x]
    for n in up(w, x):
        out.append(n)
        if n == P3 or n in (P1, P2) and not w["project"][n]["there"] or n in FOLDERS and not w["folders"][n]:
            break
    return out


def placed(w):
    """The state gives the project of the AlloyDB instance: by its id, by a number that it knows, or by the
    cluster, which has the id beside the same number."""
    a = w["alloy"]
    return not a["number"] or a["cluster"] or known(w, w["home"]["alloy"])


def may_log_in(w, p, wide):
    """Whether `p` may be a user of the database; an agent of Google may where the state does not give its email."""
    users = w["alloy"]["users"]
    if not users or "group" in users:
        return wide
    return p in users or (wide and (isinstance(p, tuple) or p == MALLORY))


def may_hold(w, x):
    """What holds `x` or may, by what the state shows: beside `up`, each folder that it does not place below
    the one whose place it does not give."""
    out = up(w, x)
    if x == "alloy" and not placed(w):
        return [x, *up(w, P1), *up(w, P2), *up(w, P3), *FOLDERS]
    last = proven(w, x)[-1]
    if last == "org":
        return out
    return out + ["org"] + [f for f in FOLDERS if last not in proven(w, f)]


CREDENTIALS = [("sql", "orders", 0), ("sql", "orders", 1), ("sql", "ledger", 0), ("sa", "b"), ("hmac", "b")]


def value(rng, holds):
    """A payload with these credentials in one object."""
    def text(c):
        if c[0] == "sql":
            return PASSWORDS[c[1]][c[2]]
        return key_file() if c[0] == "sa" else HMAC
    if len(holds) == 1 and rng.random() < 0.3:
        t = text(holds[0])
    else:
        d = {"note": "nothing"} if rng.random() < 0.5 else {}
        for i, c in enumerate(holds):
            if c[0] == "sql" and rng.random() < 0.4:
                d[f"url{i}"] = f"postgres://u:{text(c)}@{IP[c[1]]}/x"
            elif c[0] == "sql":
                d[f"{rng.choice(['password', 'secret', 'db_pw'])}{i}"] = text(c)
                if rng.random() < 0.3:
                    d[f"host{i}"] = IP[c[1]]
            elif c[0] == "sa":
                d[f"file{i}"] = rng.choice([text(c), json.loads(text(c)), b64(text(c))])
            else:
                d[f"hmac{i}"] = text(c)
                if rng.random() < 0.5:
                    d[f"access{i}"] = HMAC_ID
        if rng.random() < 0.2 and all(isinstance(v, str) and "\n" not in v and '"' not in v for v in d.values()):
            t = "".join(f"{k}={v}\n" for k, v in d.items()) + "END=1\n"
        else:
            t = json.dumps(d)
    return b64(t) if rng.random() < 0.15 else t


def make(rng):
    w = {"home": {"s1": P1, "s2": rng.choice([P1, P2]), "orders": P1, "ledger": P2, "data": P1}}
    w["in"] = rng.choice(["org", "folder", "folder", "sub", "sub"])      # where P1 lies
    w["sub in"] = rng.choice(["org", "folder"])
    w["regional"] = {"s1": False, "s2": rng.random() < 0.3}
    w["hidden"] = rng.random() < 0.2 and not w["regional"]["s2"]     # s2 is no resource of the state
    w["purpose"] = {k: rng.choice(["ENCRYPT_DECRYPT"] * 3 + ["KEY_ENCAPSULATION"]) for k in KEYS}
    w["level"] = {k: rng.choice(["SOFTWARE"] * 4 + ["HSM_SINGLE_TENANT"]) for k in KEYS}
    w["cmek"] = {x: rng.choice([None, "k1", "k2", "k3"]) for x in ("s1", "orders", "ledger", "data")}
    w["custom"] = {f"projects/{p}/roles/cr{i}": rng.sample(POOL, rng.randint(1, 4)) for i, p in ((0, P1), (1, P2))}
    grants = []
    places = ["org", "folder", "folder", "sub", P1, P1, P2, "s1", "s1", "s2", "k1", "k2", "r1", "r2", "a", "b", "c", "data"]
    for _ in range(rng.randint(2, 6)):
        on = rng.choice(places)
        home = {P1, P2} & set(up(w, on))
        own = [r for r in w["custom"] if on not in ("org", *FOLDERS) and r.split("/")[1] in home]
        if own and rng.random() < 0.35:
            role = rng.choice(own)
        elif on in SAS:
            role = rng.choice(["roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountKeyAdmin", "roles/viewer"])
        else:
            role = "roles/" + rng.choice(ROLES)
        who = rng.choice(["a", "a", "b", "c", EVE] + ([ANYONE] if on in ("s1", "s2", "k1", "r1") else []))
        condition = rng.choice([None] * 5 + [True, False])
        grants.append({"on": on, "role": role, "who": who, "if": condition,
                       "as": rng.choice(["member", "member", "binding", "policy"]),
                       "form": rng.randrange(3), "lost": rng.random() < 0.04})
    w["grants"] = grants
    w["rules"] = []
    for _ in range(rng.choice([0, 0, 1, 1, 2])):
        if rng.random() < 0.15:
            permissions = ["alloydb.googleapis.com/" + x for x in ("instances.delete", "clusters.delete")]
        elif rng.random() < 0.5:
            permissions = ["secretmanager.googleapis.com/" + x for x in SHUT[rng.choice(list(SHUT))]]
            permissions = permissions[:rng.choice([len(permissions)] * 3 + [1])]
        else:
            permissions = rng.sample(DENIABLE, rng.randint(1, 4))
        w["rules"].append({
            "on": rng.choice(["org", "folder", "sub", P1, P1, P2]), "permissions": permissions,
            "but": rng.sample(DENIABLE[3:], 1) if rng.random() < 0.15 else [],
            "who": rng.choice([["all"], ["all"], ["a"], ["a", "b"], [EVE], ["in " + P1], ["in folder"], ["number " + P1]]),
            "not": rng.choice([[], [], [], [], ["a"], ["b"], [EVE], ["in folder"], ["in sub"], ["number " + P1]]),
            "if": rng.choice([None] * 5 + [True, False]), "form": rng.randrange(2)})
    w["versions"] = {}
    for s in ("s1", "s2"):
        w["versions"][s] = []
        for _ in range(rng.choice([1, 1, 2])):
            holds = rng.sample(CREDENTIALS, rng.choice([0, 1, 1, 2, 3]))
            w["versions"][s].append({"holds": holds, "text": value(rng, holds), "shown": rng.choice(
                ["yes"] * 6 + ["base64", "null", "broken", "binary"])})
        # A state without some of the versions does not show it; without any of them it does, where the
        # secret is a resource of it.
        if rng.random() < 0.1:
            for v in w["versions"][s]:
                v["shown"] = "null" if s == "s2" and w["hidden"] else "none"
    # The state shows the rotation of a secret that is a resource of it.
    w["rotated"] = {s: rng.random() < 0.08 and not (s == "s2" and w["hidden"]) for s in ("s1", "s2")}
    # A rotated secret holds something the state's value does not.
    w["now"] = {s: rng.sample(CREDENTIALS, 1) for s in ("s1", "s2")}
    w["given"] = {c: rng.random() < 0.85 for c in CREDENTIALS}
    w["project"] = {p: {"there": rng.random() < 0.8, "number": rng.random() < 0.8} for p in (P1, P2)}
    w["folders"] = {f: rng.random() < 0.6 for f in FOLDERS}
    a = w["alloy"] = {"number": rng.random() < 0.5 or LOST, "cluster": rng.random() < 0.7 and not LOST,
                      "users": rng.choice([None, None, [], ["a"], ["b", EVE], ["c"], ["group"]])}
    w["home"]["alloy"] = rng.choice([P1, P1, P2, P3])
    w["far in"] = rng.choice(["org", "folder", "sub"])
    w["cmek"]["alloy"] = rng.choice([None, "k1", "k3"]) if a["cluster"] else None
    w["custom"][f"projects/{P1}/roles/cr0"] += rng.sample(ALLOY_POOL, rng.choice([0, 1, 2]))
    w["by"] = {s: rng.randrange(4) for s in ("s1", "s2")}
    return w


# ---- what the state shows ---------------------------------------------------------------------------------

def res(address, **values):
    data = address.startswith("data.")
    t, name = address.removeprefix("data.").split(".")
    values.setdefault("id", name)
    return {"address": address, "mode": "data" if data else "managed", "type": t, "name": name,
            "schema_version": 0, "values": values}


def ring_path(r, project=None):
    return f"projects/{project or RINGS[r]}/locations/{L}/keyRings/{r}"


def key_path(k, project=None):
    return f"{ring_path(KEYS[k], project)}/cryptoKeys/{k}"


def secret_path(w, s, project=None):
    at = f"/locations/{L}" if w["regional"][s] else ""
    return f"projects/{project or w['home'][s]}{at}/secrets/{s}"


def known(w, p):
    """The state says which project has the number."""
    return p != P3 and w["project"][p]["there"] and w["project"][p]["number"]


def node(x):
    return f"organizations/{ORG}" if x == "org" else f"folders/{FOLDERS[x]}" if x in FOLDERS else f"projects/{x}"


def state(w):
    out = []
    for p in (P1, P2):
        if w["project"][p]["there"]:
            out.append(res(f"google_project.{p.replace('-', '_')}", id=f"projects/{p}", project_id=p,
                           number=NUM[p] if w["project"][p]["number"] else None,
                           folder_id=FOLDERS.get(w["in"]) if p == P1 else None,
                           org_id=None if p == P1 and w["in"] in FOLDERS else ORG))
    for f, n in FOLDERS.items():
        if w["folders"][f]:
            out.append(res(f"google_folder.{f}", id=node(f), name=node(f), folder_id=n, parent=node(up(w, f)[1])))
    for s, p in SAS.items():
        i = f"projects/{p}/serviceAccounts/{email(s)}"
        out.append(res(f"google_service_account.{s}", id=i, name=i, account_id=s, email=email(s), project=p))
    for r, perms in w["custom"].items():
        _, p, _, name = r.split("/")
        out.append(res(f"google_project_iam_custom_role.{name}", id=r, name=r, role_id=name, project=p,
                       permissions=perms, stage="GA", deleted=False))
    for k in KEYS:
        out.append(res(f"google_kms_crypto_key.{k}", id=key_path(k), name=k, key_ring=ring_path(KEYS[k]),
                       purpose=w["purpose"][k], version_template=[{"protection_level": w["level"][k]}]))
    for s in ("s1", "s2"):
        t = "google_secret_manager_regional_secret" if w["regional"][s] else "google_secret_manager_secret"
        home, by = w["home"][s], w["by"][s]
        k = w["cmek"].get(s)
        cmek = [{"kms_key_name": key_path(k)}] if k else []
        if not (s == "s2" and w["hidden"]):
            v = {"id": secret_path(w, s), "secret_id": s, "project": home,
                 "name": secret_path(w, s, NUM[home]) if by % 2 else None,
                 "rotation": [{"rotation_period": "3600s"}] if w["rotated"][s] else []}
            if w["regional"][s]:
                v["location"] = L
            else:
                v["replication"] = [{"auto": [{"customer_managed_encryption": cmek}], "user_managed": []}]
            out.append(res(f"{t}.{s}", **v))
        data = "data." if s == "s2" and w["hidden"] else ""
        for i, v in enumerate(w["versions"][s]):
            text, more = v["text"], {}
            if v["shown"] == "none":
                continue
            if v["shown"] == "null":
                text = None
            elif v["shown"] == "base64":
                text, more = b64(text), {"is_secret_data_base64": True}
            elif v["shown"] == "broken":
                text = '{"x": "' + text
            elif v["shown"] == "binary":
                text, more = "/////w==", {"is_secret_data_base64": True}
            where = {"secret": secret_path(w, s, NUM[home] if by >= 2 and known(w, home) else None)}
            if data and by % 2:
                where = {"secret": s, "project": home}
            out.append(res(f"{data}{t}_version.{s}{i}", secret_data=text, **where, **more))
    for d, p in DBS.items():
        k = w["cmek"][d]
        out.append(res(f"google_sql_database_instance.{d}", id=d, name=d, project=p, region=L,
                       database_version="POSTGRES_16", ip_address=[{"ip_address": IP[d]}],
                       encryption_key_name=key_path(k) if k else None,
                       settings=[{"availability_type": "ZONAL", "location_preference": [{"zone": f"{L}-a"}]}]))
        for i, pw in enumerate(PASSWORDS[d]):
            out.append(res(f"google_sql_user.{d}{i}", name=f"u{i}", instance=d, project=p,
                           password=pw if w["given"][("sql", d, i)] else None))
    a, home = w["alloy"], w["home"]["alloy"]
    name = f"projects/{NUM[home] if a['number'] else home}/locations/{L}/clusters/c"
    if a["cluster"]:
        k = w["cmek"]["alloy"]
        out.append(res("google_alloydb_cluster.c", id=f"projects/{home}/locations/{L}/clusters/c", name=name, project=home,
                       cluster_id="c", location=L, encryption_config=[{"kms_key_name": key_path(k)}] if k else []))
    out.append(res("google_alloydb_instance.alloy", id=f"{name}/instances/i", name=f"{name}/instances/i", cluster=name,
                   instance_type="PRIMARY", availability_type="ZONAL", gce_zone=f"{L}-a", state="READY"))
    for i, u in enumerate(a["users"] or []):
        kind = "ALLOYDB_IAM_GROUP" if u == "group" else "ALLOYDB_IAM_USER"
        who = email(u).removesuffix(".gserviceaccount.com") if u in SAS else u.removeprefix("user:")
        out.append(res(f"google_alloydb_user.u{i}", cluster=name, user_id=who, user_type=kind))
    if a["users"] is not None:
        out.append(res("google_alloydb_user.app", cluster=name, user_id="app", user_type="ALLOYDB_BUILT_IN"))
    k = w["cmek"]["data"]
    out.append(res("google_storage_bucket.data", id="data", name="data", project=P1, location=L.upper(),
                   uniform_bucket_level_access=True, public_access_prevention="enforced",
                   encryption=[{"default_kms_key_name": key_path(k)}] if k else []))
    out.append(res("google_service_account_key.b", service_account_id=email("b"),
                   private_key=b64(key_file()) if w["given"][("sa", "b")] else None))
    out.append(res("google_storage_hmac_key.b", project=P1, service_account_email=email("b"), access_id=HMAC_ID,
                   secret=HMAC if w["given"][("hmac", "b")] else None, state="ACTIVE"))
    # An authoritative policy: no convenience value gives a basic role anything on the bucket.
    on_data = [g for g in w["grants"] if g["on"] == "data"]
    out.append(res("google_storage_bucket_iam_policy.data", bucket="b/data", policy_data=json.dumps(
        {"bindings": [binding(g) for g in on_data]})))
    for i, g in enumerate(w["grants"]):
        if g["on"] != "data":
            out.append(grant(w, i, g))
    for i, r in enumerate(w["rules"]):
        on = node(NUM[r["on"]] if r["on"] in NUM and r["form"] and known(w, r["on"]) else r["on"])
        rule = {"denied_principals": [principal(x) for x in r["who"]], "denied_permissions": r["permissions"],
                "exception_principals": [principal(x) for x in r["not"]], "exception_permissions": r["but"],
                "denial_condition": [] if r["if"] is None else [{"title": "t", "expression": "x"}]}
        out.append(res(f"google_iam_deny_policy.d{i}", name=f"d{i}",
                       parent=f"cloudresourcemanager.googleapis.com%2F{on.replace('/', '%2F')}",
                       rules=[{"deny_rule": [rule]}]))
    return {"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": out}}}


def principal(x):
    if x == "all":
        return "principalSet://goog/public:all"
    if x.startswith(("in ", "number ")):
        kind, of = x.split()
        at = node(NUM[of] if kind == "number" else of)
        return f"principalSet://cloudresourcemanager.googleapis.com/{at}/type/ServiceAccount"
    if x in SAS:
        return f"principal://iam.googleapis.com/projects/-/serviceAccounts/{email(x)}"
    return f"principal://goog/subject/{x.split(':')[1]}"


def binding(g):
    b = {"role": g["role"], "members": [mem(g["who"])]}
    if g["if"] is not None:
        b["condition"] = {"title": "t", "expression": "x"}
    return b


def grant(w, i, g):
    on, f = g["on"], g["form"]
    if on == "org":
        t, v = "organization", {"org_id": ORG}
    elif on in FOLDERS:
        t, v = "folder", {"folder": node(on)}
    elif on in (P1, P2):
        t, v = "project", {"project": NUM[on] if f == 1 and known(w, on) else on}
    elif on in SAS:
        t, v = "service_account", {"service_account_id": f"projects/{SAS[on]}/serviceAccounts/{email(on)}"}
    elif on in RINGS:
        t, v = "kms_key_ring", {"key_ring_id": [ring_path(on), f"{RINGS[on]}/{L}/{on}", ring_path(on, NUM[RINGS[on]])][f]}
    elif on in KEYS:
        r = KEYS[on]
        t, v = "kms_crypto_key", {"crypto_key_id": [key_path(on), f"{RINGS[r]}/{L}/{r}/{on}", key_path(on, NUM[RINGS[r]])][f]}
    else:
        t = "secret_manager_regional_secret" if w["regional"][on] else "secret_manager_secret"
        home = w["home"][on]
        v = {"secret_id": [secret_path(w, on), on, secret_path(w, on, NUM[home])][f], "project": home}
        if w["regional"][on]:
            v["location"] = L
    if g["lost"] and t.startswith(("kms", "secret")):
        v = {}
    if g["as"] == "policy":
        v["policy_data"] = json.dumps({"bindings": [binding(g)]})
    else:
        v |= {"role": g["role"], "condition": [] if g["if"] is None else [{"title": "t", "expression": "x"}]}
        v |= {"member": mem(g["who"])} if g["as"] == "member" else {"members": [mem(g["who"])]}
    return res(f"google_{t}_iam_{g['as']}.g{i}", **v)


# ---- Google's rules ---------------------------------------------------------------------------------------

AGENTS = {(a, p) for a in ("apis", "build", "compute") for p in (P1, P2, P3)}


def v1(permission):
    service, rest = permission.split("/")
    return re.compile(re.escape(service.removesuffix(".googleapis.com") + "." + rest).replace(r"\*", r"[^.]*") + "$")


def rule_names(r, permission):
    """The rule denies the permission, by its lists. No list of Google has the delegated decryption."""
    if permission.endswith("ViaDelegation"):
        return False
    return (any(v1(x).match(permission) for x in r["permissions"])
            and not any(v1(x).match(permission) for x in r["but"]))


def rule_binds(w, r, p, wide):
    def is_of(x, but):
        """Whether the principal `x` of the rule holds `p`; `but`: as an exception."""
        if x in ("all", p):
            return True
        if not x.startswith(("in ", "number ")):
            return False
        kind, of = x.split()
        # Whether the set of a project's service accounts holds the agents of Google is not said.
        # The default account of Compute Engine is one of them.
        google = isinstance(p, tuple) and (p[0] == "compute" or (wide and but))
        home = p[1] if google else SAS.get(p)
        if home is None:
            return False
        if not wide:
            return of in up(w, home)
        if kind == "number" and not known(w, of):
            return but and not known(w, home)
        return of in (may_hold if but else proven)(w, home)
    return any(is_of(x, False) for x in r["who"]) and not any(is_of(x, True) for x in r["not"])


def denied(w, p, permission, x, wide, whole):
    """`whole`: the permissions of which a rule must deny each before the import reads it."""
    above = up(w, x)
    if wide:
        # A rule closes nothing in a project the state does not prove to lie under it, and one with
        # exceptions binds only those the state names.
        above = proven(w, x)
    for r in w["rules"]:
        if wide and r["not"] and p == MALLORY:
            continue
        if r["on"] not in above or not rule_binds(w, r, p, wide):
            continue
        if wide and (r["if"] is not None or not all(rule_names(r, q) for q in whole)):
            continue
        if r["if"] is not False and rule_names(r, permission):
            return True
    return False


class Reach:
    def __init__(self, w, start, wide=False, decided=True):
        self.w, self.wide, self.decided = w, wide, decided
        self.held = {start, MALLORY}
        self.set, self.opened, self.signs, self.deeds = set(), set(), set(), set()
        while True:
            before = (len(self.held), len(self.set), len(self.opened), len(self.signs), len(self.deeds))
            for p in list(self.held):
                self.step(p)
            if before == (len(self.held), len(self.set), len(self.opened), len(self.signs), len(self.deeds)):
                return

    def above(self, x):
        return may_hold(self.w, x) if self.wide else up(self.w, x)

    def has(self, p, permission, x, whole=()):
        w = self.w
        # Who sets the policy of the organization makes itself `roles/iam.denyAdmin`, and lifts a rule.
        if "org" not in self.set and denied(w, p, permission, x, self.wide, set(whole) | {permission}):
            return False
        above = self.above(x)
        if self.set & set(above):
            return True
        for g in w["grants"]:
            on = g["on"] in above or (self.wide and g["lost"] and x in (*KEYS, *RINGS) and g["on"] in (*KEYS, *RINGS)) or (
                self.wide and g["lost"] and x in ("s1", "s2") and g["on"] in ("s1", "s2")
                and w["regional"][x] == w["regional"][g["on"]])
            if on and g["who"] in (p, ANYONE) and (g["if"] is not False or self.wide):
                if g["role"] in self.opened or permission in perms(w, g["role"]):
                    return True
        if isinstance(p, tuple) and p[1] in above:
            role = "roles/cloudbuild.builds.builder" if p[0] == "build" else "roles/editor"
            # A policy of the project, or a binding of the role on it, leaves out the grant of Google. A
            # binding with a condition is another binding.
            gone = any(g["on"] == p[1] and (g["as"] == "policy" or (g["as"] == "binding" and g["role"] == role and
                                                                    g["if"] is None))
                       for g in w["grants"])
            return permission in ROLE_DATA[role] and (self.wide or not gone)
        return False

    def rows(self, x, deed):
        """The permissions that give the deed on `x`."""
        kind = KIND[x]
        out = set(TABLE[kind][deed])
        if kind == "key":
            if deed == "read" and self.w["purpose"][x] == "KEY_ENCAPSULATION":
                out.add("cloudkms.cryptoKeyVersions.useToDecapsulate")
            if deed == "delete" and self.w["level"][x] == "HSM_SINGLE_TENANT":
                out.add("cloudkms.singleTenantHsmInstanceProposals.execute")
        if kind == "sql" and deed != "delete" and self.wide:
            out.add(LOGIN)
        if kind == "alloy":
            out |= SESSION[deed]
        if kind == "secret" and deed == "read" and self.wide:
            out |= {BACKUP, RESTORE}
        return out

    def step(self, p):
        w = self.w
        for x, kind in KIND.items():
            for deed in ("read", "write", "delete"):
                rows = self.rows(x, deed)
                if any(self.has(p, q, holder(w, x, q), rows) for q in rows
                       if kind != "alloy" or q not in SESSION["read"] or may_log_in(w, p, self.wide)):
                    self.do(p, deed, x)
            if kind in SETS and self.has(p, SETS[kind], x, {SETS["key"], SETS["ring"]} if kind == "key" else ()):
                self.set.add(x)
            if kind == "secret" and not self.wide:
                # A backup goes to a project of the attacker's own, and is restored there.
                if self.has(p, BACKUP, x):
                    self.do(p, "read", x)
                home = w["home"][x]
                if all(self.has(p, q, home) for q in ("secretmanager.backups.create", RESTORE,
                                                      "secretmanager.secrets.restore", "secretmanager.versions.access")
                       ) and self.has(p, BACKUP, x):
                    self.do(p, "read", x)
            if self.wide and kind == "key" and self.set & set(self.above(x)):
                self.deeds.add(("write", x))
        for r in RINGS:
            if self.has(p, SETS["ring"], r, {SETS["key"], SETS["ring"]}):
                self.set.add(r)
        for x in (P1, P2, P3):
            if self.has(p, SETS["project"], x):
                self.set.add(x)
            if self.has(p, "iam.roles.update", x):
                self.opened |= {r for r in w["custom"] if r.split("/")[1] == x}
                if self.wide:
                    # Its members are read as given every deed in their own account; anyone has none.
                    of = [g["who"] for g in w["grants"] if g["role"] in self.opened]
                    self.set |= {SAS[q] for q in of if q in SAS}
                    self.set |= {"org", *FOLDERS} if ANYONE in of else set()
            for service, permission in (("apis", "deploymentmanager.deployments.create"),
                                        ("apis", "deploymentmanager.deployments.update"),
                                        ("build", "cloudbuild.builds.create")):
                if self.has(p, permission, x):
                    self.held.add((service, x))
            if any(self.has(p, q, x, ACT) for q in ACT):
                self.held.add(("compute", x))
        if self.wide and not placed(w) and any(self.has(p, q, "alloy", ACT) for q in ACT):
            self.held.add(("compute", w["home"]["alloy"]))
        if self.wide and not placed(w) and (("compute", w["home"]["alloy"]) in self.held or self.set & {
                P1, P2, P3, "org", *FOLDERS}):
            # The default account of a project that only a number names is read as in any project, so who sets its
            # rights may give it those on everything.
            self.set |= {P1, P2, P3, "org", *FOLDERS}
        for x in (*FOLDERS, "org"):
            if self.wide and x == "org" and self.has(p, SETS["project"], x):
                self.set.add(x)             # O2: an owner of the organization is read as setting its policy
            if self.has(p, SETS["folder"], x) and x in FOLDERS or self.has(p, SETS["org"], x) and x == "org":
                self.set.add(x)
        for s in SAS:
            if any(self.has(p, q, s, ACT) for q in ACT):
                self.held.add(s)
            if self.has(p, "storage.hmacKeys.create", SAS[s]):
                self.signs.add(s)
        for s in self.signs:
            for deed in GCS:
                if any(self.has(s, q, "data", GCS[deed]) for q in GCS[deed]):
                    self.deeds.add((deed, "data"))
            if self.has(s, SETS["bucket"], "data"):
                self.set.add("data")

    def do(self, p, deed, x):
        self.deeds.add((deed, x))
        if deed == "delete" and x in KEYS:
            self.deeds |= {("delete", y) for y, k in self.w["cmek"].items() if k == x
                           and not (y == "s1" and self.w["regional"][y])}
        if deed == "read" and x in ("s1", "s2"):
            for c in contents(self.w, x, self.wide, self.decided):
                if c[0] == "sql":
                    self.deeds |= {("read", c[1]), ("write", c[1])}
                elif c[0] == "sa":
                    self.held.add(c[1])
                else:
                    self.signs.add(c[1])


def holder(w, x, permission):
    """The resource a permission is asked on."""
    if permission in (RESTORE,):
        return w["home"][x]
    if permission.startswith("cloudkms.singleTenant"):
        return RINGS[KEYS[x]]
    return x


def perms(w, role):
    return set(w["custom"][role]) if role in w["custom"] else ROLE_DATA[role]


def shown(w, s):
    """Every value of the secret is in the state, whole."""
    return not w["rotated"][s] and all(v["shown"] in ("yes", "base64") for v in w["versions"][s])


def visible(v):
    """The state shows the text. A cut JSON text shows it too, in Base64 or not: the import reads each word (P51e)."""
    return v["shown"] in ("yes", "base64", "broken")


def contents(w, s, wide, decided):
    """The credentials the versions hold; for `wide`, those they may hold by what the state shows."""
    seen = [c for v in w["versions"][s] if visible(v) for c in v["holds"]]
    if wide:
        # Any text may be a password or a key the state does not give, and one whose fellows it does not
        # explain may be any other's.
        silent = not shown(w, s) or not all(w["given"][c] for c in seen)
        texts = any(v["shown"] in ("yes", "base64", "broken") for v in w["versions"][s])
        out = set(CREDENTIALS) if silent else set(seen)
        return out | ({c for c in CREDENTIALS if not w["given"][c]} if texts else set())
    out = {c for v in w["versions"][s] for c in v["holds"]}
    if w["rotated"][s]:
        out |= set(w["now"][s])
    if decided:
        # Decision 9: a credential of unknown value is not read here when its own place is proved.
        out -= {c for c in out if c not in seen and settled(w, c)}
    return out


def settled(w, c):
    placed = {x for s in ("s1", "s2") for v in w["versions"][s] if visible(v)
              for x in v["holds"]}
    if c[0] == "sql":
        mine = [x for x in CREDENTIALS if x[:2] == c[:2]]
        return all(x in placed and w["given"][x] for x in mine)
    return c in placed


def main():
    rng = random.Random(SEED)
    checks = reached = purpose = 0
    left, bad = 0, []
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(COUNT):
            w = make(rng)
            path = os.path.join(tmp, "s.json")
            json.dump(state(w), open(path, "w"))
            run = subprocess.run([B, "import", "terraform", path], capture_output=True, text=True)
            assert run.returncode == 0, run.stderr
            for t in ("fake-word", PEM[30:50], HMAC, HMAC_ID, b64(key_file())[:40]):
                assert t not in run.stdout + run.stderr, "a value is printed"
            names = dict(TARGETS, s2="SecretManagerRegionalSecretS2" if w["regional"]["s2"] else "SecretManagerSecretS2")
            want = {}
            for p in DECL:
                if f"const {DECL[p]}: " not in run.stdout:
                    continue
                truth, wide = Reach(w, p).deeds, Reach(w, p, wide=True).deeds
                every = Reach(w, p, decided=False).deeds
                for x, name in names.items():
                    if x == "s2" and w["hidden"]:
                        continue
                    for deed in ("read", "write", "delete"):
                        at = (deed, x)
                        want[f'cannot({DECL[p]}, "{deed}", {name})'] = (at in truth, at in wide, at in every)
            path = os.path.join(tmp, "m.infra")
            open(path, "w").write(run.stdout + "\n" + "\n".join(want) + "\n")
            out = subprocess.run([B, "verify", path], capture_output=True, text=True)
            got = dict(re.findall(r"^(cannot\(.*\)): (met|unmet)$", out.stdout, re.M))
            assert len(got) == len(want), out.stdout + out.stderr
            for c, (v, wide, every) in want.items():
                checks += 1
                if every and not v and got[c] == "met":
                    left += 1
                    continue
                reached += v
                purpose += wide and not v and got[c] == "unmet"
                if v and got[c] == "met":
                    bad.append(("false met", i, c, w, run.stdout))
                if not v and not wide and got[c] == "unmet":
                    bad.append(("wider", i, c, w, run.stdout))
    bad.sort(key=lambda x: x[0])
    only = os.environ.get("ONLY")
    for what, i, c, w, text in [x for x in bad if not only or str(x[1]) in only.split(",")][:int(os.environ.get("SHOW", "3"))]:
        print(f"{what}: state {i} {c}\n" + "\n".join(f"  {k}: {v}" for k, v in w.items()))
        if os.environ.get("MODEL"):
            print(text)
    if os.environ.get("TALLY"):
        import collections
        for k, v in collections.Counter((x[0], x[1], re.split(r"[(,]", x[2])[1]) for x in bad).most_common(60):
            print(k, v, [y[2].split(", ", 1)[1] for y in bad if y[:2] == k[:2]][:6])
    n = sum(1 for x in bad if x[0] == "false met")
    print(f"gcp.py: {COUNT} states, seed {SEED}, {checks} checks, {reached} reached by Google's rules; false met {n}; "
          f"wider than the rules {purpose} on purpose and {len(bad) - n} otherwise; "
          f"left out by the words of Decision 9 {left}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
