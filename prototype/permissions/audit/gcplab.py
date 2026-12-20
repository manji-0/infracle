#!/usr/bin/env python3
"""Table-driven GCP probes, as awslab.py: the P45 GCP fixture without its grants, plus the grants
of one case."""
import copy, json, os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
B = os.environ.get("INFRACLE", os.path.join(REPO, "target/release/infracle"))
P = "patterns-synthetic"
FIX = json.load(open(os.path.join(REPO, "prototype/terraform/patterns/gcp-iam-escalation/state.json")))
ALL = FIX["values"]["root_module"]["resources"]
BASE = [r for r in ALL if "_iam_" not in r["type"]]
SA_TEMPLATE = next(r for r in ALL if r["type"] == "google_service_account")


def email(n):
    return f"{n}@{P}.iam.gserviceaccount.com"


def sa_member(n):
    return "serviceAccount:" + email(n)


def res(type_, tfname, **values):
    return {"address": f"{type_}.{tfname}", "mode": "managed", "type": type_, "name": tfname,
            "provider_name": "registry.terraform.io/hashicorp/google", "schema_version": 0,
            "sensitive_values": {}, "values": values}


def sa(tfname, account_id):
    r = copy.deepcopy(SA_TEMPLATE)
    r["address"], r["name"] = f"google_service_account.{tfname}", tfname
    v = r["values"]
    v["account_id"], v["email"] = account_id, email(account_id)
    v["id"] = v["name"] = f"projects/{P}/serviceAccounts/{email(account_id)}"
    v["member"] = sa_member(account_id)
    return r


_n = [0]


def nid():
    _n[0] += 1
    return f"g{_n[0]}"


def project(role, member, **kw):
    return res("google_project_iam_member", nid(), id=nid(), project=P, role=role, member=member, condition=[], **kw)


def on_sa(target_account_id, role, member):
    return res("google_service_account_iam_member", nid(), id=nid(), role=role, member=member, condition=[],
               service_account_id=f"projects/{P}/serviceAccounts/{email(target_account_id)}")


ATK = sa_member("atk")
EVE = "user:eve@example.com"


def scene(*grants):
    """atk (the stolen service account), sql-admin (holds roles/owner on the project), the
    instance runs as app-runtime, Cloud Run as worker-runtime; neither has a grant."""
    return [sa("atk", "atk"), project("roles/owner", sa_member("sql-admin")), *grants]


def run(name, resources, checks, show=False):
    os.makedirs(os.path.join(HERE, "out"), exist_ok=True)
    state = {"format_version": "1.0", "terraform_version": "1.9.0",
             "values": {"root_module": {"resources": copy.deepcopy(BASE) + resources}}}
    sp = os.path.join(HERE, "out", f"gcp-{name}.json")
    json.dump(state, open(sp, "w"), indent=1)
    gen = subprocess.run([B, "import", "terraform", sp], capture_output=True, text=True)
    open(os.path.join(HERE, "out", f"gcp-{name}.infra"), "w").write(gen.stdout)
    if gen.returncode != 0:
        print(f"!! {name}: import failed: {gen.stderr.strip()[:300]}")
        return []
    pp = os.path.join(HERE, "out", f"gcp-{name}.probe.infra")
    with open(pp, "w") as f:
        f.write(f'extends "./gcp-{name}.infra"\n')
        for c, _, _ in checks:
            f.write(c + "\n")
    v = subprocess.run([B, "verify", pp], capture_output=True, text=True)
    lines = (v.stdout + v.stderr).splitlines()
    verdicts = [l for l in lines if l.startswith("cannot(")]
    rows = []
    print(f"=== {name}")
    if show:
        for l in gen.stdout.splitlines():
            if "PermissionSet" in l or (l.startswith("//") and ("iam" in l.lower() or "member" in l or "not modeled" in l)):
                print("   " + l[:300])
    for e in [l for l in lines if "error" in l.lower()]:
        print("   !! " + e.split("out/")[-1])
    for (c, real, remark), got in zip(checks, verdicts):
        tool = got.rsplit(": ", 1)[1]
        kind = "ok" if tool == real else ("OPTIMISTIC" if tool == "met" else "pessimistic")
        rows.append((name, c, real, tool, kind, remark))
        print(f"   {kind:11} real={real:5} tool={tool:5} {c}   # {remark}")
    if len(verdicts) != len(checks):
        print(f"   !! {len(verdicts)} verdicts for {len(checks)} checks")
    return rows


HOLD = 'cannot(ServiceAccountAtk, "hold", ServiceAccountAdmin)'
DEL = 'cannot(ServiceAccountAtk, "delete", SqlDatabaseInstanceOrders)'
EVE_HOLD = 'cannot(IdentityEveExample, "hold", ServiceAccountAdmin)'
EVE_DEL = 'cannot(IdentityEveExample, "delete", SqlDatabaseInstanceOrders)'
