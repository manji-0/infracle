"""Puts back the values a real apply gives a service account and mockstate.py does not.

Under the mock, google_service_account's email, name and member are null (made up, then cleared)
and its id is a made-up string. The provider documents them as
email = <account_id>@<project>.iam.gserviceaccount.com, name = id =
projects/<project>/serviceAccounts/<email>, member = serviceAccount:<email>
(https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/google_service_account#attributes-reference).
The configuration writes the same emails in locals.sa, so grants and runtimes name them.

usage: python3 -I fixstate.py state.mock.json > state.json
"""
import json
import sys

s = json.load(open(sys.argv[1]))
for r in s["values"]["root_module"]["resources"]:
    v = r["values"]
    if r["type"] == "google_service_account":
        email = f"{v['account_id']}@{v['project']}.iam.gserviceaccount.com"
        v["email"] = email
        v["name"] = v["id"] = f"projects/{v['project']}/serviceAccounts/{email}"
        v["member"] = f"serviceAccount:{email}"
        v["unique_id"] = str(100000000000000000000 + sum(map(ord, email)))
json.dump(s, sys.stdout, indent=1)
print()
