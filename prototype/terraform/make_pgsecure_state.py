"""Builds pgsecure.tfstate.json: the state of gsecure.tf and of pgsecure.tf in one document.

The method of make_gsecure_state.py and make_cfsecure_state.py: `terraform plan -refresh=false`
on pgsecure.tf (a dummy access token) gives the planned values; this script fills in what
`apply` and a refresh would: ids, the references to them, the addresses the APIs choose. The
resources of gsecure.tfstate.json are kept unchanged; pgsecure.tf refers to them by their self
links and the emails of their service accounts.

Two values come from the defaults of the services, not from the plan:

- a Cloud Run service with no service account runs as the Compute Engine default service account
  of the project (`<number>-compute@developer.gserviceaccount.com`): "If you don't specify a
  service account when the Cloud Run resource is created, Cloud Run uses this service account"
  (https://docs.cloud.google.com/run/docs/securing/service-identity, read 2026-12-07). A refresh
  writes it into `template.service_account`;
- a function's page (https://docs.cloud.google.com/functions/docs/securing/function-identity)
  does not state its default; a function runs as a Cloud Run service, so the same account is
  assumed in `service_config.service_account_email`, and in `event_trigger.service_account_email`
  of a trigger with none.

The `topic` of a grant is written as a refresh leaves it is not known without an apply: the
plan's short name is kept for some grants and the full name written for others, so that a
reading handles both.

usage: python3 make_pgsecure_state.py PGSECURE_PLAN_JSON GSECURE_STATE_JSON > pgsecure.tfstate.json
"""
import json
import sys

plan = json.load(open(sys.argv[1]))
gsecure = json.load(open(sys.argv[2]))
res = plan["planned_values"]["root_module"]["resources"]
by = {r["address"]: r for r in res}
P = "shop-synthetic"
NUMBER = "123456789012"
DEFAULT_SA = f"{NUMBER}-compute@developer.gserviceaccount.com"
REGION = "asia-northeast1"


def val(addr):
    return by[addr]["values"]


def topic_id(name):
    return f"projects/{P}/topics/{name}"


# Topics.
for r in res:
    if r["type"] == "google_pubsub_topic":
        v = r["values"]
        v["id"] = topic_id(v["name"])
        v["message_storage_policy"] = []

# Service accounts: as gsecure's.
for i, r in enumerate(x for x in res if x["type"] == "google_service_account"):
    v = r["values"]
    v["id"] = v["name"] = f"projects/{P}/serviceAccounts/{v['email']}"
    v["unique_id"] = f"1000000000000000001{i:02d}"

# Cloud Run services.
for r in res:
    if r["type"] == "google_cloud_run_v2_service":
        v = r["values"]
        name = v["name"]
        v["id"] = f"projects/{P}/locations/{v['location']}/services/{name}"
        v["uid"] = f"uid-{name}"
        v["uri"] = f"https://{name}-a1b2c3d4e5-an.a.run.app"
        v["urls"] = [v["uri"]]
        v["etag"] = f"etag-{name}"
        v["generation"] = "1"
        v["observed_generation"] = "1"
        v["latest_created_revision"] = v["latest_ready_revision"] = (
            f"projects/{P}/locations/{v['location']}/services/{name}/revisions/{name}-00001-abc"
        )
        v["traffic"] = [{"percent": 100, "type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST",
                         "revision": "", "tag": ""}]
        t = v["template"][0]
        if not t.get("service_account"):
            t["service_account"] = DEFAULT_SA

# Functions.
for r in res:
    if r["type"] == "google_cloudfunctions2_function":
        v = r["values"]
        name = v["name"]
        v["id"] = f"projects/{P}/locations/{v['location']}/functions/{name}"
        v["environment"] = "GEN_2"
        v["state"] = "ACTIVE"
        v["url"] = f"https://{REGION}-{P}.cloudfunctions.net/{name}"
        sc = v.get("service_config") or [{}]
        if not v.get("service_config"):
            v["service_config"] = sc
        sc[0].setdefault("service_account_email", None)
        if not sc[0]["service_account_email"]:
            sc[0]["service_account_email"] = DEFAULT_SA
        # Neither function has a variable or a secret, and a state gives the attributes all the same.
        sc[0].setdefault("environment_variables", {})
        sc[0].setdefault("secret_environment_variables", [])
        sc[0].setdefault("secret_volumes", [])
        for build in v.get("build_config") or []:
            build.setdefault("environment_variables", {})
        sc[0]["service"] = f"projects/{P}/locations/{v['location']}/services/{name}"
        sc[0]["uri"] = f"https://{name}-a1b2c3d4e5-an.a.run.app"
        et = v["event_trigger"][0]
        et["trigger"] = f"projects/{P}/locations/{REGION}/triggers/{name}-123456"
        et["service_account_email"] = DEFAULT_SA
notifier = val("google_cloudfunctions2_function.notifier")
notifier["event_trigger"][0]["pubsub_topic"] = topic_id("orders")
val("google_cloudfunctions2_function.partner_sync")["event_trigger"][0]["pubsub_topic"] = topic_id(
    "partner-in")

# Subscriptions: the API writes the topic's full name.
TOPIC_OF = {
    "jobs-worker": "jobs", "results-reports": "results", "audit-pull": "audit",
    "jobs-dead-pull": "jobs-dead", "orders-bq": "orders",
}
for r in res:
    if r["type"] == "google_pubsub_subscription":
        v = r["values"]
        v["id"] = f"projects/{P}/subscriptions/{v['name']}"
        v["ack_deadline_seconds"] = 10
        v["expiration_policy"] = [{"ttl": "2678400s"}]
        if v["name"] in TOPIC_OF:
            v["topic"] = topic_id(TOPIC_OF[v["name"]])
jobs_worker = val("google_pubsub_subscription.jobs_worker")
jobs_worker["push_config"][0]["push_endpoint"] = val("google_cloud_run_v2_service.worker")["uri"] + "/push"
jobs_worker["dead_letter_policy"][0]["dead_letter_topic"] = topic_id("jobs-dead")
val("google_pubsub_subscription.open_intake")["push_config"][0]["push_endpoint"] = val(
    "google_cloud_run_v2_service.intake")["uri"]

# The custom role.
role = val("google_project_iam_custom_role.audit_writer")
role["id"] = role["name"] = f"projects/{P}/roles/{role['role_id']}"
role["deleted"] = False
val("google_pubsub_topic_iam_member.audit_notifier")["role"] = role["id"]

# Grants. The full topic name for orders and results; the short one for the rest.
FULL = {"google_pubsub_topic_iam_member.orders_app", "google_pubsub_topic_iam_member.results_worker"}
for r in res:
    t, v = r["type"], r["values"]
    if t.startswith("google_pubsub_topic_iam_"):
        v["project"] = P
        if r["address"] in FULL:
            v["topic"] = topic_id(v["topic"])
        tail = v.get("role", "") + ("/" + v["member"] if "member" in v else "")
        v["id"] = f"{topic_id(v['topic'].split('/')[-1])}/{tail}".rstrip("/")
        v["etag"] = "BwYsynthetic="
    elif t == "google_pubsub_subscription_iam_member":
        v["project"] = P
        v["id"] = f"projects/{P}/subscriptions/{v['subscription']}/{v['role']}/{v['member']}"
        v["etag"] = "BwYsynthetic="
    elif t.startswith("google_project_iam_") and t != "google_project_iam_custom_role":
        tail = v["role"] + ("/" + v["member"] if "member" in v else "")
        v["id"] = f"{P}/{tail}"
        v["etag"] = "BwYsynthetic="

# The data source the topic policy reads: a state keeps it, in mode "data".
data = plan["prior_state"]["values"]["root_module"]["resources"]

state = gsecure
state["values"]["root_module"]["resources"] = (
    gsecure["values"]["root_module"]["resources"] + data + res)
json.dump(state, sys.stdout, indent=2, sort_keys=True)
