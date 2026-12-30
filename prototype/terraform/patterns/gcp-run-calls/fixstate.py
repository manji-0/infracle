"""Puts back the values a real apply gives and mockstate.py does not.

Under the mock, an attribute that Google decides is null (made up, then cleared) and an id is a made-up string. The
provider documents them, for each resource below, under "Attributes Reference"
(https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/<type without google_>). The
configuration writes the same emails in local.sa and the same addresses in local.uri, so that a grant, a push
subscription and a scheduler job name what the state holds.

usage: python3 -I fixstate.py state.mock.json > state.json
"""
import json
import sys

NUMBER = 123456789012
KINDS = {  # the word of a resource in its id
    "google_cloud_run_v2_service": "services",
    "google_cloud_run_v2_job": "jobs",
    "google_cloudfunctions2_function": "functions",
    "google_eventarc_trigger": "triggers",
    "google_cloud_scheduler_job": "jobs",
}


def host(name):
    return f"https://{name}-7f3kq2-an.a.run.app"


def fix(r):
    v, t = r["values"], r["type"]
    project = f"projects/{v.get('project')}"
    if t in KINDS:
        v["id"] = f"{project}/locations/{v.get('location') or v.get('region')}/{KINDS[t]}/{v['name']}"
    if t == "google_service_account":
        email = f"{v['account_id']}@{v['project']}.iam.gserviceaccount.com"
        v["email"], v["member"] = email, f"serviceAccount:{email}"
        v["name"] = v["id"] = f"{project}/serviceAccounts/{email}"
        v["unique_id"] = str(100000000000000000000 + sum(map(ord, email)))
    elif t == "google_cloud_run_v2_service":
        v["uri"] = host(v["name"])
        v["urls"] = [f"https://{v['name']}-{NUMBER}.{v['location']}.run.app", host(v["name"])]
    elif t == "google_cloudfunctions2_function":
        # Google puts a function on a Cloud Run service of the same name.
        v["service_config"][0]["service"] = f"{project}/locations/{v['location']}/services/{v['name']}"
        v["service_config"][0]["uri"] = host(v["name"])
        v["url"] = f"https://{v['location']}-{v['project']}.cloudfunctions.net/{v['name']}"
        for e in v["event_trigger"]:
            e["service_account_email"] = "pusher@patterns-synthetic.iam.gserviceaccount.com"
            e["trigger"] = f"{project}/locations/{v['location']}/triggers/{v['name']}-000001"
            if e["event_type"].endswith("messagePublished"):
                continue
            e["pubsub_topic"] = f"{project}/topics/eventarc-{v['location']}-{v['name']}-000001"
    elif t == "google_eventarc_trigger" and not v["transport"]:
        topic = f"{project}/topics/eventarc-{v['location']}-{v['name']}-001"
        v["transport"] = [{"pubsub": [{"subscription": topic.replace("/topics/", "/subscriptions/"), "topic": topic}]}]
    elif t == "google_pubsub_topic":
        v["id"] = f"{project}/topics/{v['name']}"
    elif t == "google_pubsub_subscription":
        v["id"] = f"{project}/subscriptions/{v['name']}"
    elif t == "google_logging_project_sink":
        v["writer_identity"] = f"serviceAccount:service-{NUMBER}@gcp-sa-logging.iam.gserviceaccount.com"


state = json.load(open(sys.argv[1]))
for resource in state["values"]["root_module"]["resources"]:
    fix(resource)
json.dump(state, sys.stdout, indent=1)
print()
