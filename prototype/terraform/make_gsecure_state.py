"""Builds gsecure.tfstate.json, a `terraform show -json` state for gsecure.tf, without a GCP project.

gsecure.tf is gshop.tf with S2b's additions: firewall rules, network tags, service accounts, a
proxy-only subnet, a regional internal Application Load Balancer, a path matcher on the URL map,
and two more instances. This script runs make_gcp_state.py on the plan (every gshop resource is
still there under the same address) and then fills in what `apply` would for the added resources,
the same way: ids, self links, references as the provider writes them, and computed attributes.

Firewall rules: `network` is the network's self link and `direction` is INGRESS unless written,
as the API returns them. This script does not know whether the provider stores an unset list as
null or as an empty list, or an unset `disabled` as null or false, so it writes both: the rules
allow_ssh and allow_from_bastion get empty lists and `disabled = false`, the others keep the
plan's null. The generator must read both shapes the same.

usage: python3 make_gsecure_state.py PLAN_JSON > gsecure.tfstate.json
"""
import contextlib
import io
import json
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
P = "shop-synthetic"
URL = "https://www.googleapis.com/compute/v1/"

out, err = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
    runpy.run_path(os.path.join(HERE, "make_gcp_state.py"), run_name="__main__")
state = json.loads(out.getvalue())
res = state["values"]["root_module"]["resources"]
by_addr = {r["address"]: r for r in res}
FILLED = []


def val(addr):
    return by_addr[addr]["values"]


def self_link(addr):
    return val(addr)["self_link"]


def fill(addr, attr, value):
    val(addr)[attr] = value
    FILLED.append(f"{addr}.{attr}")


def place(addr, where, coll):
    v = val(addr)
    v["id"] = f"projects/{P}/{where}/{coll}/{v['name']}"
    v["self_link"] = URL + v["id"]


net = "google_compute_network.shop"
region = "regions/asia-northeast1"

# Types make_gcp_state.py does not place.
place("google_compute_region_url_map.admin", region, "urlMaps")
place("google_compute_region_target_http_proxy.admin", region, "targetHttpProxies")
for r in res:
    v = r["values"]
    if r["type"] == "google_compute_firewall":
        place(r["address"], "global", "firewalls")
        v["network"] = self_link("google_compute_network.ops" if r["name"] == "allow_metrics" else net)
        v["direction"] = v.get("direction") or "INGRESS"
        if r["name"] in ("allow_ssh", "allow_from_bastion"):
            v["disabled"] = bool(v.get("disabled"))
            for k in ["source_ranges", "source_tags", "source_service_accounts", "target_tags",
                      "target_service_accounts", "destination_ranges"]:
                v[k] = v.get(k) or []
        FILLED.append(f"{r['address']}.(id, network, direction)")
    if r["type"] == "google_service_account":
        v["name"] = f"projects/{P}/serviceAccounts/{v['email']}"
        v["id"] = v["name"]
        v["unique_id"] = str(100000000000000000000 + len(FILLED))
        FILLED.append(f"{r['address']}.(name, id, unique_id)")

fill("google_compute_subnetwork.proxy", "network", self_link(net))
fill("google_compute_subnetwork.ops", "network", self_link("google_compute_network.ops"))

# Internal addresses for every instance, and the network of the two added ones.
IPS = {'google_compute_instance.app["a"]': "10.0.0.2", 'google_compute_instance.app["b"]': "10.0.0.3",
       "google_compute_instance.bastion": "10.0.16.2", "google_compute_instance.reports": "10.0.0.4",
       "google_compute_instance.metrics": "10.1.0.2"}
for addr, ip in IPS.items():
    nic = val(addr)["network_interface"][0]
    nic["network_ip"] = ip
    FILLED.append(f"{addr}.network_interface[0].network_ip")
for addr, subnet, nat_ip in [("google_compute_instance.reports", "app", None),
                             ("google_compute_instance.metrics", "ops", "203.0.113.11")]:
    nic = val(addr)["network_interface"][0]
    nic["subnetwork"] = self_link(f"google_compute_subnetwork.{subnet}")
    nic["network"] = self_link("google_compute_network.ops" if subnet == "ops" else net)
    for ac in nic["access_config"]:
        ac["nat_ip"] = nat_ip
    FILLED.append(f"{addr}.network_interface[0]")

ig = "google_compute_instance_group.reports"
fill(ig, "instances", [self_link("google_compute_instance.reports")])
fill(ig, "network", self_link(net))
val("google_compute_backend_service.reports")["backend"][0]["group"] = self_link(ig)
fill("google_compute_backend_service.reports", "health_checks", [self_link("google_compute_health_check.app")])
val("google_compute_region_backend_service.admin")["backend"][0]["group"] = self_link(ig)
fill("google_compute_region_backend_service.admin", "health_checks",
     [self_link("google_compute_region_health_check.batch")])

um = val("google_compute_url_map.app")
um["path_matcher"][0]["default_service"] = self_link("google_compute_backend_service.app")
um["path_matcher"][0]["path_rule"][0]["service"] = self_link("google_compute_backend_service.reports")
FILLED.append("google_compute_url_map.app.path_matcher[0]")
fill("google_compute_region_url_map.admin", "default_service",
     self_link("google_compute_region_backend_service.admin"))
fill("google_compute_region_target_http_proxy.admin", "url_map", self_link("google_compute_region_url_map.admin"))
fr = "google_compute_forwarding_rule.admin"
fill(fr, "target", self_link("google_compute_region_target_http_proxy.admin"))
fill(fr, "network", self_link(net))
fill(fr, "subnetwork", self_link("google_compute_subnetwork.app"))
fill(fr, "network_tier", "PREMIUM")
fill(fr, "ip_address", "10.0.0.50")

json.dump(state, sys.stdout, indent=2, sort_keys=True)
print()
print("filled:", ", ".join(FILLED), file=sys.stderr)
