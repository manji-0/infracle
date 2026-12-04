"""Builds gshop.tfstate.json, a `terraform show -json` state for gshop.tf, without a GCP project.

Same method as make_state.py: `terraform plan -refresh=false` on gshop.tf (a dummy access token)
gives the planned values, and this script fills in what `apply` would: the id and self_link of
every instance, each reference set to the instance it points to, and the attributes the API
computes. The references follow gshop.tf, where every `[each.key]` picks the instance with the
same key.

The provider writes references in more than one form, and this script uses each form the
provider documents, so the generator is tried on all of them:
- a full URL `https://www.googleapis.com/compute/v1/projects/P/...` (the self_link): a subnet's
  `network`, an instance's subnetwork, an instance group's `instances`, a backend's `group`,
  a forwarding rule's `target`, a NAT's subnetwork `name`;
- the relative id `projects/P/global/networks/N`: Cloud SQL's `private_network`, a regional
  forwarding rule's `backend_service`;
- a bare name: a NAT's `router`, a route's `next_hop_gateway`.

usage: python3 make_gcp_state.py PLAN_JSON > gshop.tfstate.json
"""
import json
import re
import sys

P = "shop-synthetic"
URL = "https://www.googleapis.com/compute/v1/"
plan = json.load(open(sys.argv[1]))
res = plan["planned_values"]["root_module"]["resources"]
by_addr = {r["address"]: r for r in res}

# The collection and scope of each type's id (projects/P/<scope>/<collection>/<name>).
COLLECTION = {
    "google_compute_network": ("global", "networks"),
    "google_compute_subnetwork": ("region", "subnetworks"),
    "google_compute_router": ("region", "routers"),
    "google_compute_instance": ("zone", "instances"),
    "google_compute_instance_group": ("zone", "instanceGroups"),
    "google_compute_instance_template": ("global", "instanceTemplates"),
    "google_compute_region_instance_group_manager": ("region", "instanceGroupManagers"),
    "google_compute_health_check": ("global", "healthChecks"),
    "google_compute_region_health_check": ("region", "healthChecks"),
    "google_compute_backend_service": ("global", "backendServices"),
    "google_compute_region_backend_service": ("region", "backendServices"),
    "google_compute_url_map": ("global", "urlMaps"),
    "google_compute_target_http_proxy": ("global", "targetHttpProxies"),
    "google_compute_global_forwarding_rule": ("global", "forwardingRules"),
    "google_compute_forwarding_rule": ("region", "forwardingRules"),
    "google_compute_global_address": ("global", "addresses"),
    "google_compute_route": ("global", "routes"),
}


def key_of(address):
    m = re.search(r'\["([^"]+)"\]$', address)
    return m.group(1) if m else None


def name_of(r):
    v = r["values"]
    if v.get("name"):
        return v["name"]
    return v.get("name_prefix", r["name"]) + "20261204"


for r in res:
    v = r["values"]
    k = key_of(r["address"])
    if k is not None:
        r["index"] = k
    v["project"] = P
    if r["type"] in COLLECTION:
        scope, coll = COLLECTION[r["type"]]
        where = {"global": "global", "region": f"regions/{v.get('region')}",
                 "zone": f"zones/{v.get('zone')}"}[scope]
        v["name"] = name_of(r)
        v["id"] = f"projects/{P}/{where}/{coll}/{v['name']}"
        v["self_link"] = URL + v["id"]


def self_link(addr):
    return by_addr[addr]["values"]["self_link"]


def ident(addr):
    return by_addr[addr]["values"]["id"]


FILLED = []


def fill(addr, attr, value):
    by_addr[addr]["values"][attr] = value
    FILLED.append(f"{addr}.{attr}")


net = "google_compute_network.shop"
for s in ["app", "web"]:
    fill(f"google_compute_subnetwork.{s}", "network", self_link(net))
fill("google_compute_router.nat", "network", self_link(net))
nat = by_addr["google_compute_router_nat.nat"]["values"]
nat["id"] = f"{P}/asia-northeast1/nat-router/nat"
nat["subnetwork"][0]["name"] = self_link("google_compute_subnetwork.app")
FILLED.append("google_compute_router_nat.nat.subnetwork[0].name")

for addr, subnet in [('google_compute_instance.app["a"]', "app"),
                     ('google_compute_instance.app["b"]', "app"),
                     ("google_compute_instance.bastion", "web")]:
    nic = by_addr[addr]["values"]["network_interface"][0]
    nic["subnetwork"] = self_link(f"google_compute_subnetwork.{subnet}")
    nic["network"] = self_link(net)
    for ac in nic["access_config"]:
        ac["nat_ip"] = "203.0.113.10"
    FILLED.append(f"{addr}.network_interface[0]")
tmpl = by_addr["google_compute_instance_template.batch"]["values"]["network_interface"][0]
tmpl["subnetwork"] = self_link("google_compute_subnetwork.app")
tmpl["network"] = self_link(net)

for k in ["a", "b"]:
    ig = f'google_compute_instance_group.app["{k}"]'
    fill(ig, "instances", [self_link(f'google_compute_instance.app["{k}"]')])
    fill(ig, "network", self_link(net))

mig = "google_compute_region_instance_group_manager.batch"
fill(mig, "instance_group", URL + f"projects/{P}/regions/asia-northeast1/instanceGroups/batch")
by_addr[mig]["values"]["version"][0]["instance_template"] = ident("google_compute_instance_template.batch")

bs = by_addr["google_compute_backend_service.app"]["values"]
for b, k in zip(bs["backend"], ["a", "b"]):
    b["group"] = self_link(f'google_compute_instance_group.app["{k}"]')
FILLED.append("google_compute_backend_service.app.backend[*].group")
fill("google_compute_backend_service.app", "health_checks", [self_link("google_compute_health_check.app")])
rbs = by_addr["google_compute_region_backend_service.batch"]["values"]
rbs["backend"][0]["group"] = by_addr[mig]["values"]["instance_group"]
fill("google_compute_region_backend_service.batch", "health_checks",
     [self_link("google_compute_region_health_check.batch")])

fill("google_compute_url_map.app", "default_service", self_link("google_compute_backend_service.app"))
fill("google_compute_target_http_proxy.app", "url_map", self_link("google_compute_url_map.app"))
fill("google_compute_global_forwarding_rule.app", "target", self_link("google_compute_target_http_proxy.app"))
fill("google_compute_global_forwarding_rule.app", "network_tier", "PREMIUM")
fill("google_compute_global_forwarding_rule.app", "ip_address", "198.51.100.7")
fr = "google_compute_forwarding_rule.batch"
fill(fr, "backend_service", ident("google_compute_region_backend_service.batch"))
fill(fr, "network", self_link(net))
fill(fr, "subnetwork", self_link("google_compute_subnetwork.app"))
fill(fr, "network_tier", "PREMIUM")
fill("google_compute_global_address.sql", "network", self_link(net))
fill("google_compute_route.proxy", "network", self_link(net))
snc = "google_service_networking_connection.sql"
fill(snc, "network", ident(net))
by_addr[snc]["values"]["id"] = f"{ident(net)}:servicenetworking.googleapis.com"

for name in ["orders", "cache"]:
    addr = f"google_sql_database_instance.{name}"
    v = by_addr[addr]["values"]
    v["id"] = v["name"]
    v["self_link"] = f"https://sqladmin.googleapis.com/sql/v1beta4/projects/{P}/instances/{v['name']}"
    s = v["settings"][0]
    s["effective_availability_type"] = s["availability_type"]
    FILLED.append(f"{addr}.settings[0].effective_availability_type")
v = by_addr["google_sql_database_instance.orders"]["values"]
v["settings"][0]["ip_configuration"][0]["private_network"] = ident(net)
v["private_ip_address"] = "10.10.0.3"
v = by_addr["google_sql_database_instance.cache"]["values"]
v["settings"][0]["ip_configuration"] = [{"ipv4_enabled": True, "private_network": None}]
v["public_ip_address"] = "198.51.100.20"

state = {
    "format_version": "1.0",
    "terraform_version": plan["terraform_version"],
    "values": {"root_module": {"resources": res}},
}
json.dump(state, sys.stdout, indent=2, sort_keys=True)
print()
print("filled:", ", ".join(FILLED), file=sys.stderr)
