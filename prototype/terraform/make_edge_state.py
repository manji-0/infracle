"""Builds edge.tfstate.json: the state of gshop.tf and of edge.tf (Cloudflare) in one document.

Same method as make_state.py: `terraform plan -refresh=false` on edge.tf (a dummy API token)
gives the planned values; this script fills in the ids, the references to them and what the API
computes: a zone's plan (`plan.legacy_id`, here "business"), a pool's id in the load balancer's
`default_pools` and `fallback_pool`, a record's `zone_id`. The Google resources are those of
gshop.tfstate.json, unchanged: one state holding both providers, as one root module does.

usage: python3 make_edge_state.py EDGE_PLAN_JSON GSHOP_STATE_JSON > edge.tfstate.json
"""
import json
import sys

plan = json.load(open(sys.argv[1]))
gshop = json.load(open(sys.argv[2]))
res = plan["planned_values"]["root_module"]["resources"]
by = {r["address"]: r for r in res}
ACCOUNT = "0123456789abcdef0123456789abcdef"


def ident(n):
    return f"{n:032x}"


for n, r in enumerate(res, start=1):
    r["values"]["id"] = ident(0x100 + n)
zone = by["cloudflare_zone.shop"]["values"]
zone["plan"] = {"id": ident(0xB0), "legacy_id": "business", "name": "Business Website",
                "is_subscribed": True, "can_subscribe": False, "externally_managed": False,
                "currency": "USD", "frequency": "monthly", "legacy_discount": False, "price": 200}
zone["status"] = "active"
for addr in ["cloudflare_load_balancer.www", "cloudflare_dns_record.api", "cloudflare_dns_record.mail"]:
    by[addr]["values"]["zone_id"] = zone["id"]
for addr in ["cloudflare_load_balancer_pool.gcp", "cloudflare_load_balancer_pool.aws"]:
    by[addr]["values"]["monitor"] = by["cloudflare_load_balancer_monitor.http"]["values"]["id"]
lb = by["cloudflare_load_balancer.www"]["values"]
lb["default_pools"] = [by["cloudflare_load_balancer_pool.gcp"]["values"]["id"],
                       by["cloudflare_load_balancer_pool.aws"]["values"]["id"]]
lb["fallback_pool"] = by["cloudflare_load_balancer_pool.aws"]["values"]["id"]
lb["region_pools"] = {}
lb["pop_pools"] = {}
lb["country_pools"] = {}

state = gshop
state["values"]["root_module"]["resources"] = gshop["values"]["root_module"]["resources"] + res
json.dump(state, sys.stdout, indent=2, sort_keys=True)
print()
