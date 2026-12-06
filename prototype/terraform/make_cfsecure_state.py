"""Builds cfsecure.tfstate.json: the state of gsecure.tf and of cfsecure.tf in one document.

The method of make_state.py, make_gsecure_state.py and make_edge_state.py: `terraform plan
-refresh=false` on cfsecure.tf (dummy credentials for the three providers) gives the planned
values; this script fills in what `apply` and a refresh would: ids, the references to them, the
addresses the APIs choose, and a Cloudflare zone's plan. The Google resources of gsecure.tfstate.json
are kept unchanged; cfsecure.tf's Google resources refer to them by their self links.

usage: python3 make_cfsecure_state.py CFSECURE_PLAN_JSON GSECURE_STATE_JSON > cfsecure.tfstate.json
"""
import json
import sys

plan = json.load(open(sys.argv[1]))
gsecure = json.load(open(sys.argv[2]))
res = plan["planned_values"]["root_module"]["resources"]
by = {r["address"]: r for r in res}
FILLED = []
P = "shop-synthetic"
URL = "https://www.googleapis.com/compute/v1/"


def val(addr):
    return by[addr]["values"]


def fill(addr, attr, value):
    val(addr)[attr] = value
    FILLED.append(f"{addr}.{attr}")


# AWS: ids as make_secure_state.py writes them.
for r in res:
    if r["type"].startswith("aws_"):
        ident = f"{r['type'].replace('aws_', '')}-{r['name']}"
        r["values"]["id"] = ident
        r["values"]["arn"] = "arn:aws:synthetic:" + ident
vpc = val("aws_vpc.cms")["id"]
fill("aws_vpc.cms", "main_route_table_id", "rtb-main-cms")
fill("aws_vpc.cms", "default_security_group_id", "sg-default-cms")
fill("aws_internet_gateway.cms", "vpc_id", vpc)
fill("aws_subnet.cms", "vpc_id", vpc)
fill("aws_route_table.cms", "vpc_id", vpc)
val("aws_route_table.cms")["route"][0]["gateway_id"] = val("aws_internet_gateway.cms")["id"]
FILLED.append("aws_route_table.cms.route[0].gateway_id")
fill("aws_route_table_association.cms", "subnet_id", val("aws_subnet.cms")["id"])
fill("aws_route_table_association.cms", "route_table_id", val("aws_route_table.cms")["id"])
sg = val("aws_security_group.cf_only")["id"]
fill("aws_security_group.cf_only", "vpc_id", vpc)
fill("aws_vpc_security_group_ingress_rule.cf_wide", "security_group_id", sg)
# A refresh reads the separate rule into the group's `ingress` too (make_secure_state.py).
val("aws_security_group.cf_only")["ingress"].append(
    {"cidr_blocks": ["104.16.0.0/12"], "description": "", "from_port": 443, "ipv6_cidr_blocks": [],
     "prefix_list_ids": [], "protocol": "tcp", "security_groups": [], "self": False, "to_port": 443})
FILLED.append("aws_security_group.cf_only.ingress (refresh)")
fill("aws_instance.cms", "subnet_id", val("aws_subnet.cms")["id"])
fill("aws_instance.cms", "availability_zone", "ap-northeast-1a")
fill("aws_instance.cms", "private_ip", "10.20.0.10")
fill("aws_instance.cms", "public_ip", "203.0.113.30")
fill("aws_instance.cms", "vpc_security_group_ids", [sg])

# Google: places, the network, and the portal's addresses.
fw = val("google_compute_firewall.allow_cloudflare")
fw["id"] = f"projects/{P}/global/firewalls/{fw['name']}"
fw["self_link"] = URL + fw["id"]
fw["direction"] = fw.get("direction") or "INGRESS"
FILLED.append("google_compute_firewall.allow_cloudflare.(id, self_link, direction)")
portal = val("google_compute_instance.portal")
portal["id"] = f"projects/{P}/zones/{portal['zone']}/instances/{portal['name']}"
portal["self_link"] = URL + portal["id"]
nic = portal["network_interface"][0]
nic["network"] = URL + f"projects/{P}/global/networks/shop"
nic["network_ip"] = "10.0.16.3"
nic["access_config"][0]["nat_ip"] = "203.0.113.31"
FILLED.append("google_compute_instance.portal.(id, self_link, network_interface[0])")

# Cloudflare: ids, the zone's plan and the references, as make_edge_state.py writes them.
for n, r in enumerate((r for r in res if r["type"].startswith("cloudflare_")), start=1):
    r["values"]["id"] = f"{0x200 + n:032x}"
zone = val("cloudflare_zone.shop")
zone["plan"] = {"id": f"{0xB0:032x}", "legacy_id": "business", "name": "Business Website",
                "is_subscribed": True, "can_subscribe": False, "externally_managed": False,
                "currency": "USD", "frequency": "monthly", "legacy_discount": False, "price": 200}
zone["status"] = "active"
FILLED.append("cloudflare_zone.shop.(plan, status)")
for addr in ["cloudflare_load_balancer.www", "cloudflare_load_balancer.status",
             "cloudflare_dns_record.cms", "cloudflare_dns_record.mail"]:
    fill(addr, "zone_id", zone["id"])
for pool in ["gcp", "cms"]:
    fill(f"cloudflare_load_balancer_pool.{pool}", "monitor", val("cloudflare_load_balancer_monitor.http")["id"])
for lb, pool in [("www", "gcp"), ("status", "cms")]:
    pid = val(f"cloudflare_load_balancer_pool.{pool}")["id"]
    fill(f"cloudflare_load_balancer.{lb}", "default_pools", [pid])
    fill(f"cloudflare_load_balancer.{lb}", "fallback_pool", pid)
    for k in ["region_pools", "pop_pools", "country_pools"]:
        val(f"cloudflare_load_balancer.{lb}")[k] = {}

state = gsecure
state["values"]["root_module"]["resources"] = gsecure["values"]["root_module"]["resources"] + res
json.dump(state, sys.stdout, indent=2, sort_keys=True)
print()
print("filled:", ", ".join(FILLED), file=sys.stderr)
