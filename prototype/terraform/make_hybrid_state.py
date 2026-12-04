"""Builds hybrid.tfstate.json, a `terraform show -json` state for hybrid.tf, without an AWS account.

Same idea as make_state.py, but the references are resolved from the plan's own configuration
instead of by hand: for every attribute whose expression references `<resource>.id`, the planned
value is set to the id of the instance it points to. `[each.key]` picks the instance with the same
key, `["a"]` the instance "a", and a reference to a whole for_each resource inside a list (a `for`
expression) gives every instance's id. Attributes the API computes from other resources are
filled by hand at the end and listed in FILLED.

usage: python3 make_hybrid_state.py PLAN_JSON > hybrid.tfstate.json
"""
import json
import re
import sys

plan = json.load(open(sys.argv[1]))
res = plan["planned_values"]["root_module"]["resources"]
conf = {r["address"]: r for r in plan["configuration"]["root_module"]["resources"]}


def key_of(address):
    m = re.search(r'\["([^"]+)"\]$', address)
    return m.group(1) if m else None


def base_of(address):
    return re.sub(r'\[[^]]*\]$', "", address)


by_addr = {r["address"]: r for r in res}
instances = {}
for r in res:
    k = key_of(r["address"])
    ident = r["type"].replace("aws_", "") + "-" + r["name"] + (f"-{k}" if k else "")
    r["values"]["id"] = ident
    r["values"]["arn"] = "arn:aws:synthetic:" + ident
    if k is not None:
        r["index"] = k
    instances.setdefault(base_of(r["address"]), []).append(r)


def resolve(refs, key):
    """The id (or list of ids) an expression's references point to, or None."""
    for ref in refs:
        m = re.match(r'^(aws_[a-z0-9_]+\.[a-z0-9_]+)(\["([^"]+)"\]|\[each\.key\])?\.id$', ref)
        if m:
            base, k = m.group(1), m.group(3)
            if m.group(2) == "[each.key]":
                return by_addr[f'{base}["{key}"]']["values"]["id"]
            if k is not None:
                return by_addr[f'{base}["{k}"]']["values"]["id"]
            if "each.key" in refs and key is not None:
                return by_addr[f'{base}["{key}"]']["values"]["id"]
            if base in by_addr:
                return by_addr[base]["values"]["id"]
    for ref in refs:  # `aws_x.y[each.key].id` is recorded as ["aws_x.y", "each.key"]
        if "each.key" in refs and key is not None and ref in instances:
            return by_addr[f'{ref}["{key}"]']["values"]["id"]
    for ref in refs:  # a whole for_each resource inside a `for` expression
        if re.match(r"^aws_[a-z0-9_]+\.[a-z0-9_]+$", ref) and ref in instances:
            return sorted(x["values"]["id"] for x in instances[ref])
    return None


FILLED = []
for r in res:
    c = conf[base_of(r["address"])]
    key = key_of(r["address"])
    for attr, expr in c.get("expressions", {}).items():
        if attr == "route":
            continue  # nested blocks; filled by hand below
        if isinstance(expr, dict) and "references" in expr:
            v = resolve(expr["references"], key)
            if v is not None:
                if attr == "subnet_ids" and not isinstance(v, list):
                    v = [v]
                r["values"][attr] = v
                FILLED.append(f"{r['address']}.{attr}")
        elif isinstance(expr, list):  # nested blocks: route { ... }
            for i, blk in enumerate(expr):
                for battr, bexpr in blk.items():
                    if isinstance(bexpr, dict) and "references" in bexpr:
                        v = resolve(bexpr["references"], key)
                        if v is not None:
                            r["values"][attr][i][battr] = v
                            FILLED.append(f"{r['address']}.{attr}[{i}].{battr}")


def fill(addr, attr, value):
    by_addr[addr]["values"][attr] = value
    FILLED.append(f"{addr}.{attr} (computed)")


by_addr["aws_route_table.data"]["values"]["route"][0]["vpc_peering_connection_id"] = \
    by_addr["aws_vpc_peering_connection.data"]["values"]["id"]
by_addr["aws_route_table.shared"]["values"]["route"][0]["transit_gateway_id"] = \
    by_addr["aws_ec2_transit_gateway.hub"]["values"]["id"]
by_addr["aws_route_table.app2"]["values"]["route"][0]["gateway_id"] = \
    by_addr["aws_vpn_gateway.vgw2"]["values"]["id"]
FILLED += ["aws_route_table.data.route[0]", "aws_route_table.shared.route[0]",
           "aws_route_table.app2.route[0]"]

# Computed by the API from other resources.
fill('aws_instance.app', "availability_zone", "ap-northeast-1a")
for name in ("tokyo", "osaka", "backup", "tgw", "app2"):
    routes = [{"destination_cidr_block": by_addr[a]["values"]["destination_cidr_block"],
               "source": "Static", "state": "available"}
              for a in by_addr if a.startswith(f"aws_vpn_connection_route.{name}")]
    fill(f"aws_vpn_connection.{name}", "routes", sorted(routes, key=lambda x: x["destination_cidr_block"]))
fill('aws_route_table.app["c"]', "propagating_vgws", [by_addr["aws_vpn_gateway.vgw"]["values"]["id"]])
fill('aws_route_table.app["a"]', "propagating_vgws", [])
for a in ("aws_vpc_peering_connection.data", "aws_vpc_peering_connection.partner"):
    fill(a, "peer_region", "ap-northeast-1")
fill("aws_vpc_peering_connection.data", "peer_owner_id", "123456789012")
gw = by_addr["aws_ec2_transit_gateway.hub"]["values"]
for a in ("aws_ec2_transit_gateway_vpc_attachment.app", "aws_ec2_transit_gateway_vpc_attachment.shared"):
    # Unknown in the plan, always present in a state (the provider's default is true).
    fill(a, "transit_gateway_default_route_table_association", True)
    fill(a, "transit_gateway_default_route_table_propagation", True)
for attr in ("association_default_route_table_id", "propagation_default_route_table_id"):
    fill("aws_ec2_transit_gateway.hub", attr, "tgw-rtb-default")

state = {
    "format_version": "1.0",
    "terraform_version": plan["terraform_version"],
    "values": {"root_module": {"resources": res}},
}
json.dump(state, sys.stdout, indent=1, sort_keys=True)
print()
print(f"filled {len(FILLED)} attributes", file=sys.stderr)
