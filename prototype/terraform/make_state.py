"""Builds shop.tfstate.json, a `terraform show -json` state for shop.tf, without an AWS account.

`terraform plan -refresh=false` on shop.tf (dummy credentials) gives the planned values of every
resource instance, but every id and every reference to an id is "known after apply". This script
keeps the planned values as they are and fills in what `apply` would: an id (and arn) per instance,
and each reference attribute set to the id of the instance it points to. The references are
resolved by hand below, following shop.tf, where every `[each.key]` picks the instance with the
same key. Attributes the API would add (an instance's availability_zone from its subnet, the RDS
primary's zone) are filled in the same way and marked in FILLED.

usage: python3 make_state.py PLAN_JSON > shop.tfstate.json
"""
import json
import re
import sys

plan = json.load(open(sys.argv[1]))
res = plan["planned_values"]["root_module"]["resources"]


def key_of(address):
    m = re.search(r'\["([^"]+)"\]$', address)
    return m.group(1) if m else None


def ident(r):
    base = r["type"].replace("aws_", "")
    k = key_of(r["address"])
    return f"{base}-{r['name']}" + (f"-{k}" if k else "")


by_addr = {r["address"]: r for r in res}
for r in res:
    r["values"]["id"] = ident(r)
    r["values"]["arn"] = "arn:aws:synthetic:" + ident(r)
    k = key_of(r["address"])
    if k is not None:
        r["index"] = k


def id_of(addr):
    return by_addr[addr]["values"]["id"]


def arn_of(addr):
    return by_addr[addr]["values"]["arn"]


FILLED = []


def fill(addr, attr, value):
    by_addr[addr]["values"][attr] = value
    FILLED.append(f"{addr}.{attr}")


zone = {"a": "ap-northeast-1a", "c": "ap-northeast-1c"}
for k in zone:
    fill(f'aws_subnet.public["{k}"]', "vpc_id", id_of("aws_vpc.shop"))
    fill(f'aws_subnet.private["{k}"]', "vpc_id", id_of("aws_vpc.shop"))
    fill(f'aws_nat_gateway.nat["{k}"]', "subnet_id", id_of(f'aws_subnet.public["{k}"]'))
    fill(f'aws_nat_gateway.nat["{k}"]', "allocation_id", id_of(f'aws_eip.nat["{k}"]'))
    fill(f'aws_route_table_association.public["{k}"]', "subnet_id", id_of(f'aws_subnet.public["{k}"]'))
    fill(f'aws_route_table_association.public["{k}"]', "route_table_id", id_of("aws_route_table.public"))
    fill(f'aws_route_table.private["{k}"]', "vpc_id", id_of("aws_vpc.shop"))
    fill(f'aws_route_table_association.private["{k}"]', "subnet_id", id_of(f'aws_subnet.private["{k}"]'))
    fill(f'aws_route_table_association.private["{k}"]', "route_table_id", id_of(f'aws_route_table.private["{k}"]'))
    fill(f'aws_route.private_default["{k}"]', "route_table_id", id_of(f'aws_route_table.private["{k}"]'))
    fill(f'aws_route.private_default["{k}"]', "nat_gateway_id", id_of(f'aws_nat_gateway.nat["{k}"]'))
    fill(f'aws_route.private_onprem["{k}"]', "route_table_id", id_of(f'aws_route_table.private["{k}"]'))
    fill(f'aws_route.private_onprem["{k}"]', "gateway_id", id_of("aws_vpn_gateway.vgw"))
    fill(f'aws_instance.app["{k}"]', "subnet_id", id_of(f'aws_subnet.private["{k}"]'))
    fill(f'aws_instance.app["{k}"]', "availability_zone", zone[k])
    fill(f'aws_lb_target_group_attachment.app["{k}"]', "target_group_arn", arn_of("aws_lb_target_group.app"))
    fill(f'aws_lb_target_group_attachment.app["{k}"]', "target_id", id_of(f'aws_instance.app["{k}"]'))

fill("aws_internet_gateway.igw", "vpc_id", id_of("aws_vpc.shop"))
fill("aws_vpn_gateway.vgw", "vpc_id", id_of("aws_vpc.shop"))
fill("aws_route_table.public", "vpc_id", id_of("aws_vpc.shop"))
by_addr["aws_route_table.public"]["values"]["route"][0]["gateway_id"] = id_of("aws_internet_gateway.igw")
FILLED.append("aws_route_table.public.route[0].gateway_id")
fill("aws_vpn_connection.onprem", "vpn_gateway_id", id_of("aws_vpn_gateway.vgw"))
fill("aws_vpn_connection.onprem", "customer_gateway_id", id_of("aws_customer_gateway.onprem"))
fill("aws_lb.alb", "subnets", sorted(id_of(f'aws_subnet.public["{k}"]') for k in zone))
fill("aws_lb_target_group.app", "vpc_id", id_of("aws_vpc.shop"))
fill("aws_lb_listener.http", "load_balancer_arn", arn_of("aws_lb.alb"))
fill("aws_db_subnet_group.db", "subnet_ids", sorted(id_of(f'aws_subnet.private["{k}"]') for k in zone))
fill("aws_db_instance.orders", "availability_zone", "ap-northeast-1a")
fill("aws_vpc.shop", "main_route_table_id", "rtb-main-shop")

state = {
    "format_version": "1.0",
    "terraform_version": plan["terraform_version"],
    "values": {"root_module": {"resources": res}},
}
json.dump(state, sys.stdout, indent=1, sort_keys=True)
print()
print(f"filled {len(FILLED)} attributes", file=sys.stderr)
