"""Builds secure.tfstate.json, a `terraform show -json` state for secure.tf, without an AWS account.

The method of make_state.py: `terraform plan -refresh=false` on secure.tf (dummy credentials), and
this script fills in what `apply` and a refresh would. secure.tf is shop.tf without Direct Connect,
with security groups in the three forms the provider has (inline `ingress`,
`aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`), a bastion, reports, metrics
(no group written, so the VPC's default group), batch behind a Network Load Balancer with no
security group, and the listeners' target groups (docs/compromise.md, S2a).

usage: python3 make_secure_state.py PLAN_JSON > secure.tfstate.json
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
    fill(f'aws_instance.app["{k}"]', "private_ip", f"10.0.1{'0' if k == 'a' else '1'}.20")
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
fill("aws_db_subnet_group.db", "subnet_ids", sorted(id_of(f'aws_subnet.private["{k}"]') for k in zone))
fill("aws_db_instance.orders", "availability_zone", "ap-northeast-1a")
fill("aws_vpc.shop", "main_route_table_id", "rtb-main-shop")

# ---- S2a: security groups, the instances and load balancers they guard, and the listeners ----

def sg(name):
    return id_of(f"aws_security_group.{name}")

for name in ["alb", "app", "bastion", "reports", "batch", "db"]:
    fill(f"aws_security_group.{name}", "vpc_id", id_of("aws_vpc.shop"))
    # A security group with no inline rule has an empty `ingress` after apply.
    by_addr[f"aws_security_group.{name}"]["values"].setdefault("ingress", [])
# The inline rule of `db` that names `reports`.
by_addr["aws_security_group.db"]["values"]["ingress"][0]["security_groups"] = [sg("reports")]
FILLED.append("aws_security_group.db.ingress[0].security_groups")
fill("aws_vpc_security_group_ingress_rule.app_from_alb", "security_group_id", sg("app"))
fill("aws_vpc_security_group_ingress_rule.app_from_alb", "referenced_security_group_id", sg("alb"))
fill("aws_security_group_rule.bastion_ssh", "security_group_id", sg("bastion"))
fill("aws_vpc_security_group_ingress_rule.batch_from_partner", "security_group_id", sg("batch"))
fill("aws_security_group_rule.db_from_app", "security_group_id", sg("db"))
fill("aws_security_group_rule.db_from_app", "source_security_group_id", sg("app"))
fill("aws_vpc_security_group_ingress_rule.db_from_bastion", "security_group_id", sg("db"))

# A refresh reads every rule of a group into its `ingress`, the rules of the separate resources
# included (the provider's documentation warns against mixing the two forms for this reason).
# The state here is one after a refresh, so the generator meets each rule twice.
def inline(cidrs=(), v6=(), groups=(), self_=False, port=0, proto="tcp"):
    return {"cidr_blocks": list(cidrs), "description": "", "from_port": port,
            "ipv6_cidr_blocks": list(v6), "prefix_list_ids": [], "protocol": proto,
            "security_groups": list(groups), "self": self_, "to_port": port}
refreshed = {
    "app": [inline(groups=[sg("alb")], port=8080)],
    "bastion": [inline(cidrs=["192.168.0.0/16"], port=22)],
    "batch": [inline(cidrs=["198.51.100.0/24"], port=9000)],
    "db": [inline(groups=[sg("app")], port=5432), inline(cidrs=["10.0.0.10/32"], port=5432)],
}
for name, rules in refreshed.items():
    by_addr[f"aws_security_group.{name}"]["values"]["ingress"].extend(rules)
    FILLED.append(f"aws_security_group.{name}.ingress (refresh)")

for k in zone:
    fill(f'aws_instance.app["{k}"]', "vpc_security_group_ids", [sg("app")])
fill("aws_instance.bastion", "subnet_id", id_of('aws_subnet.public["a"]'))
fill("aws_instance.bastion", "availability_zone", "ap-northeast-1a")
fill("aws_instance.bastion", "vpc_security_group_ids", [sg("bastion")])
fill("aws_instance.reports", "subnet_id", id_of('aws_subnet.private["c"]'))
fill("aws_instance.reports", "availability_zone", "ap-northeast-1c")
fill("aws_instance.reports", "private_ip", "10.0.11.30")
fill("aws_instance.reports", "vpc_security_group_ids", [sg("reports")])
fill("aws_instance.batch", "subnet_id", id_of('aws_subnet.private["c"]'))
fill("aws_instance.batch", "availability_zone", "ap-northeast-1c")
fill("aws_instance.batch", "private_ip", "10.0.11.40")
fill("aws_instance.batch", "vpc_security_group_ids", [sg("batch")])
# metrics writes no group: AWS gives it the VPC's default group, which is no resource here.
fill("aws_vpc.shop", "default_security_group_id", "sg-default-shop")
fill("aws_instance.metrics", "subnet_id", id_of('aws_subnet.private["a"]'))
fill("aws_instance.metrics", "availability_zone", "ap-northeast-1a")
fill("aws_instance.metrics", "private_ip", "10.0.10.50")
fill("aws_instance.metrics", "vpc_security_group_ids", ["sg-default-shop"])
fill("aws_lb.alb", "security_groups", [sg("alb")])
# A Network Load Balancer created with no security group has none, and can get none later.
fill("aws_lb.nlb", "security_groups", [])
fill("aws_lb.nlb", "subnets", sorted(id_of(f'aws_subnet.public["{k}"]') for k in zone))
fill("aws_lb_target_group.batch", "vpc_id", id_of("aws_vpc.shop"))
fill("aws_lb_target_group_attachment.batch", "target_group_arn", arn_of("aws_lb_target_group.batch"))
fill("aws_lb_target_group_attachment.batch", "target_id", id_of("aws_instance.batch"))
for listener, lb, tg in [("https", "alb", "app"), ("partner", "nlb", "batch")]:
    fill(f"aws_lb_listener.{listener}", "load_balancer_arn", arn_of(f"aws_lb.{lb}"))
    by_addr[f"aws_lb_listener.{listener}"]["values"]["default_action"][0]["target_group_arn"] = arn_of(f"aws_lb_target_group.{tg}")
    FILLED.append(f"aws_lb_listener.{listener}.default_action[0].target_group_arn")
fill("aws_db_instance.orders", "vpc_security_group_ids", [sg("db")])

state = {
    "format_version": "1.0",
    "terraform_version": plan["terraform_version"],
    "values": {"root_module": {"resources": res}},
}
json.dump(state, sys.stdout, indent=1, sort_keys=True)
print()
print(f"filled {len(FILLED)} attributes", file=sys.stderr)
