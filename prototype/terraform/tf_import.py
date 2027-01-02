"""Prototype of `infracle import terraform` (docs/terraform.md).

Reads the JSON of `terraform show -json` on a state and prints an .infra model of what the state
says about placement, networks, routes and redundancy. Numbers (mtbf, estimate, ...), services,
flows and scenarios are not in a state; the user writes them in another file of the same directory.

The mapping is the table RESOURCES: one entry per supported resource type. Every other managed
resource is listed at the end as `// not modeled: <address> (<type>)`.

usage: python3 tf_import.py STATE_JSON > generated.infra
"""
import json
import re
import sys


def camel(s):
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", s) if p)


class State:
    def __init__(self, doc):
        self.resources = []
        self.walk(doc["values"]["root_module"])
        self.by_id = {}
        self.by_arn = {}
        for r in self.resources:
            v = r["values"]
            if v.get("id"):
                self.by_id[v["id"]] = r
            if v.get("arn"):
                self.by_arn[v["arn"]] = r

    def walk(self, module):
        for r in module.get("resources", []):
            if r.get("mode", "managed") == "managed":
                self.resources.append(r)
        for child in module.get("child_modules", []):
            self.walk(child)

    def of_type(self, t):
        return [r for r in self.resources if r["type"] == t]


def decl_name(r):
    """aws_subnet.private["a"] -> SubnetPrivateA; module paths are kept as a prefix."""
    addr = r["address"]
    mods = re.findall(r"module\.([A-Za-z0-9_-]+)", addr)
    base = camel(r["type"].removeprefix("aws_")) + camel(r["name"])
    idx = r.get("index")
    suffix = camel(str(idx)) if idx is not None else ""
    if isinstance(idx, int):
        suffix = str(idx)
    return "".join(camel(m) for m in mods) + base + suffix


def tf(r):
    return r["address"].replace('"', "'")


from hybrid import Hybrid


class Gen(Hybrid):
    def __init__(self, state):
        self.s = state
        self.lines = []
        self.names = {}
        self.regions = {}
        self.zones = {}
        self.used = set()
        self.notes = []
        self.locations = {}
        self.imports = set()
        self.hybrid_networks = []
        self.hybrid_decls = []

    def name(self, r):
        return self.names[r["address"]]

    def region_of(self, r):
        reg = r["values"].get("region") or "unknown-region"
        self.regions.setdefault(reg, camel(reg))
        return self.regions[reg]

    def zone(self, az, region):
        if az not in self.zones:
            self.zones[az] = (camel(az), region)
        return self.zones[az][0]

    def run(self):
        s = self.s
        for r in s.resources:
            self.names[r["address"]] = decl_name(r)
        vpcs = s.of_type("aws_vpc")
        subnets = s.of_type("aws_subnet")
        igws = s.of_type("aws_internet_gateway")
        nats = s.of_type("aws_nat_gateway")
        rts = {r["values"]["id"]: r for r in s.of_type("aws_route_table")}
        assoc = {a["values"]["subnet_id"]: a["values"]["route_table_id"]
                 for a in s.of_type("aws_route_table_association") if a["values"].get("subnet_id")}

        # Routes per route table: (cidr, target resource or None, raw target).
        routes = {rid: [] for rid in rts}
        for r in s.of_type("aws_route_table") + s.of_type("aws_route_table_association"):
            self.used.add(r["address"])  # folded into the subnets' `routes`
        for r in s.of_type("aws_route"):
            self.used.add(r["address"])
        for r in s.of_type("aws_lb_listener"):
            self.used.add(r["address"])  # a listener does not fail apart from its load balancer
        for rid, rt in rts.items():
            for blk in rt["values"].get("route") or []:
                routes[rid].append(self.route_entry(blk))
        for rr in s.of_type("aws_route"):
            v = rr["values"]
            if v.get("route_table_id") in routes:
                routes[v["route_table_id"]].append(self.route_entry(v))

        self.prepare_hybrid()
        public = set()  # subnets with a route to an internet gateway
        body = []
        for sn in subnets:
            v = sn["values"]
            rid = assoc.get(v["id"])
            entries = routes.get(rid, []) if rid else None
            region = self.region_of(sn)
            az = self.zone(v["availability_zone"], region)
            vpc = self.s.by_id.get(v.get("vpc_id"))
            fields = [f'label: "{tf(sn)}"', f"in: {az}"]
            if vpc:
                fields.append(f"partOf: {self.name(vpc)}")
            rt_text, is_public = self.route_table(sn, rid, entries)
            if is_public:
                public.add(self.name(sn))
            if rt_text:
                fields.append(rt_text)
            fields.append(f'terraform: "{tf(sn)}"')
            body.append(self.const(sn, "Network", fields))
            self.used.add(sn["address"])

        out = []
        for reg, n in sorted(self.regions.items()):
            out.append(f'const {n}: Region = {{ label: "{reg}" }}')
        for az, (n, reg) in sorted(self.zones.items()):
            out.append(f'const {n}: Zone = {{ label: "{az}", in: {reg} }}')
        for loc, n in sorted(self.locations.items()):
            out.append(f'const {n}: Domain = {{ label: "{loc}" }}')
        if igws:
            keys = ", ".join(f"{p}: {self.name(igws[0])}" for p in sorted(public))
            rt = f", routes: {{ {keys} }}" if keys else ""
            out.append(f'const Internet: Network = {{ label: "インターネット"{rt} }}')
        for vpc in vpcs:
            out.append(self.const(vpc, "Network", [f'label: "{tf(vpc)}"',
                                                     f"in: {self.region_of(vpc)}",
                                                     f'terraform: "{tf(vpc)}"']))
            self.used.add(vpc["address"])
        out += body
        out += self.hybrid_networks
        for g in igws:
            vpc = self.s.by_id.get(g["values"].get("vpc_id"))
            att = [self.name(vpc), "Internet"] if vpc else ["Internet"]
            out.append(self.const(g, "Component", [f'label: "{tf(g)}"', 'type: "igw"',
                                                   f"in: {self.region_of(g)}",
                                                   f"attaches: [{', '.join(att)}]",
                                                   f'terraform: "{tf(g)}"']))
            self.used.add(g["address"])
        for n in nats:
            sn = self.s.by_id[n["values"]["subnet_id"]]
            az = self.zone(sn["values"]["availability_zone"], self.region_of(sn))
            out.append(self.const(n, "Component", [f'label: "{tf(n)}"', 'type: "nat"', f"in: {az}",
                                                   f"attaches: [{self.name(sn)}]",
                                                   f'terraform: "{tf(n)}"']))
            self.used.add(n["address"])
            eip = self.s.by_id.get(n["values"].get("allocation_id"))
            if eip:
                self.used.add(eip["address"])  # the NAT gateway's address, not a failure point
        out += self.hybrid_decls
        out += self.compute()
        out += self.notes_text()
        return out

    def route_entry(self, v):
        cidr = v.get("cidr_block") or v.get("destination_cidr_block")
        for attr in ("gateway_id", "nat_gateway_id", "transit_gateway_id",
                     "vpc_peering_connection_id", "network_interface_id"):
            if v.get(attr):
                return (cidr, self.s.by_id.get(v[attr]), v[attr])
        return (cidr, None, None)

    def route_table(self, sn, rid, entries):
        if rid is not None:
            rt = next(r for r in self.s.of_type("aws_route_table") if r["values"]["id"] == rid)
            unread = []  # a connection with BGP may carry anything behind the gateway
            for g in sorted(set(rt["values"].get("propagating_vgws") or []) | self.propagated.get(rid, set())):
                gw = self.s.by_id.get(g)
                self.notes.append(f"{tf(sn)}: routes propagated from {gw['address'] if gw else g} "
                                  "are not in the state; write their keys by hand")
                hops = [f"uncertain({self.name(c)})" for c, static in self.conns.get(g, []) if static is None]
                if hops:
                    unread.append(f"{self.far[g]}: {hops[0] if len(hops) == 1 else '[' + ', '.join(hops) + ']'}")
        if rid is None:
            self.notes.append(f"{tf(sn)}: no route table association; the VPC main route table "
                              "is not in the state, so the subnet has no routes")
            return None, False
        keys = []
        public = False
        for cidr, target, raw in entries:
            if target is None:
                self.notes.append(f"{tf(sn)}: route {cidr} -> {raw}: target not in the state")
                continue
            if target["type"] in ("aws_vpn_gateway", "aws_vpc_peering_connection",
                                  "aws_ec2_transit_gateway"):
                kh = self.hybrid_route(sn, cidr, target)
                if kh:
                    keys.append(kh)
                continue
            if target["type"] not in ("aws_internet_gateway", "aws_nat_gateway"):
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: "
                                  f"{target['type']} is not modeled yet")
                continue
            if cidr != "0.0.0.0/0":
                self.notes.append(f"{tf(sn)}: route {cidr}: only 0.0.0.0/0 maps to a key")
                continue
            keys.append(f"default: {self.name(target)}")
            public = public or target["type"] == "aws_internet_gateway"
        # Two routes may name one key (two destinations behind a peer VPC outside the state).
        # The same hops are written once; different hops cannot be told apart, so neither is.
        merged = {}
        for k in keys:
            name, hops = k.split(": ", 1)
            merged.setdefault(name, []).append(hops)
        out = []
        for name, hs in merged.items():
            if len(set(hs)) == 1:
                out.append(f"{name}: {hs[0]}")
            else:
                self.notes.append(f"{tf(sn)}: routes to {name} go by different hops; neither is written")
        keys = out + unread
        return (f"routes: {{ {', '.join(keys)} }}" if keys else None), public

    def compute(self):
        s = self.s
        out = []
        tg_members = {}
        for a in s.of_type("aws_lb_target_group_attachment"):
            tg = s.by_arn.get(a["values"].get("target_group_arn"))
            inst = s.by_id.get(a["values"].get("target_id"))
            if tg and inst:
                tg_members.setdefault(tg["address"], []).append(inst["address"])
            self.used.add(a["address"])
        member_of = {}
        for tg in s.of_type("aws_lb_target_group"):
            out.append(self.const(tg, "Role", [f'label: "{tf(tg)}"', "needs: 1",
                                               f'terraform: "{tf(tg)}"']))
            self.used.add(tg["address"])
            for m in tg_members.get(tg["address"], []):
                member_of.setdefault(m, []).append(self.name(tg))
        for i in s.of_type("aws_instance"):
            v = i["values"]
            sn = s.by_id.get(v.get("subnet_id"))
            az = self.zone(v["availability_zone"], self.region_of(i))
            fields = [f'label: "{tf(i)}"', f"in: {az}"]
            if sn:
                fields.append(f"attaches: [{self.name(sn)}]")
            if i["address"] in member_of:
                fields.append(f"fulfils: [{', '.join(member_of[i['address']])}]")
            fields.append(f'terraform: "{tf(i)}"')
            out.append(self.const(i, "Ec2Instance", fields))
            self.imports.add("Ec2Instance")
            self.used.add(i["address"])
        for lb in s.of_type("aws_lb"):
            sns = [s.by_id[x] for x in lb["values"].get("subnets") or [] if x in s.by_id]
            out.append(self.const(lb, "Component", [
                f'label: "{tf(lb)}"', 'type: "lb"', f"in: {self.region_of(lb)}",
                f"attaches: [{', '.join(self.name(x) for x in sns)}]", f'terraform: "{tf(lb)}"']))
            self.used.add(lb["address"])
        groups = {g["values"]["name"]: g for g in s.of_type("aws_db_subnet_group")}
        for db in s.of_type("aws_db_instance"):
            v = db["values"]
            g = groups.get(v.get("db_subnet_group_name"))
            sns = [s.by_id[x] for x in (g["values"].get("subnet_ids") or [])] if g else []
            if g:
                self.used.add(g["address"])
            region = self.region_of(db)
            primary_az = v.get("availability_zone")
            att = ", ".join(self.name(x) for x in sns)
            if v.get("multi_az"):
                self.notes.append(f"{tf(db)}: switchover 120s is AWS's typical failover time, "
                                  "not an upper bound; meetsRto reads it as one, so replace it "
                                  "with a bound you can stand behind")
                role = self.name(db)
                self.imports.add("RdsMultiAz")
                out.append(self.const(db, "RdsMultiAz", [f'label: "{tf(db)}"', "needs: 1",
                                                         "switchover: 120s", 'replication: "sync"',
                                                         f'terraform: "{tf(db)}"']))
                azs = sorted({x["values"]["availability_zone"] for x in sns})
                others = [a for a in azs if a != primary_az]
                standby_az = others[0] if len(others) == 1 else None
                if standby_az is None:
                    self.notes.append(f"{tf(db)}: the standby zone is not in the state; "
                                      f"the subnet group spans {', '.join(azs)}")
                for tag, az, prim in (("Primary", primary_az, True), ("Standby", standby_az, False)):
                    f = [f'label: "{tf(db)} ({tag.lower()})"', 'type: "rdbms"']
                    if az:
                        f.append(f"in: {self.zone(az, region)}")
                    # A member's interface is in the subnet of its own zone.
                    own = [x for x in sns if x["values"]["availability_zone"] == az]
                    if own:
                        f.append(f"attaches: [{', '.join(self.name(x) for x in own)}]")
                    f.append(f"fulfils: {'primary(' + role + ')' if prim else role}")
                    out.append(f"const {role}{tag}: Component = {{ {', '.join(f)} }}")
            else:
                f = [f'label: "{tf(db)}"', f"in: {self.zone(primary_az, region)}"]
                if att:
                    f.append(f"attaches: [{att}]")
                f.append(f'terraform: "{tf(db)}"')
                self.imports.add("RdsSingleAz")
                out.append(self.const(db, "RdsSingleAz", f))
            self.used.add(db["address"])
        return out

    def notes_text(self):
        out = [""]
        for n in self.notes:
            out.append(f"// note: {n}")
        for r in self.s.resources:
            if r["address"] not in self.used:
                out.append(f"// not modeled: {r['address']} ({r['type']})")
        return out

    def const(self, r, ty, fields):
        # The language has no `terraform` field yet (docs/terraform.md adds it); the prototype
        # keeps the address in the label so the generated model checks today.
        fields = [f for f in fields if not f.startswith("terraform:")]
        return f"const {self.name(r)}: {ty} = {{ {', '.join(fields)} }}"


def main():
    state = State(json.load(open(sys.argv[1])))
    g = Gen(state)
    body = g.run()
    print(f"// generated by tf_import.py from {sys.argv[1].split('/')[-1]}")
    print('import { ' + ", ".join(sorted(g.imports)) + ' } from "aws"')
    print()
    for line in body:
        print(line)


if __name__ == "__main__":
    main()
