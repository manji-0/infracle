"""T2 rules of the prototype (docs/terraform.md#対応表-t2aws): VPN, Direct Connect, VPC peering and
Transit Gateway. Mixed into tf_import.Gen.

The rule throughout: write a link or a route hop only when ids in the state prove it. What the
state cannot prove (which destinations a BGP session carries, routes propagated from a gateway, a
Transit Gateway's own route tables) is left out and named in a `// note:`.
"""
import re


def cidr_name(cidr):
    return "Cidr" + "_".join(re.split(r"[./]", cidr))


class Hybrid:
    def prepare_hybrid(self):
        s = self.s
        self.cidr_of = {}  # cidr -> VPC or subnet resource in the state
        for r in s.of_type("aws_vpc") + s.of_type("aws_subnet"):
            if r["values"].get("cidr_block"):
                self.cidr_of.setdefault(r["values"]["cidr_block"], r)
        self.propagated = {}
        for p in s.of_type("aws_vpn_gateway_route_propagation"):
            self.propagated.setdefault(p["values"]["route_table_id"], set()).add(p["values"]["vpn_gateway_id"])
            self.used.add(p["address"])

        # Virtual private gateways and the VPC each is attached to.
        self.vgw_vpc = {}
        for g in s.of_type("aws_vpn_gateway"):
            if g["values"].get("vpc_id"):
                self.vgw_vpc[g["values"]["id"]] = g["values"]["vpc_id"]
        for a in s.of_type("aws_vpn_gateway_attachment"):
            self.vgw_vpc[a["values"]["vpn_gateway_id"]] = a["values"]["vpc_id"]
            self.used.add(a["address"])

        # Connections per gateway: VPN connections and Direct Connect connections.
        self.conns = {}  # vgw id -> [(resource, static cidrs or None)]
        self.cgw_parent = {}  # customer gateway id -> vgw id
        for c in s.of_type("aws_vpn_connection"):
            v = c["values"]
            if v.get("transit_gateway_id"):
                self.notes.append(f"{tf(c)}: ends on a Transit Gateway, not on a VPC; "
                                  "not modeled yet")
                self.used.add(c["address"])
                continue
            g = v.get("vpn_gateway_id")
            if g not in self.vgw_vpc:
                self.notes.append(f"{tf(c)}: its virtual private gateway is not attached to a "
                                  "VPC in the state")
                self.used.add(c["address"])
                continue
            static = {x["destination_cidr_block"] for x in v.get("routes") or []} \
                if v.get("static_routes_only") else None
            self.conns.setdefault(g, []).append((c, static))
        for r in s.of_type("aws_vpn_connection_route"):
            self.used.add(r["address"])  # folded into the connection's static routes

        dxgw_vgws = {}  # dx gateway id -> vgw ids
        for a in s.of_type("aws_dx_gateway_association"):
            v = a["values"]
            if v.get("associated_gateway_id") in self.vgw_vpc:
                dxgw_vgws.setdefault(v["dx_gateway_id"], set()).add(v["associated_gateway_id"])
            self.used.add(a["address"])
        for x in s.of_type("aws_dx_gateway"):
            self.used.add(x["address"])
        vif_vgws = {}  # dx connection id -> vgw ids
        for vif in s.of_type("aws_dx_private_virtual_interface"):
            v = vif["values"]
            gws = {v["vpn_gateway_id"]} if v.get("vpn_gateway_id") else dxgw_vgws.get(v.get("dx_gateway_id"), set())
            vif_vgws.setdefault(v.get("connection_id"), set()).update(g for g in gws if g in self.vgw_vpc)
            self.used.add(vif["address"])
        for vif in s.of_type("aws_dx_transit_virtual_interface"):
            self.notes.append(f"{tf(vif)}: a transit virtual interface ends on a Transit Gateway; "
                              "not modeled yet")
            self.used.add(vif["address"])
        for d in s.of_type("aws_dx_connection"):
            gws = vif_vgws.get(d["values"]["id"], set())
            if len(gws) != 1:
                why = "no private virtual interface reaches a VPC" if not gws else \
                    "its virtual interfaces reach more than one gateway"
                self.notes.append(f"{tf(d)}: {why}; no link is written")
                self.used.add(d["address"])
                continue
            (g,) = gws
            self.conns.setdefault(g, []).append((d, None))

        # The far side: one network per group of gateways that share a customer gateway. A
        # customer gateway is one device, so what is behind it is behind every gateway it serves.
        parent = {g: g for g in self.vgw_vpc}

        def find(g):
            while parent[g] != g:
                g = parent[g]
            return g
        first_gw = {}
        for g, conns in self.conns.items():
            for c, _ in conns:
                cg = c["values"].get("customer_gateway_id")
                if cg is None:
                    continue
                if cg in first_gw:
                    a, b = find(first_gw[cg]), find(g)
                    if a != b:
                        parent[max(a, b, key=self.order)] = min(a, b, key=self.order)
                else:
                    first_gw[cg] = g
        self.far = {}  # vgw id -> name of the far-side network
        for g in sorted(self.vgw_vpc, key=self.order):
            gw = s.by_id[g]
            if g not in self.conns:
                self.notes.append(f"{tf(gw)}: no connection in the state; nothing is reached "
                                  "through it")
                self.used.add(gw["address"])
                continue
            root = find(g)
            if root == g:
                self.hybrid_networks.append(self.const(gw, "Network", [
                    f'label: "{tf(gw)}"', f'terraform: "{tf(gw)}"']))
            else:
                self.notes.append(f"{tf(gw)}: shares a customer gateway with "
                                  f"{s.by_id[root]['address']}; both reach the network "
                                  f"{self.name(s.by_id[root])}")
            self.far[g] = self.name(s.by_id[root])
            self.used.add(gw["address"])
        for cg_id, g in first_gw.items():
            cg = s.by_id.get(cg_id)
            if cg is None:
                continue
            self.hybrid_networks.append(self.const(cg, "Network", [
                f'label: "{tf(cg)}"', f"partOf: {self.far[g]}", f'terraform: "{tf(cg)}"']))
            self.used.add(cg["address"])
        self.cidr_nets = {}  # (far network, cidr) -> name, filled by hybrid_route
        self.taken = set()
        for g, conns in self.conns.items():
            vpc = s.by_id[self.vgw_vpc[g]]
            for c, static in conns:
                if c["type"] == "aws_vpn_connection":
                    far = self.name(s.by_id[c["values"]["customer_gateway_id"]])
                    self.imports.add("SiteToSiteVpn")
                    self.hybrid_decls.append(self.const(c, "SiteToSiteVpn", [
                        f'label: "{tf(c)}"', f"in: {self.region_of(c)}",
                        f"between: [{self.name(vpc)}, {far}]", f'terraform: "{tf(c)}"']))
                    if static is None and len(conns) > 1:
                        self.notes.append(f"{tf(c)}: BGP; which destinations it carries is not "
                                          "in the state, so no route names it")
                else:
                    loc = c["values"]["location"]
                    self.locations.setdefault(loc, "DxLocation" + self.camel_word(loc))
                    self.imports.add("DirectConnect")
                    self.hybrid_decls.append(self.const(c, "DirectConnect", [
                        f'label: "{tf(c)}"', f"in: {self.locations[loc]}",
                        f"between: [{self.name(vpc)}, {self.far[g]}]",
                        f'terraform: "{tf(c)}"']))
                    if len(conns) > 1:
                        self.notes.append(f"{tf(c)}: BGP; which destinations it carries is not "
                                          "in the state, so no route names it")
                self.used.add(c["address"])

        # VPC peering.
        self.peer_net = {}  # peering id -> {vpc id: network name on the other side}
        for pcx in s.of_type("aws_vpc_peering_connection"):
            v = pcx["values"]
            req = s.by_id.get(v.get("vpc_id"))
            acc = s.by_id.get(v.get("peer_vpc_id"))
            if req is None:
                self.notes.append(f"{tf(pcx)}: the requester VPC is not in the state")
                self.used.add(pcx["address"])
                continue
            if acc is None:
                peer = "PeerVpc" + self.camel_word(v["peer_vpc_id"])
                self.hybrid_networks.append(f'const {peer}: Network = {{ label: "{v["peer_vpc_id"]}" }}')
            else:
                peer = self.name(acc)
            ins = [self.region_of(req)]
            self.hybrid_decls.append(self.const(pcx, "Link", [
                f'label: "{tf(pcx)}"', 'type: "peering"', f"in: {', '.join(ins)}",
                f"between: [{self.name(req)}, {peer}]", f'terraform: "{tf(pcx)}"']))
            self.peer_net[v["id"]] = {req["values"]["id"]: peer}
            if acc is not None:
                self.peer_net[v["id"]][acc["values"]["id"]] = self.name(req)
            self.used.add(pcx["address"])
        for a in s.of_type("aws_vpc_peering_connection_accepter"):
            self.used.add(a["address"])

        # Transit Gateway.
        self.tgw_ok = {}  # tgw id -> (attachment subnets per vpc id, reason it is not proven)
        custom = [r for t in ("aws_ec2_transit_gateway_route_table", "aws_ec2_transit_gateway_route",
                              "aws_ec2_transit_gateway_route_table_association",
                              "aws_ec2_transit_gateway_route_table_propagation")
                  for r in s.of_type(t)]
        for r in custom:
            self.used.add(r["address"])
        for t in s.of_type("aws_ec2_transit_gateway"):
            v = t["values"]
            atts = [a for a in s.of_type("aws_ec2_transit_gateway_vpc_attachment")
                    if a["values"].get("transit_gateway_id") == v["id"]]
            per_vpc = {}
            for a in atts:
                per_vpc.setdefault(a["values"]["vpc_id"], []).extend(
                    s.by_id[x] for x in a["values"].get("subnet_ids") or [] if x in s.by_id)
                self.used.add(a["address"])
            why = None
            if v.get("default_route_table_association") != "enable" or \
                    v.get("default_route_table_propagation") != "enable":
                why = "default route table association or propagation is off"
            elif any(a["values"].get("transit_gateway_default_route_table_association") is not True or
                     a["values"].get("transit_gateway_default_route_table_propagation") is not True
                     for a in atts):
                why = "an attachment is not associated with or propagated to the default route table"
            elif any(r["values"].get("transit_gateway_id") == v["id"] for r in custom
                     if r["type"] == "aws_ec2_transit_gateway_route_table") or custom:
                why = "the state has its own route tables or routes"
            self.tgw_ok[v["id"]] = (per_vpc, why)
            if why:
                self.notes.append(f"{tf(t)}: {why}; which attachment reaches which is not proven, "
                                  "so no route names it")
            zones = [{x["values"]["availability_zone"] for x in sns} for sns in per_vpc.values()]
            ty = "TransitGatewayMultiAz" if zones and all(len(z) >= 2 for z in zones) else "TransitGateway"
            self.imports.add(ty)
            sns = [x for xs in per_vpc.values() for x in xs]
            self.hybrid_decls.append(self.const(t, ty, [
                f'label: "{tf(t)}"', f"in: {self.region_of(t)}",
                f"attaches: [{', '.join(self.name(x) for x in sns)}]", f'terraform: "{tf(t)}"']))
            self.used.add(t["address"])

    def camel_word(self, w):
        return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", w) if p)

    def hybrid_route(self, sn, cidr, target):
        """The `key: hops` text for one route to a gateway, or None with a note."""
        s = self.s
        t = target["type"]
        tid = target["values"]["id"]
        vpc_id = sn["values"].get("vpc_id")
        if t == "aws_vpn_gateway":
            conns = self.conns.get(tid, [])
            # The destination network is written even when no hop is proven, so that a BGP
            # connection can be added to its key by hand.
            far = self.far.get(tid)
            if far is None:
                return None
            key = self.cidr_nets.get((far, cidr))
            if key is None:
                key = cidr_name(cidr)
                n = 2
                while key in self.taken:
                    key = f"{cidr_name(cidr)}{n}"
                    n += 1
                self.taken.add(key)
                self.cidr_nets[(far, cidr)] = key
                self.hybrid_networks.append(
                    f'const {key}: Network = {{ label: "{cidr}", partOf: {far} }}')
            hops = [c for c, static in conns if static is not None and cidr in static]
            if not hops and len(conns) == 1 and conns[0][1] is None:
                # The gateway's only connection, and a BGP one: traffic for the route can leave
                # the gateway by no other way. That it is advertised is assumed and noted.
                hops = [conns[0][0]]
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: "
                                  f"{conns[0][0]['address']} is the gateway's only connection; "
                                  "that it carries the route is assumed")
            if not hops:
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: no connection "
                                  "is proven to carry it")
                return None
            return f"{key}: {self.hops_text(hops)}"
        if t == "aws_vpc_peering_connection":
            other = self.peer_net.get(tid, {}).get(vpc_id)
            if other is None:
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: the subnet's "
                                  "VPC is not a side of the peering")
                return None
            peer_ids = self.vpc_ids_named(other)
            if not peer_ids:  # the peer VPC is not in the state: all it receives is behind it
                return f"{other}: {self.name(target)}"
            found = self.exact_in(cidr, peer_ids)
            if len(found) != 1:
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: {cidr} is not "
                                  f"the CIDR of one network of {other} in the state")
                return None
            return f"{self.name(found[0])}: {self.name(target)}"
        if t == "aws_ec2_transit_gateway":
            per_vpc, why = self.tgw_ok.get(tid, ({}, "not in the state"))
            if why:
                return None
            if vpc_id not in per_vpc:
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: the subnet's VPC "
                                  "has no attachment")
                return None
            zone = sn["values"]["availability_zone"]
            if zone not in {x["values"]["availability_zone"] for x in per_vpc[vpc_id]}:
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: no attachment "
                                  f"subnet in {zone}, so traffic from this subnet cannot reach it")
                return None
            found = self.exact_in(cidr, set(per_vpc) - {vpc_id})
            if len(found) != 1:
                self.notes.append(f"{tf(sn)}: route {cidr} -> {target['address']}: {cidr} is not "
                                  "the CIDR of one network of another attached VPC in the state")
                return None
            return f"{self.name(found[0])}: {self.name(target)}"
        return None

    def order(self, rid):
        return self.s.resources.index(self.s.by_id[rid])

    def exact_in(self, cidr, vpc_ids):
        """VPCs and subnets of the given VPCs whose CIDR is exactly `cidr`."""
        return [r for r in self.s.of_type("aws_vpc") + self.s.of_type("aws_subnet")
                if r["values"].get("cidr_block") == cidr and
                (r["values"]["id"] if r["type"] == "aws_vpc" else r["values"].get("vpc_id")) in vpc_ids]

    def vpc_ids_named(self, name):
        return {v["values"]["id"] for v in self.s.of_type("aws_vpc") if self.name(v) == name}

    def hops_text(self, hops):
        names = [self.name(h) for h in hops]
        return names[0] if len(names) == 1 else f"[{', '.join(names)}]"


def tf(r):
    return r["address"].replace('"', "'")
