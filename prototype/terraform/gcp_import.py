"""Prototype of T3 of `infracle import terraform`: Google Cloud (docs/terraform.md, T3 GCP).

Reads a `terraform show -json` state and prints the declarations its google_* resources make, in
the format of `infracle import terraform`. It is separate from tf_import.py, which reads aws_*.

The rules that differ from AWS:
- A VPC network is global: no `in`. A subnetwork is regional: `in` its region.
- Routes belong to a network, not to a subnet. A subnetwork's `default` route is the Cloud NAT
  that serves it, written only when the network's best untagged route to 0.0.0.0/0 goes to the
  default internet gateway. A network that keeps its default routes
  (`delete_default_routes_on_create` false) has the system route, priority 1000.
- An instance with an external IP attaches to `Internet` itself: its traffic does not go
  through Cloud NAT. One without goes by the subnetwork's routes.
- References are matched by the path after `https://www.googleapis.com/compute/<version>/`: a
  full URL and a relative id name the same resource.

usage: python3 gcp_import.py STATE_JSON > generated.infra
"""
import json
import re
import sys

URL = re.compile(r"^https://www\.googleapis\.com/compute/[^/]+/")
MEMORY_OPTIMIZED = ("m1-", "m2-", "m3-", "m4-", "x4-")
EXTERNAL = ("EXTERNAL", "EXTERNAL_MANAGED")
IGW = re.compile(r"(^|/)default-internet-gateway$")


def camel(s):
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", s) if p)


def path(ref):
    return URL.sub("", ref) if ref else None


def region_of_zone(zone):
    return zone.rsplit("-", 1)[0]


def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


class State:
    def __init__(self, doc):
        self.resources = []
        self.walk(doc["values"]["root_module"])
        self.by_path = {}
        for r in self.resources:
            v = r["values"]
            for key in ("id", "self_link"):
                if v.get(key):
                    self.by_path.setdefault(path(v[key]), r)

    def walk(self, module):
        for r in module.get("resources", []):
            if r.get("mode", "managed") == "managed":
                self.resources.append(r)
        for child in module.get("child_modules", []):
            self.walk(child)

    def of_type(self, *types):
        return [r for r in self.resources if r["type"] in types]

    def get(self, ref, *types):
        r = self.by_path.get(path(ref)) if ref else None
        return r if r is not None and r["type"] in types else None


def base_name(r):
    t = r["type"]
    t = t.removeprefix("google_compute_") if t.startswith("google_compute_") else t.removeprefix("google_")
    mods = re.findall(r"module\.([A-Za-z0-9_-]+)", r["address"])
    idx = r.get("index")
    suffix = "" if idx is None else (str(idx) if isinstance(idx, int) else camel(str(idx)))
    return "".join(camel(m) for m in mods) + camel(t) + camel(r["name"]) + suffix


FOLDED = {
    "google_compute_route", "google_compute_router", "google_compute_instance_group",
    "google_compute_url_map", "google_compute_region_url_map",
    "google_compute_target_http_proxy", "google_compute_target_https_proxy",
    "google_compute_region_target_http_proxy", "google_compute_region_target_https_proxy",
    "google_service_networking_connection",
}
IGNORED = {
    "google_compute_health_check", "google_compute_region_health_check",
    "google_compute_global_address", "google_compute_address",
}
DECLARES = [
    "google_compute_network", "google_compute_subnetwork", "google_compute_router_nat",
    "google_compute_backend_service", "google_compute_region_backend_service",
    "google_compute_instance", "google_compute_global_forwarding_rule",
    "google_compute_forwarding_rule", "google_sql_database_instance",
]


class Gen:
    def __init__(self, s):
        self.s = s
        self.decls = []  # (name, type, fields, address or None)
        self.names = {}
        self.used = set()
        self.notes = []
        self.regions = []
        self.zones = {}
        self.imports = set()
        self.internet = False
        self.igw_default = {}  # network address -> bool

    def name(self, r):
        return self.names[r["address"]]

    def assign(self, r):
        base = base_name(r)
        n, i = base, 2
        while n in self.used:
            n, i = f"{base}{i}", i + 1
        self.used.add(n)
        self.names[r["address"]] = n
        return n

    def region(self, name):
        if name not in self.regions:
            self.regions.append(name)
        return "R:" + name

    def zone(self, name):
        self.zones.setdefault(name, region_of_zone(name))
        self.region(region_of_zone(name))
        return "Z:" + name

    def decl(self, r, ty, fields, preset=True, name=None, address=True):
        if preset:
            self.imports.add(ty)
        n = name or self.assign(r)
        self.decls.append((n, ty, fields, r["address"] if address else None, r["address"]))

    # ---- networks and routes ----------------------------------------------------------------

    def network(self, r):
        v = r["values"]
        routes = [x for x in self.s.of_type("google_compute_route")
                  if self.s.get(x["values"].get("network"), "google_compute_network") is r]
        default = []
        if not v.get("delete_default_routes_on_create"):
            default.append((1000, "igw", None))
        for x in routes:
            xv = x["values"]
            if xv.get("dest_range") != "0.0.0.0/0":
                self.notes.append(f"{x['address']}: route {xv.get('dest_range')} is not modeled")
                continue
            if xv.get("tags"):
                self.notes.append(f"{x['address']}: route 0.0.0.0/0 applies only to instances "
                                  f"tagged {', '.join(sorted(xv['tags']))}; not modeled")
                continue
            hop = "igw" if IGW.search(xv.get("next_hop_gateway") or "") else "other"
            default.append((xv.get("priority", 1000), hop, x["address"]))
        if default:
            best = min(p for p, _, _ in default)
            hops = {h for p, h, _ in default if p == best}
            self.igw_default[r["address"]] = hops == {"igw"}
            if hops != {"igw"}:
                others = sorted(a for p, h, a in default if p == best and h != "igw")
                self.notes.append(f"{r['address']}: the best route to 0.0.0.0/0 is "
                                  f"{', '.join(others)}, which is not modeled; no default route is written")
        else:
            self.igw_default[r["address"]] = False
        self.decl(r, "VpcNetwork", [])

    def nat_routers(self, nat):
        v = nat["values"]
        rid = f"projects/{v.get('project')}/regions/{v.get('region')}/routers/{v.get('router')}"
        return self.s.get(rid, "google_compute_router")

    def nats_serving(self, subnet):
        out = []
        sv = subnet["values"]
        for nat in self.s.of_type("google_compute_router_nat"):
            router = self.nat_routers(nat)
            if router is None:
                continue
            net = self.s.get(router["values"].get("network"), "google_compute_network")
            if net is None or self.s.get(sv.get("network"), "google_compute_network") is not net:
                continue
            if router["values"].get("region") != sv.get("region"):
                continue
            mode = nat["values"].get("source_subnetwork_ip_ranges_to_nat")
            if mode in ("ALL_SUBNETWORKS_ALL_IP_RANGES", "ALL_SUBNETWORKS_ALL_PRIMARY_IP_RANGES"):
                out.append(nat)
            elif mode == "LIST_OF_SUBNETWORKS":
                for e in nat["values"].get("subnetwork", []):
                    if self.s.get(e.get("name"), "google_compute_subnetwork") is subnet:
                        ranges = set(e.get("source_ip_ranges_to_nat") or [])
                        if ranges & {"ALL_IP_RANGES", "PRIMARY_IP_RANGE"}:
                            out.append(nat)
                        else:
                            self.notes.append(f"{subnet['address']}: {nat['address']} serves only "
                                              "secondary ranges, which are not modeled")
        return out

    def subnetwork(self, r):
        v = r["values"]
        net = self.s.get(v.get("network"), "google_compute_network")
        fields = [("in", [self.region(v["region"])])]
        if net is not None:
            fields.append(("partOf", net["address"]))
        nats = self.nats_serving(r)
        if nats and net is not None:
            if self.igw_default.get(net["address"]):
                fields.append(("routes", [("default", [n["address"] for n in nats])]))
            else:
                self.notes.append(f"{r['address']}: {', '.join(n['address'] for n in nats)} serves it, "
                                  "but the network has no default route to the internet gateway")
        self.decl(r, "Subnetwork", fields)

    def router_nat(self, r):
        router = self.nat_routers(r)
        if router is None:
            self.notes.append(f"{r['address']}: its router {r['values'].get('router')} is not in the state")
            return
        net = self.s.get(router["values"].get("network"), "google_compute_network")
        attaches = ([net["address"]] if net else []) + ["Internet"]
        self.internet = True
        self.decl(r, "CloudNat", [("in", [self.region(router["values"]["region"])]),
                                  ("attaches", attaches)])

    # ---- backends ---------------------------------------------------------------------------

    def groups_of(self, bs):
        """The instances of the unmanaged groups a backend service sends to."""
        out = []
        for b in bs["values"].get("backend", []):
            g = b.get("group")
            ig = self.s.get(g, "google_compute_instance_group")
            if ig is not None:
                for i in ig["values"].get("instances") or []:
                    inst = self.s.get(i, "google_compute_instance")
                    if inst is not None and inst not in out:
                        out.append(inst)
                continue
            mig = [m for m in self.s.of_type("google_compute_instance_group_manager",
                                             "google_compute_region_instance_group_manager")
                   if path(m["values"].get("instance_group")) == path(g)]
            if mig:
                self.notes.append(f"{bs['address']}: the instances of {mig[0]['address']} are not "
                                  "in the state; the role has no member")
            else:
                self.notes.append(f"{bs['address']}: backend {g} is not an instance group in the state")
        return out

    def backend_service(self, r):
        self.decl(r, "Role", [("needs", "1")], preset=False)

    def instance(self, r):
        v = r["values"]
        attaches, external = [], False
        for nic in v.get("network_interface", []):
            sub = self.s.get(nic.get("subnetwork"), "google_compute_subnetwork")
            if sub is not None:
                attaches.append(sub["address"])
            if nic.get("access_config"):
                net = self.s.get(nic.get("network"), "google_compute_network")
                if net is not None and self.igw_default.get(net["address"]):
                    external = True
                else:
                    self.notes.append(f"{r['address']}: has an external IP, but its network has "
                                      "no default route to the internet gateway")
        if external:
            attaches.append("Internet")
            self.internet = True
        fulfils = [bs["address"] for bs in self.s.of_type("google_compute_backend_service",
                                                         "google_compute_region_backend_service")
                   if r in self.groups_of_quiet(bs)]
        ty = "GceMemoryOptimizedInstance" if v.get("machine_type", "").startswith(MEMORY_OPTIMIZED) \
            else "GceInstance"
        fields = [("in", [self.zone(v["zone"])]), ("attaches", attaches)]
        if fulfils:
            fields.append(("fulfils", fulfils))
        self.decl(r, ty, fields)

    def groups_of_quiet(self, bs):
        notes = self.notes
        self.notes = []
        out = self.groups_of(bs)
        self.notes = notes
        return out

    # ---- load balancers ---------------------------------------------------------------------

    def services_behind(self, fr):
        v = fr["values"]
        bs = self.s.get(v.get("backend_service"), "google_compute_region_backend_service",
                        "google_compute_backend_service")
        if bs is not None:
            return [bs]
        proxy = self.s.get(v.get("target"), "google_compute_target_http_proxy",
                           "google_compute_target_https_proxy",
                           "google_compute_region_target_http_proxy",
                           "google_compute_region_target_https_proxy")
        if proxy is None:
            self.notes.append(f"{fr['address']}: its target is not a proxy in the state; no backend is read")
            return []
        um = self.s.get(proxy["values"].get("url_map"), "google_compute_url_map",
                        "google_compute_region_url_map")
        if um is None:
            self.notes.append(f"{fr['address']}: the URL map of {proxy['address']} is not in the state")
            return []
        refs = [um["values"].get("default_service")]
        for pm in um["values"].get("path_matcher", []):
            refs.append(pm.get("default_service"))
            refs += [pr.get("service") for pr in pm.get("path_rule", [])]
        out = []
        for ref in refs:
            b = self.s.get(ref, "google_compute_backend_service", "google_compute_region_backend_service")
            if b is not None and b not in out:
                out.append(b)
        return out

    def forwarding_rule(self, r):
        v = r["values"]
        external = v.get("load_balancing_scheme", "EXTERNAL") in EXTERNAL
        attaches = []
        if external:
            attaches.append("Internet")
            self.internet = True
        else:
            sub = self.s.get(v.get("subnetwork"), "google_compute_subnetwork")
            if sub is not None:
                attaches.append(sub["address"])
        for bs in self.services_behind(r):
            for inst in self.groups_of_quiet(bs):
                for nic in inst["values"].get("network_interface", []):
                    sub = self.s.get(nic.get("subnetwork"), "google_compute_subnetwork")
                    if sub is not None and sub["address"] not in attaches:
                        attaches.append(sub["address"])
        ty = "CloudLoadBalancingStandardTier" if v.get("network_tier") == "STANDARD" \
            else "CloudLoadBalancing"
        fields = []
        if r["type"] == "google_compute_forwarding_rule":
            fields.append(("in", [self.region(v["region"])]))
        fields.append(("attaches", attaches))
        self.decl(r, ty, fields)

    # ---- Cloud SQL --------------------------------------------------------------------------

    def sql(self, r):
        v = r["values"]
        if v.get("master_instance_name"):
            self.notes.append(f"{r['address']}: a read replica of {v['master_instance_name']} is not modeled")
            return
        s = v["settings"][0]
        avail = s.get("effective_availability_type") or s.get("availability_type")
        loc = (s.get("location_preference") or [{}])[0]
        ip = (s.get("ip_configuration") or [{}])[0]
        attaches = []
        net = self.s.get(ip.get("private_network"), "google_compute_network")
        if net is not None:
            attaches.append(net["address"])
        if ip.get("ipv4_enabled"):
            attaches.append("Internet")
            self.internet = True
        if avail != "REGIONAL":
            fields = [("type", '"rdbms"')]
            if loc.get("zone"):
                fields.append(("in", [self.zone(loc["zone"])]))
            else:
                self.notes.append(f"{r['address']}: the state has no zone; no `in` is written")
            fields.append(("attaches", attaches))
            self.decl(r, "Component", fields, preset=False)
            return
        ty = "CloudSqlEnterprisePlusHa" if s.get("edition") == "ENTERPRISE_PLUS" else "CloudSqlEnterpriseHa"
        role = self.assign(r)
        fields = [("needs", "1")]
        if ty == "CloudSqlEnterprisePlusHa":
            fields.append(("mode", '"failover"'))
        fields += [("switchover", "60s"), ("replication", '"sync"'), ("apart", '"zone"')]
        self.decl(r, ty, fields, name=role)
        self.notes.append(f"{r['address']}: switchover 60s is Google's typical failover time, "
                          "not an upper bound; meetsRto reads it as one, so replace it with a "
                          "bound you can stand behind")
        zones = [z for z in (loc.get("zone"), loc.get("secondary_zone")) if z]
        if len(set(zones)) == 2:
            places, said = [self.zone(z) for z in sorted(zones)], "one of " + ", ".join(sorted(zones))
        else:
            places, said = [self.region(v["region"])], f"one zone of the region {v['region']}"
        why = ("a failover swaps the zones of `location_preference`, and the state does not show it" if zones
               else "the state names no zone")
        self.notes.append(f"{r['address']}: {why}, so the primary and the standby are each in {said}, and a check "
                          "that depends on which is `not decided`; an override of the `in` of both settles it")
        for part, ful in [("primary", f"primary({role})"), ("standby", role)]:
            f = [("type", '"rdbms"'), ("oneOf", places)]
            f += [("attaches", attaches), ("fulfils", [ful])]
            self.decls.append((role + camel(part), "Component", f, None, f"{r['address']} ({part})"))

    # ---- output ----------------------------------------------------------------------------

    def run(self):
        rules = {
            "google_compute_network": self.network,
            "google_compute_subnetwork": self.subnetwork,
            "google_compute_router_nat": self.router_nat,
            "google_compute_backend_service": self.backend_service,
            "google_compute_region_backend_service": self.backend_service,
            "google_compute_instance": self.instance,
            "google_compute_global_forwarding_rule": self.forwarding_rule,
            "google_compute_forwarding_rule": self.forwarding_rule,
            "google_sql_database_instance": self.sql,
        }
        for t in DECLARES:
            for r in self.s.of_type(t):
                rules[t](r)
        for bs in self.s.of_type("google_compute_backend_service", "google_compute_region_backend_service"):
            self.groups_of(bs)  # its notes, once per service
        return self.render()

    def ref(self, x):
        if x == "Internet":
            return x
        if x.startswith("R:"):
            return camel(x[2:])
        if x.startswith("Z:"):
            return camel(x[2:])
        m = re.match(r"primary\((.*)\)$", x)
        if m:
            return f"primary({self.ref(m.group(1))})" if m.group(1) in self.names else x
        return self.names.get(x, x)

    def field(self, k, val):
        if isinstance(val, list) and k == "routes":
            return "routes: { " + ", ".join(
                f"{key}: " + (self.ref(h[0]) if len(h) == 1 else "[" + ", ".join(map(self.ref, h)) + "]")
                for key, h in val) + " }"
        if k == "oneOf":
            return "in: oneOf(" + ", ".join(map(self.ref, val)) + ")"
        if isinstance(val, list):
            items = [self.ref(x) for x in val]
            return f"{k}: " + (items[0] if len(items) == 1 and k == "in" else "[" + ", ".join(items) + "]")
        if k == "partOf":
            return f"partOf: {self.ref(val)}"
        return f"{k}: {val}"

    def render(self):
        out = []
        if self.imports:
            out.append(f'import {{ {", ".join(sorted(self.imports))} }} from "gcp"')
        out.append("")
        for reg in self.regions:
            out.append(f'const {camel(reg)}: Region = {{ label: "{reg}" }}')
        for z, reg in sorted(self.zones.items()):
            out.append(f'const {camel(z)}: Zone = {{ label: "{z}", in: {camel(reg)} }}')
        if self.internet:
            out.append('const Internet: Network = { label: "インターネット" }')
        for name, ty, fields, address, label in self.decls:
            parts = [f'label: "{esc(label)}"'] + [self.field(k, v) for k, v in fields]
            if address:
                parts.append(f'terraform: "{esc(address)}"')
            out.append(f"const {name}: {ty} = {{ {', '.join(parts)} }}")
        managed = {r["type"] for r in self.s.resources}
        tail = [f"// note: {n}" for n in self.notes]
        tail += [f"// not modeled: {r['address']} ({r['type']})" for r in self.s.resources
                 if r["type"].startswith("google_") and r["type"] not in FOLDED | IGNORED | set(DECLARES)]
        if tail:
            out.append("")
            out += tail
        return "\n".join(out) + "\n"


if __name__ == "__main__":
    print(Gen(State(json.load(open(sys.argv[1])))).run(), end="")
