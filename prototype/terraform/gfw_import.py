"""S2b prototype (docs/compromise.md, S2b): the security part of the GCP generator.

Reads a state and the output `infracle import terraform` gives for it today, and writes the output
S2b must give: a `Firewall` per enabled ingress allow rule, an implied-deny `Firewall` per network
that needs one, `guardedBy` on instances, `forwardsTo` (and `passthrough` for a passthrough load
balancer) on forwarding rules, a component per external CIDR, and the notes. Every rule is in
docs/compromise.md (S2b); this script is the oracle of gsecure.expected.infra.

usage: python3 gfw_import.py STATE GENERATED > EXPECTED
"""
import ipaddress
import json
import re
import sys

state = json.load(open(sys.argv[1]))
generated = open(sys.argv[2]).read()
res = state["values"]["root_module"]["resources"]
by_addr = {r["address"]: r for r in res}


def of_type(*types):
    return [r for r in res if r["type"] in types]


name_of = {}
for line in generated.splitlines():
    m = re.match(r'const (\w+): \w+ = \{ label: .*?terraform: "((?:[^"\\]|\\.)*)" \}$', line)
    if m:
        name_of[m.group(2).replace('\\"', '"')] = m.group(1)


def pascal(s):
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", s) if p)


notes = []


def note(n):
    if n not in notes:
        notes.append(n)


# ---- references (T3: a full URL, a relative id, or a bare name) --------------------------------

def tail(ref):
    """The kind and name a reference ends with: (collection, name)."""
    parts = [p for p in str(ref).split("/") if p]
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return None, parts[-1] if parts else None


def resolve(ref, types):
    """The resource of one of `types` that `ref` names, or None."""
    if not ref:
        return None
    for r in of_type(*types):
        v = r["values"]
        if ref in (v.get("self_link"), v.get("id")):
            return r
    coll, name = tail(ref)
    hits = [r for r in of_type(*types) if r["values"].get("name") == name]
    return hits[0] if len(hits) == 1 else None


NETWORK = ("google_compute_network",)
networks = {r["address"]: r for r in of_type(*NETWORK)}


def network_of(ref):
    r = resolve(ref, NETWORK)
    return r["address"] if r else None


POLICY_ASSOC = ("google_compute_network_firewall_policy_association",
                "google_compute_region_network_firewall_policy_association")
policy_on = set()
for r in of_type(*POLICY_ASSOC):
    n = network_of(r["values"].get("attachment_target"))
    if n:
        policy_on.add(n)

# ---- instances ---------------------------------------------------------------------------------

instances = []  # (address, declaration, [network addresses or None], tags, service accounts, ips)
for r in of_type("google_compute_instance"):
    v = r["values"]
    nets = [network_of(nic.get("network")) for nic in v.get("network_interface") or []]
    sas = [s["email"] for s in v.get("service_account") or [] if s.get("email")]
    ips = [nic.get("network_ip") for nic in v.get("network_interface") or [] if nic.get("network_ip")]
    instances.append((r["address"], name_of[r["address"]], nets, set(v.get("tags") or []), sas, ips))
templates = []  # (address, [networks], tags, service accounts)
for r in of_type("google_compute_instance_template", "google_compute_region_instance_template"):
    v = r["values"]
    nets = [network_of(nic.get("network")) for nic in v.get("network_interface") or []]
    sas = [s["email"] for s in v.get("service_account") or [] if s.get("email")]
    templates.append((r["address"], nets, set(v.get("tags") or []), sas))

# ---- load balancers ----------------------------------------------------------------------------

BACKEND = ("google_compute_backend_service", "google_compute_region_backend_service")
URL_MAP = ("google_compute_url_map", "google_compute_region_url_map")
HTTP_PROXY = ("google_compute_target_http_proxy", "google_compute_target_https_proxy",
              "google_compute_region_target_http_proxy", "google_compute_region_target_https_proxy")
TCP_PROXY = ("google_compute_target_tcp_proxy", "google_compute_target_ssl_proxy",
             "google_compute_region_target_tcp_proxy")
RULES = ("google_compute_global_forwarding_rule", "google_compute_forwarding_rule")


def services_of_url_map(um):
    v = um["values"]
    refs = [v.get("default_service")]
    for pm in v.get("path_matcher") or []:
        refs.append(pm.get("default_service"))
        refs += [pr.get("service") for pr in pm.get("path_rule") or []]
        refs += [rr.get("service") for rr in pm.get("route_rules") or []]
        if any(pr.get("route_action") for pr in pm.get("path_rule") or []) or \
                any(rr.get("route_action") for rr in pm.get("route_rules") or []) or pm.get("default_route_action"):
            note(f"{um['address']}: a route action's weighted backend services are not read")
    if v.get("default_route_action"):
        note(f"{um['address']}: a route action's weighted backend services are not read")
    return [x for x in refs if x]


relay = {}  # forwarding rule declaration -> (roles, passthrough)
proxy_lbs = []  # (forwarding rule address, scheme, region or None, network or None)
for r in of_type(*RULES):
    v = r["values"]
    addr = r["address"]
    if addr not in name_of:
        continue
    scheme = v.get("load_balancing_scheme") or "EXTERNAL"
    services, keeps = [], False
    if v.get("backend_service"):
        services, keeps = [v["backend_service"]], True
    elif v.get("target"):
        t = resolve(v["target"], HTTP_PROXY + TCP_PROXY)
        if t is None:
            kind, _ = tail(v["target"])
            if kind in ("targetPools", "targetInstances"):
                note(f"{addr}: target {v['target']} is a target pool or a target instance; it is not read")
            else:
                note(f"{addr}: target {v['target']} is not in the state")
        elif t["type"] in TCP_PROXY:
            services = [t["values"].get("backend_service")]
        else:
            um = resolve(t["values"].get("url_map"), URL_MAP)
            if um is None:
                note(f"{t['address']}: URL map {t['values'].get('url_map')} is not in the state")
            else:
                services = services_of_url_map(um)
        if t is not None:
            proxy_lbs.append((addr, scheme, v.get("region") if r["type"] == "google_compute_forwarding_rule" else None,
                              network_of(v.get("network"))))
    roles = []
    for s in services:
        b = resolve(s, BACKEND)
        if b is None:
            note(f"{addr}: backend service {s} is not in the state")
            continue
        n = name_of.get(b["address"])
        if n and n not in roles:
            roles.append(n)
    if roles:
        relay[name_of[addr]] = (roles, keeps)

GFE = [ipaddress.ip_network(c) for c in ("130.211.0.0/22", "35.191.0.0/16")]
IAP = ipaddress.ip_network("35.235.240.0/20")
PROXY_PURPOSE = ("REGIONAL_MANAGED_PROXY", "INTERNAL_HTTPS_LOAD_BALANCER", "GLOBAL_MANAGED_PROXY")
proxy_subnets = []  # (ip network, subnet address, purpose, region, network)
cidr_networks = []  # (ip network, declaration) for subnetworks that are not proxy-only
for r in of_type("google_compute_subnetwork"):
    v = r["values"]
    net = ipaddress.ip_network(v["ip_cidr_range"])
    if v.get("purpose") in PROXY_PURPOSE:
        proxy_subnets.append((net, r["address"], v["purpose"], v.get("region"), network_of(v.get("network"))))
    else:
        cidr_networks.append((net, name_of[r["address"]]))
for line in generated.splitlines():
    m = re.match(r'const (\w+): Network = \{.*cidr: "([^"]+)"', line)
    if m:
        cidr_networks.append((ipaddress.ip_network(m.group(2)), m.group(1)))
network_ip = {}
for a, d, nets, tags, sas, ips in instances:
    for ip in ips:
        network_ip[ip] = d
externals = {}


def lbs_of_proxy_subnet(purpose, region, network):
    out = []
    for addr, scheme, reg, net in proxy_lbs:
        if scheme not in ("INTERNAL_MANAGED", "EXTERNAL_MANAGED"):
            continue
        if purpose == "GLOBAL_MANAGED_PROXY":
            if reg is None and net == network:
                out.append(name_of[addr])
        elif reg == region and net == network:
            out.append(name_of[addr])
    return out


def single_host(source):
    """A bare address is one host: `10.0.16.2` is `10.0.16.2/32`, `2001:db8::1` is `/128`."""
    try:
        a = ipaddress.ip_address(source)
    except ValueError:
        return source
    return f"{source}/{a.max_prefixlen}"


def cidr_sources(cidr, address):
    """The `allows` entries a CIDR gives (docs/compromise.md, S2b, 発信元の規則)."""
    cidr = single_host(cidr)
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        note(f"{address}: {cidr} is not a CIDR block; it is counted as allowing every source")
        return "all"
    if net.prefixlen == 0:
        return "all"
    if any(net.version == g.version and net.subnet_of(g) for g in GFE):
        lbs = [name_of[a] for a, scheme, reg, n in proxy_lbs if reg is None and scheme in ("EXTERNAL", "EXTERNAL_MANAGED")]
        if not lbs:
            note(f"{address}: {cidr} is a range of Google's front ends and health checks, and no global external load balancer is in the state; nothing is allowed, and a load balancer outside the state is not seen")
        return lbs
    if net.version == IAP.version and net.subnet_of(IAP):
        note(f"{address}: {cidr} is the range of Identity-Aware Proxy TCP forwarding; the path through IAP is not modeled and nothing is allowed")
        return []
    out = []
    rest_overlaps_proxy = False
    for pnet, paddr, purpose, region, network in proxy_subnets:
        if pnet.version == net.version and pnet.overlaps(net):
            lbs = lbs_of_proxy_subnet(purpose, region, network)
            if not lbs:
                note(f"{address}: {cidr} reaches the proxy-only subnet {paddr}, and no load balancer of the state uses it; nothing is allowed for it")
            out += lbs
            if net.subnet_of(pnet):
                rest_overlaps_proxy = True
    if rest_overlaps_proxy:
        return out
    inside = [(n, d) for n, d in cidr_networks if n.version == net.version and n.subnet_of(net)]
    if inside:
        widest = [d for n, d in inside if not any(m != n and n.subnet_of(m) for m, _ in inside)]
        return out + sorted(widest)
    if out:
        return out
    if net.num_addresses == 1 and str(net.network_address) in network_ip:
        return [network_ip[str(net.network_address)]]
    holders = [(n, d) for n, d in cidr_networks if n.version == net.version and net.subnet_of(n)]
    if holders:
        n, d = min(holders, key=lambda x: x[0].num_addresses)
        note(f"{address}: {cidr} is part of {n}; the whole of {d} is allowed")
        return [d]
    name = "External" + re.sub(r"[^0-9A-Za-z]", "_", cidr).strip("_")
    externals[cidr] = name
    return [name]


# ---- firewall rules ----------------------------------------------------------------------------

def fw_name(r):
    return "Firewall" + pascal(r["name"]) + pascal(r.get("index", "") or "")


firewalls = []  # (rule resource, declaration)
fw_lines = []
for r in of_type("google_compute_firewall"):
    v = r["values"]
    if (v.get("direction") or "INGRESS") != "INGRESS":
        continue
    if v.get("disabled"):
        note(f"{r['address']}: the rule is disabled and not enforced; it is not read")
        continue
    if v.get("deny"):
        note(f"{r['address']}: a deny rule is not read; every allow rule is counted as if no deny rule took precedence")
        continue
    if not v.get("allow"):
        continue
    network = network_of(v.get("network"))
    allows_all, allows = False, []
    for c in v.get("source_ranges") or []:
        got = cidr_sources(c, r["address"])
        if got == "all":
            allows_all = True
        else:
            allows += got
    for key, label in (("source_tags", "tag"), ("source_service_accounts", "service account")):
        wanted = set(v.get(key) or [])
        if not wanted:
            continue
        for a, d, nets, tags, sas, ips in instances:
            have = tags if key == "source_tags" else set(sas)
            if network in nets and have & wanted:
                allows.append(d)
        for ta, tnets, ttags, tsas in templates:
            have = ttags if key == "source_tags" else set(tsas)
            if network in tnets and have & wanted:
                note(f"{r['address']}: the instances of {ta} carry the source {label} {', '.join(sorted(have & wanted))} and are not in the state; they are not allowed")
    body = f'label: "{r["address"]}", '
    if allows_all:
        body += "allowsAll: true, "
    else:
        seen = sorted(set(allows))
        if seen:
            body += f"allows: [{', '.join(seen)}], "
    body += f'terraform: "{r["address"]}"'
    name = fw_name(r)
    firewalls.append((r, name, network))
    fw_lines.append(f"const {name}: Firewall = {{ {body} }}")


def applies(rule, nets, tags, sas):
    v = rule["values"]
    tt, ts = set(v.get("target_tags") or []), set(v.get("target_service_accounts") or [])
    if not tt and not ts:
        return True
    return bool(tags & tt) if tt else bool(set(sas) & ts)


ruled = {network_of(r["values"].get("network")) for r in of_type("google_compute_firewall")}
guarded = {}
deny_nets = []  # networks whose implied deny some instance needs
for a, d, nets, tags, sas, ips in instances:
    unknown = [n for n in nets if n is None]
    if unknown:
        note(f"{a}: its network is not in the state, so the firewall rules that apply are unknown; no guardedBy is written and anyone the routes carry can connect")
        continue
    with_policy = [n for n in nets if n in policy_on]
    if with_policy:
        note(f"{a}: a firewall policy is associated with {', '.join(with_policy)} and is not read; no guardedBy is written and anyone the routes carry can connect")
        continue
    unruled = [n for n in nets if n not in ruled]
    if unruled:
        note(f"{a}: no firewall rule of the state is on {', '.join(unruled)}, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect")
        continue
    hit = sorted({name for rule, name, network in firewalls if network in nets and applies(rule, nets, tags, sas)})
    if not hit:
        hit = []
        for n in nets:
            dn = name_of[n] + "ImpliedDeny"
            if dn not in hit:
                hit.append(dn)
            if n not in deny_nets:
                deny_nets.append(n)
                note(f"{n}: no rule of the state admits {a}, which is counted as refusing every connection; a rule made outside the state is not seen")
    guarded[d] = hit
for rule, name, network in firewalls:
    for ta, tnets, ttags, tsas in templates:
        if network in tnets and applies(rule, tnets, ttags, tsas) and (rule["values"].get("target_tags") or rule["values"].get("target_service_accounts")):
            note(f"{rule['address']}: it applies to the instances of {ta}, which are not in the state")

deny_lines = [f'const {name_of[n]}ImpliedDeny: Firewall = {{ label: "{n} (implied deny)" }}'
              for n in networks if n in deny_nets]

# ---- the output --------------------------------------------------------------------------------

CONSUMED = ("google_compute_firewall",)
out = []
for line in generated.splitlines():
    m = re.match(r"const (\w+): (\w+) = \{ (.*) \}$", line)
    if m and m.group(2) != "Firewall":
        name = m.group(1)
        extra = ""
        if name in guarded:
            extra += f", guardedBy: [{', '.join(guarded[name])}]"
        if name in relay:
            roles, keeps = relay[name]
            extra += f", forwardsTo: [{', '.join(roles)}]"
            if keeps:
                extra += ", passthrough: true"
        if extra:
            body = m.group(3)
            cut = min([i for i in (body.find(", fulfils: "), body.find(", terraform: ")) if i >= 0],
                      default=len(body))
            line = f"const {name}: {m.group(2)} = {{ {body[:cut]}{extra}{body[cut:]} }}"
    if re.match(r"// not modeled: (%s)\." % "|".join(CONSUMED), line):
        continue
    out.append(line)

last = max(i for i, l in enumerate(out) if l.startswith("const "))
add = fw_lines + deny_lines + [
    f'const {n}: Component = {{ label: "{c}", type: "external", scope: "external", '
    f'attaches: [Internet], compromisable: true }}'
    for c, n in sorted(externals.items())
]
out[last + 1:last + 1] = add
first_comment = next((i for i, l in enumerate(out) if l.startswith("// not modeled:")), len(out))
while first_comment > 1 and out[first_comment - 1] == "" and out[first_comment - 2].startswith("// note:"):
    first_comment -= 1
out[first_comment:first_comment] = [f"// note: {n}" for n in notes]
print("\n".join(out))
