"""S2a prototype (docs/compromise.md, S2a): the security part of the AWS generator.

Reads a state and the output `infracle import terraform` gives for it today, and writes the output
S2a must give: a `Firewall` per security group, `guardedBy` on what the groups guard (the parts of
an RDS role included), `forwardsTo` and `keepsSource` on load balancers, a component per external
CIDR, and the notes. Every rule is in docs/compromise.md (S2a); this script is the oracle of
secure.expected.infra.

usage: python3 sg_import.py STATE GENERATED > EXPECTED
"""
import ipaddress
import json
import re
import sys

state = json.load(open(sys.argv[1]))
generated = open(sys.argv[2]).read()
res = state["values"]["root_module"]["resources"]
by_addr = {r["address"]: r for r in res}


def of_type(t):
    return [r for r in res if r["type"] == t]


# The declaration names the generator gave, by address.
name_of = {}
for line in generated.splitlines():
    m = re.match(r'const (\w+): \w+ = \{ label: .*?terraform: "((?:[^"\\]|\\.)*)" \}$', line)
    if m:
        name_of[m.group(2).replace('\\"', '"')] = m.group(1)


def pascal(s):
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", s) if p)


notes = []

# ---- security groups ---------------------------------------------------------------------------

groups = {r["values"]["id"]: r for r in of_type("aws_security_group")}
fw_name = {r["values"]["id"]: "SecurityGroup" + pascal(r["name"]) + pascal(r.get("index", "") or "")
           for r in groups.values()}

# What carries each group: instances, load balancers, RDS (its parts).
carriers = {}  # group id -> [declaration names]
guarded = {}   # declaration name -> [group ids]
unknown_group = {}  # declaration name -> [ids not in the state]


def guard(decls, ids, address):
    missing = [g for g in ids if g not in groups]
    for d in decls:
        for g in ids:
            carriers.setdefault(g, []).append(d)
        if missing:
            unknown_group[d] = missing
        else:
            guarded[d] = list(ids)
    if missing:
        notes.append(f"{address}: security group {', '.join(missing)} is no security group of the "
                     "state, so its rules are unknown; no guardedBy is written and anyone the "
                     "routes carry can connect")


for r in of_type("aws_instance"):
    ids = r["values"].get("vpc_security_group_ids")
    if ids:
        guard([name_of[r["address"]]], sorted(ids), r["address"])
for r in of_type("aws_lb"):
    ids = r["values"].get("security_groups")
    if ids:
        guard([name_of[r["address"]]], sorted(ids), r["address"])
for r in of_type("aws_db_instance"):
    ids = r["values"].get("vpc_security_group_ids")
    if not ids:
        continue
    n = name_of[r["address"]]
    parts = [p for p in (n + "Primary", n + "Standby") if f"const {p}:" in generated] or [n]
    guard(parts, sorted(ids), r["address"])

# Networks with a CIDR: VPCs and subnets from the state, and the networks the generator gave a
# `cidr`.
networks = []  # (ipaddress network, declaration name)
for t in ("aws_vpc", "aws_subnet"):
    for r in of_type(t):
        networks.append((ipaddress.ip_network(r["values"]["cidr_block"]), name_of[r["address"]]))
for line in generated.splitlines():
    m = re.match(r'const (\w+): Network = \{.*cidr: "([^"]+)"', line)
    if m:
        networks.append((ipaddress.ip_network(m.group(2)), m.group(1)))
private_ip = {r["values"]["private_ip"]: name_of[r["address"]]
              for r in of_type("aws_instance") if r["values"].get("private_ip")}
externals = {}  # cidr -> declaration name


def single_host(source):
    """A bare address is one host: `10.0.16.2` is `10.0.16.2/32`, `2001:db8::1` is `/128`."""
    try:
        a = ipaddress.ip_address(source)
    except ValueError:
        return source
    return f"{source}/{a.max_prefixlen}"


def cidr_sources(cidr, group_address):
    """The `allows` entries a CIDR rule gives (docs/compromise.md, S2a, CIDR の発信元)."""
    cidr = single_host(cidr)
    net = ipaddress.ip_network(cidr, strict=False)
    if net.prefixlen == 0:
        return "all"
    inside = [(n, d) for n, d in networks if n.version == net.version and n.subnet_of(net)]
    if inside:
        # The widest networks inside the rule: a narrower one is a descendant of a wider one.
        widest = [d for n, d in inside if not any(m != n and n.subnet_of(m) for m, _ in inside)]
        return sorted(widest)
    if net.num_addresses == 1 and str(net.network_address) in private_ip:
        return [private_ip[str(net.network_address)]]
    holders = [(n, d) for n, d in networks if n.version == net.version and net.subnet_of(n)]
    if holders:
        n, d = min(holders, key=lambda x: x[0].num_addresses)
        notes.append(f"{group_address}: {cidr} is part of {n}; the whole of {d} is allowed")
        return [d]
    name = "External" + re.sub(r"[^0-9A-Za-z]", "_", cidr).strip("_")
    externals[cidr] = name
    return [name]


def rules_of(g):
    """Every ingress rule of group `g`, in the three forms, as (cidrs, groups, self, prefix lists)."""
    gid = g["values"]["id"]
    out = []
    for rule in g["values"].get("ingress") or []:
        out.append((list(rule.get("cidr_blocks") or []) + list(rule.get("ipv6_cidr_blocks") or []),
                    list(rule.get("security_groups") or []), bool(rule.get("self")),
                    list(rule.get("prefix_list_ids") or [])))
    for r in of_type("aws_security_group_rule"):
        v = r["values"]
        if v.get("type") == "ingress" and v.get("security_group_id") == gid:
            src = [v["source_security_group_id"]] if v.get("source_security_group_id") else []
            out.append((list(v.get("cidr_blocks") or []) + list(v.get("ipv6_cidr_blocks") or []),
                        src, bool(v.get("self")), list(v.get("prefix_list_ids") or [])))
    for r in of_type("aws_vpc_security_group_ingress_rule"):
        v = r["values"]
        if v.get("security_group_id") == gid:
            cidrs = [c for c in (v.get("cidr_ipv4"), v.get("cidr_ipv6")) if c]
            src = [v["referenced_security_group_id"]] if v.get("referenced_security_group_id") else []
            out.append((cidrs, src, False, [v["prefix_list_id"]] if v.get("prefix_list_id") else []))
    return out


firewalls = []
for gid, g in groups.items():
    allows_all = False
    allows = []
    for cidrs, srcs, self_, prefix in rules_of(g):
        for c in cidrs:
            got = cidr_sources(c, g["address"])
            if got == "all":
                allows_all = True
            else:
                allows += got
        for s in srcs:
            if s in groups:
                allows.append(fw_name[s])
            else:
                # A group not in the state: the components that carry it.
                allows += carriers.get(s, [])
                notes.append(f"{g['address']}: source security group {s} is no security group of "
                             "the state; the components that carry it are allowed")
        if self_:
            allows.append(fw_name[gid])
        if prefix:
            allows_all = True
            notes.append(f"{g['address']}: prefix list {', '.join(prefix)} is not read; it is "
                         "counted as allowing every source")
    body = f'label: "{g["address"]}", '
    if allows_all:
        body += "allowsAll: true, "
    else:
        # By name: the state does not keep the order of a group's rules.
        seen = sorted(set(allows))
        if seen:
            body += f"allows: [{', '.join(seen)}], "
    body += f'terraform: "{g["address"]}"'
    firewalls.append(f"const {fw_name[gid]}: Firewall = {{ {body} }}")

# ---- load balancers ----------------------------------------------------------------------------

tg_by_arn = {r["values"]["arn"]: r for r in of_type("aws_lb_target_group")}
lb_by_arn = {r["values"]["arn"]: r for r in of_type("aws_lb")}
forwards = {}  # lb address -> [target group addresses]


def actions_targets(actions, address):
    out = []
    for a in actions or []:
        if a.get("type") != "forward":
            continue
        arns = [a["target_group_arn"]] if a.get("target_group_arn") else []
        for f in a.get("forward") or []:
            arns += [t["arn"] for t in f.get("target_group") or [] if t.get("arn")]
        if not arns:
            notes.append(f"{address}: a forward action names no target group the state has")
        for arn in arns:
            if arn in tg_by_arn:
                out.append(tg_by_arn[arn]["address"])
            else:
                notes.append(f"{address}: target group {arn} is not in the state")
    return out


listener_lb = {}
for r in of_type("aws_lb_listener"):
    lb = lb_by_arn.get(r["values"].get("load_balancer_arn"))
    if lb is None:
        continue
    listener_lb[r["values"]["arn"]] = lb["address"]
    forwards.setdefault(lb["address"], []).extend(actions_targets(r["values"].get("default_action"), r["address"]))
for r in of_type("aws_lb_listener_rule"):
    lb = listener_lb.get(r["values"].get("listener_arn"))
    if lb is not None:
        forwards[lb].extend(actions_targets(r["values"].get("action"), r["address"]))

relay = {}  # lb declaration -> (roles, keeps source)
for lb_addr, tgs in forwards.items():
    roles = []
    for t in tgs:
        n = name_of.get(t)
        if n and n not in roles:
            roles.append(n)
    if not roles:
        continue
    lb = by_addr[lb_addr]
    keeps = lb["values"].get("load_balancer_type") == "network" and any(
        str(by_addr[t]["values"].get("preserve_client_ip")).lower() != "false" for t in tgs)
    relay[name_of[lb_addr]] = (roles, keeps)

# ---- the output --------------------------------------------------------------------------------

out = []
for line in generated.splitlines():
    m = re.match(r"const (\w+): (\w+) = \{ (.*) \}$", line)
    if m and m.group(2) != "Firewall":
        name = m.group(1)
        extra = ""
        if name in guarded:
            extra += f", guardedBy: [{', '.join(fw_name[g] for g in guarded[name])}]"
        if name in relay:
            roles, keeps = relay[name]
            extra += f", forwardsTo: [{', '.join(roles)}]"
            if keeps:
                extra += ", keepsSource: true"
        if extra:
            body = m.group(3)
            # Before `fulfils` and `terraform`, which the generator writes last.
            cut = min([i for i in (body.find(", fulfils: "), body.find(", terraform: ")) if i >= 0],
                      default=len(body))
            line = f"const {name}: {m.group(2)} = {{ {body[:cut]}{extra}{body[cut:]} }}"
    if re.match(r"// not modeled: aws_(security_group|security_group_rule|vpc_security_group_ingress_rule)\.", line):
        continue
    out.append(line)

# Firewalls and external sources go after the last declaration, before the notes.
last = max(i for i, l in enumerate(out) if l.startswith("const "))
add = firewalls + [
    f'const {n}: Component = {{ label: "{c}", type: "external", scope: "external", '
    f'attaches: [Internet], compromisable: true }}'
    for c, n in sorted(externals.items())
]
out[last + 1:last + 1] = add
# S2a's notes go after the notes of the generator today, before `// not modeled:`.
first_comment = next((i for i, l in enumerate(out) if l.startswith("// not modeled:")), len(out))
while out[first_comment - 1] == "" and first_comment > 0 and out[first_comment - 2].startswith("// note:"):
    first_comment -= 1
seen = []
for n in notes:
    if n not in seen:
        seen.append(n)
out[first_comment:first_comment] = [f"// note: {n}" for n in seen]
print("\n".join(out))
