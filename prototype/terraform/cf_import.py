"""S2c prototype (docs/compromise.md, S2c): the Cloudflare part of the security generator.

Reads a state and the output `infracle import terraform` gives for it today, and writes the output
S2c must give:

- a zone's `forwardsTo`: the roles of its proxied load balancers, then of its records (C2 makes
  them), each in state order;
- a source CIDR within Cloudflare's IP ranges allows `Internet` instead of a made-up external
  source; a CIDR wider than a range it holds allows `Internet` as well as what it allowed before;
- the notes: a load balancer that is not proxied, a load balancer or record whose zone is not in
  the state, a rule that allows Cloudflare's ranges.

Every rule is in docs/compromise.md (S2c); this script is the oracle of cfsecure.expected.infra.
It edits today's output rather than generating anew, as gfw_import.py does, so it assumes what
today's generator writes for a CIDR it does not know: an `External<CIDR>` component. It stops if
a Cloudflare CIDR fell into a network of the model instead (rules 1-3 of S2a), which no fixture has.

usage: python3 cf_import.py STATE GENERATED > EXPECTED
"""
import ipaddress
import json
import re
import sys

# https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6, read 2026-12-06.
CLOUDFLARE = [ipaddress.ip_network(c) for c in """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32""".split()]

state = json.load(open(sys.argv[1]))
lines = open(sys.argv[2]).read().split("\n")
res = state["values"]["root_module"]["resources"]
notes = []


def note(n):
    if n not in notes:
        notes.append(n)


def single_host(cidr):
    if "/" in cidr:
        return cidr
    return cidr + ("/128" if ":" in cidr else "/32")


def cloudflare(cidr):
    """'within', 'wider' or None: how a source CIDR stands to Cloudflare's ranges."""
    try:
        net = ipaddress.ip_network(single_host(cidr), strict=False)
    except ValueError:
        return None
    if net.prefixlen == 0:
        return None  # 0.0.0.0/0 and ::/0 are allowsAll before this rule
    if any(net.version == c.version and net.subnet_of(c) for c in CLOUDFLARE):
        return "within"
    if any(net.version == c.version and c.subnet_of(net) for c in CLOUDFLARE):
        return "wider"
    return None


def decl_of(address):
    """The name of the declaration whose `terraform` is `address`, or None."""
    quoted = json.dumps(address)
    for line in lines:
        m = re.match(r"const (\w+): \w+ = \{.*terraform: (\"(?:[^\"\\]|\\.)*\")", line)
        if m and m.group(2) == quoted:
            return m.group(1)
    return None


# ---- the zones' forwardsTo ---------------------------------------------------------------------

zones = {r["values"]["id"]: r["address"] for r in res if r["type"] == "cloudflare_zone"}
forwards = {}  # zone address -> role names
for kind in ["cloudflare_load_balancer", "cloudflare_dns_record"]:
    for r in res:
        if r["type"] != kind:
            continue
        role = decl_of(r["address"])
        if role is None:
            continue  # C2 made no role: disabled, unproxied record, a name another one took
        v = r["values"]
        zone = zones.get(v.get("zone_id"))
        if zone is None:
            note(f"{r['address']}: its zone is not in the state, so nothing forwards to it through Cloudflare; the path through Cloudflare is not modeled")
            continue
        if kind == "cloudflare_load_balancer" and v.get("proxied") is not True:
            note(f"{r['address']}: the load balancer is not proxied; clients connect to its origins directly, not through {zone}")
            continue
        forwards.setdefault(zone, []).append(role)

for zone, roles in forwards.items():
    name = decl_of(zone)
    for i, line in enumerate(lines):
        if line.startswith(f"const {name}: "):
            assert "forwardsTo" not in line and ", fulfils: [" in line, line
            lines[i] = line.replace(", fulfils: [", f", forwardsTo: [{', '.join(roles)}], fulfils: [", 1)

# ---- sources within Cloudflare's ranges --------------------------------------------------------

def sources(r):
    """The source CIDRs of a firewall resource and the address of the Firewall they belong to."""
    t, v = r["type"], r["values"]
    if t == "aws_security_group":
        for rule in v.get("ingress") or []:
            for c in (rule.get("cidr_blocks") or []) + (rule.get("ipv6_cidr_blocks") or []):
                yield r["address"], c
    elif t in ("aws_security_group_rule",) and v.get("type") == "ingress":
        group = next((g["address"] for g in res if g["type"] == "aws_security_group" and g["values"].get("id") == v.get("security_group_id")), None)
        for c in (v.get("cidr_blocks") or []) + (v.get("ipv6_cidr_blocks") or []):
            yield group, c
    elif t == "aws_vpc_security_group_ingress_rule":
        group = next((g["address"] for g in res if g["type"] == "aws_security_group" and g["values"].get("id") == v.get("security_group_id")), None)
        for c in [v.get("cidr_ipv4"), v.get("cidr_ipv6")]:
            if c:
                yield group, c
    elif t == "google_compute_firewall" and (v.get("direction") or "INGRESS") == "INGRESS" \
            and v.get("allow") and not v.get("disabled"):
        for c in v.get("source_ranges") or []:
            yield r["address"], c


def external(cidr):
    return "External" + re.sub(r"[^0-9A-Za-z]", "_", single_host(cidr)).strip("_")


touched = {}  # firewall address -> {"within": [cidr], "wider": [cidr]}
for r in res:
    for address, cidr in sources(r):
        how = cloudflare(cidr)
        if how is None or address is None or decl_of(address) is None:
            continue
        seen = touched.setdefault(address, {"within": [], "wider": []})
        cidr = single_host(cidr)  # a bare address is its host length, as in S2a
        if cidr not in seen[how]:
            seen[how].append(cidr)

dropped = set()
for address, seen in touched.items():
    name = decl_of(address)
    i = next(i for i, l in enumerate(lines) if l.startswith(f"const {name}: Firewall = "))
    if "allowsAll: true" in lines[i]:
        # 0.0.0.0/0 or ::/0 in the same firewall: it allows every source already; nothing to add
        # and no note (docs/compromise.md, S2c, 発信元の規則). A range of Cloudflare still makes
        # no external source.
        dropped.update(external(c) for c in seen["within"])
        continue
    m = re.search(r"allows: \[([^\]]*)\]", lines[i])
    if m is None:  # a firewall with no `allows` today: give it one before `terraform`
        lines[i] = lines[i].replace(", terraform: ", ", allows: [], terraform: ", 1) if ", terraform: " in lines[i] else lines[i]
        m = re.search(r"allows: \[([^\]]*)\]", lines[i])
    assert m, lines[i]
    allows = set(filter(None, m.group(1).split(", ")))
    for cidr in seen["within"]:
        ext = external(cidr)
        assert ext in allows, f"{address}: {cidr} did not become {ext} today (rules 1-3 of S2a?)"
        allows.discard(ext)
        dropped.add(ext)
    allows.add("Internet")
    lines[i] = lines[i][:m.start()] + f"allows: [{', '.join(sorted(allows))}]" + lines[i][m.end():]
    if seen["within"]:
        cidrs = sorted(seen["within"])
        verb = "is" if len(cidrs) == 1 else "are"
        note(f"{address}: {', '.join(cidrs)} {verb} within the IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet")
    for cidr in sorted(seen["wider"]):
        note(f"{address}: {cidr} holds IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet as well as what it holds besides")

still = "\n".join(l for l in lines if not l.startswith("const External"))
for ext in dropped:
    if not re.search(rf"\b{ext}\b", still):
        lines = [l for l in lines if not l.startswith(f"const {ext}: ")]

if touched and not any(l.startswith("const Internet: Network = ") for l in lines):
    raise SystemExit("no Internet network in today's output; the generator must write one (S2c)")

# ---- notes: after every other note, before `// not modeled:` ------------------------------------

at = next((i for i, l in enumerate(lines) if l.startswith("// not modeled:")), None)
has_comments = any(l.startswith("// note:") or l.startswith("// not modeled:") for l in lines)
if at is None:
    at = len(lines) - 1 if lines[-1] == "" else len(lines)
block = [f"// note: {n}" for n in notes]
if block and not has_comments:
    block = [""] + block  # the blank line that parts the declarations from the comments
lines[at:at] = block
sys.stdout.write("\n".join(lines))
