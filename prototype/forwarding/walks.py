"""P42 oracle: a VPN or Direct Connect does not leave through a NAT (docs/edge-to-edge.md).

Written before the implementation and independent of it. It generates random small networks of
one shape: on premises reaches a VPC over an edge link straight to a subnet, through a transit
gateway written as a network (P41 attachment), or through a transit gateway component. The
subnet's default route leaves through a NAT, a firewall instance and then a NAT, a role of NATs,
a role of a NAT and a proxy, or the internet gateway directly.

The expected paths of each flow are the paths of the baseline binary (built before P42), less
every path where a hop of `type: "nat"` comes right after a link of `type: "vpn"` or
`"directconnect"`, with only local routes between them. A role hop counts as a NAT when all its
members are NATs: a role with another member still moves the packet through that member. The
rule only prunes, so the filtered baseline is exact, provided the baseline is right on all else.
Since P43 a role hop with a NAT member right after an edge link is written with the members that
carry the packet, `Egress[ProxyB]`; the expected paths add that bracket (`carried`).

Run: python3 prototype/forwarding/walks.py BASELINE_BINARY BINARY_UNDER_TEST [count] [seed]
"""

import os
import random
import subprocess
import sys
import tempfile

EDGE = {"vpn", "directconnect"}


def model(rng):
    """One random model as text, and what the filter needs: the type of each hop name and the
    members of each role."""
    edge_ty = rng.choice(["vpn", "directconnect", "peering", "attachment", None])
    entry = rng.choice(["direct", "tgw-network", "tgw-component"])
    egress = rng.choice(["nat", "fw-nat", "nat-role", "mixed-role", "igw"])
    via_b = rng.random() < 0.4  # the edge lands in PrivateB, which reaches PrivateA's egress

    types = {"NatA": "nat", "NatB": "nat", "Edge": edge_ty, "Igw": "igw", "Fw": "vm",
             "ProxyB": "proxy", "Tgw": "tgw", "AttA": "attachment"}
    roles = {}
    ty = f'type: "{edge_ty}", ' if edge_ty else ""
    lines = [
        'const R: Region = { label: "r" }',
        'const Internet: Network = { label: "internet", estimate: 99.99 }',
        'const Vpc: Network = { label: "vpc", in: R }',
        'const PublicA: Network = { label: "public a", in: R, partOf: Vpc, routes: { default: Igw } }',
        'const Igw: Component = { label: "igw", type: "igw", estimate: 99.999, in: R, attaches: [Vpc, Internet] }',
        'const NatA: Component = { label: "nat a", type: "nat", estimate: 99.9, in: R, attaches: [PublicA] }',
        'const Pc: Component = { label: "pc", type: "vm", estimate: 99.9, scope: "external", attaches: [OnPrem] }',
        'const Saas: Component = { label: "saas", type: "saas", estimate: 99.9, scope: "external", attaches: [Internet] }',
        'const App: Component = { label: "app", type: "vm", estimate: 99.9, in: R, attaches: [PrivateA] }',
    ]
    landing = "PrivateB" if via_b else "PrivateA"
    back = {"direct": "Edge", "tgw-network": "AttA", "tgw-component": "Tgw"}[entry]

    if egress == "nat":
        out = "NatA"
    elif egress == "fw-nat":
        out = "Fw"
        lines.append('const FwNet: Network = { label: "fw", in: R, partOf: Vpc, routes: { default: NatA } }')
        lines.append('const Fw: Component = { label: "fw", type: "vm", estimate: 99.9, in: R, attaches: [PrivateA, FwNet] }')
    elif egress == "nat-role":
        out = "Nats"
        roles["Nats"] = ["NatA", "NatB"]
        lines.append('const NatB: Component = { label: "nat b", type: "nat", estimate: 99.9, in: R, attaches: [PublicA], fulfils: [Nats] }')
        lines[5] = lines[5].replace("attaches: [PublicA] }", "attaches: [PublicA], fulfils: [Nats] }")
        lines.append('const Nats: Role = { label: "nats", needs: 1 }')
    elif egress == "mixed-role":
        out = "Egress"
        roles["Egress"] = ["NatA", "ProxyB"]
        lines.append('const ProxyB: Component = { label: "proxy b", type: "proxy", estimate: 99.9, in: R, attaches: [PublicA], fulfils: [Egress] }')
        lines[5] = lines[5].replace("attaches: [PublicA] }", "attaches: [PublicA], fulfils: [Egress] }")
        lines.append('const Egress: Role = { label: "egress", needs: 1 }')
    else:
        out = "Igw"
    back_a = "" if (via_b and entry != "tgw-network") else f", OnPrem: {back}"
    lines.append(f'const PrivateA: Network = {{ label: "private a", in: R, partOf: Vpc, routes: {{ default: {out}{back_a} }} }}')
    if via_b:
        lines.append(f'const PrivateB: Network = {{ label: "private b", in: R, partOf: Vpc, routes: {{ default: {out}, OnPrem: {back} }} }}')

    if entry == "direct":
        lines.append(f'const OnPrem: Network = {{ label: "on-prem", routes: {{ default: Edge }} }}')
        lines.append(f'const Edge: Link = {{ label: "edge", {ty}estimate: 99.9, between: [{landing}, OnPrem] }}')
    elif entry == "tgw-network":
        lines.append('const OnPrem: Network = { label: "on-prem", routes: { default: Edge } }')
        lines.append('const TgwNet: Network = { label: "tgw", estimate: 99.99, in: R, routes: { default: AttA, OnPrem: Edge } }')
        lines.append(f'const Edge: Link = {{ label: "edge", {ty}estimate: 99.9, between: [TgwNet, OnPrem] }}')
        lines.append(f'const AttA: Link = {{ label: "att", type: "attachment", partOf: TgwNet, between: [Vpc, TgwNet], entersAt: [{landing}] }}')
    else:
        lines.append('const OnPrem: Network = { label: "on-prem", routes: { default: Edge } }')
        lines.append('const Transit: Network = { label: "transit", in: R, routes: { default: Tgw, OnPrem: Edge } }')
        lines.append(f'const Edge: Link = {{ label: "edge", {ty}estimate: 99.9, between: [Transit, OnPrem] }}')
        lines.append(f'const Tgw: Component = {{ label: "tgw", type: "tgw", estimate: 99.99, in: R, attaches: [Transit, {landing}] }}')

    shape = f"edge={edge_ty} entry={entry} egress={egress} via_b={via_b}"
    return "\n".join(lines) + "\n", types, roles, shape


# One file per flow: a flow with no path is an error that stops the output of the others.
FLOWS = [("PcOut", "Pc", "Saas"), ("AppOut", "App", "Saas"), ("AppHome", "App", "Pc"), ("PcApp", "Pc", "App")]


def flow_line(name, a, b):
    return f'const {name}: Flow = {{ label: "{name}", from: {a}, to: {b} }}\n'


def paths(binary, path):
    """The set of paths of the file's one flow: empty when it is `Unreachable`, None when the
    model does not load for another reason."""
    r = subprocess.run([binary, "paths", path], capture_output=True, text=True)
    diags = r.stdout + r.stderr
    errors = {line for line in diags.splitlines() if "error[" in line}
    if errors and all("error[Unreachable]" in e for e in errors):
        return set(), diags
    if r.returncode != 0:
        return None, diags
    flows, cur = {}, None
    for line in r.stdout.splitlines():
        if not line.strip() or line.startswith("bounds:"):
            continue
        if "warning[" in line or "error[" in line or "note[" in line or "help:" in line:
            continue
        if not line.startswith(" "):
            cur = line.split()[0]
            flows[cur] = set()
        elif cur and "->" in line:
            flows[cur].add(line.strip())
    (only,) = flows.values()
    return only, r.stderr


def is_nat(hop, types, roles):
    if hop in roles:
        return all(types.get(m) == "nat" for m in roles[hop])
    return types.get(hop) == "nat"


def allowed(path, types, roles):
    tokens = [t.strip() for t in path.split("->")]
    flag = False
    for hop in tokens[1::2]:
        if hop.startswith("local("):
            continue
        if flag and is_nat(hop, types, roles):
            return False
        flag = types.get(hop) in EDGE
    return True


def carried(path, types, roles):
    """The forms `infracle paths` writes for an allowed path since P43: a role hop right after an
    edge link (local routes between) with a NAT member names the members that carry the packet,
    `Egress[ProxyB]`. Every role here needs 1, so there is one form per carrier. The baseline
    from before P43 writes no brackets."""
    tokens = [t.strip() for t in path.split("->")]
    forms = [[tokens[0]]]
    flag = False
    for i in range(1, len(tokens), 2):
        hop, net = tokens[i], tokens[i + 1]
        names = [hop]
        if not hop.startswith("local("):
            members = roles.get(hop, [])
            if flag and any(types.get(m) == "nat" for m in members):
                names = [f"{hop}[{m}]" for m in members if types.get(m) != "nat"]
            flag = types.get(hop) in EDGE
        forms = [f + [h, net] for f in forms for h in names]
    return {" -> ".join(f) for f in forms}


def main():
    base, test = sys.argv[1], sys.argv[2]
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 300
    rng = random.Random(int(sys.argv[4]) if len(sys.argv) > 4 else 42)
    loaded = pruned = diffs = found = emptied = 0
    shapes_failed = {}
    with tempfile.TemporaryDirectory() as d:
        for i in range(count):
            text, types, roles, shape = model(rng)
            for flow, a, b in FLOWS:
                p = os.path.join(d, f"m{i}-{flow}.infra")
                open(p, "w").write(text + flow_line(flow, a, b))
                old, err = paths(base, p)
                if old is None:
                    shapes_failed[shape] = err.strip().splitlines()[-1] if err.strip() else "?"
                    continue
                new, _ = paths(test, p)
                loaded += 1
                found += bool(old)
                kept = {x for x in old if allowed(x, types, roles)}
                pruned += len(old) - len(kept)
                emptied += bool(old) and not kept
                want = {y for x in kept for y in carried(x, types, roles)}
                got = new
                if got != want:
                    diffs += 1
                    if diffs <= 10:
                        print(f"DIFF m{i} {shape} {flow}\n  want {sorted(want)}\n  got  {sorted(got or [])}")
                        print(text + flow_line(flow, a, b))
    print(f"models {count}, flows loaded {loaded}, with a path before {found}, paths pruned by the rule {pruned}, "
          f"flows left with none {emptied}, flow diffs {diffs}")
    for s, e in sorted(shapes_failed.items())[:10]:
        print(f"  did not load: {s}: {e}")
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
