"""P43 oracle: a role of a NAT and other members after an edge link (docs/edge-to-edge.md).

Written before the implementation and independent of it: it shares no code with the binary and
reads none of its paths. Each model sends traffic from on premises over a link to a private
subnet whose default route names a role, and out through a public subnet and an internet gateway.
The role has one to four members, each a NAT or a proxy, in zone Z1, zone Z2 or the region alone,
and needs one to three of them. A member may require a component, and so may the role.

The flow is up when the link, the gateway and the region are up, the role is up (`needs` of its
members), and, when the link has `type: "vpn"` or `"directconnect"` and the role has a NAT member,
`needs` of its carriers (the members that are not NATs) are up. A member is up when it, its zone,
the region and what it requires are up. With fewer carriers than `needs` the flow has no path.

The expected minimal cut sets of the flow, up to size 3, come from brute force over every set of
basic events, and are compared with `infracle cuts`. An unreachable flow must be reported as
`Unreachable`.

Run: python3 prototype/forwarding/carriers.py BINARY [count] [seed]
With P43_NO_RULE=1 it expects the reading from before P43, to check the oracle on the old binary.
"""

import itertools
import os
import re
import subprocess
import sys
import tempfile

import random

EDGE = {"vpn", "directconnect"}
MAX_CUT = 3
# P42 without P43: after an edge link a role needs only one carrier to move the packet, and its
# carriers are not read by the figures. Checks the oracle's reading of everything else against
# the binary from before P43.
NO_RULE = os.environ.get("P43_NO_RULE") == "1"


def model(rng):
    """One random model as text, and its structure function as data."""
    edge_ty = rng.choice(["vpn", "directconnect", None])
    n = rng.randint(1, 4)
    members = []
    for i in range(n):
        members.append({
            "name": f"M{i + 1}",
            "nat": rng.random() < 0.5,
            "zone": rng.choice(["Z1", "Z2", None]),
            "dep": rng.random() < 0.25,
        })
    needs = rng.randint(1, min(3, n))
    role_dep = rng.random() < 0.25

    ty = f'type: "{edge_ty}", ' if edge_ty else ""
    lines = [
        'const R: Region = { label: "r" }',
        'const Z1: Zone = { label: "z1", in: R }',
        'const Z2: Zone = { label: "z2", in: R }',
        'const Internet: Network = { label: "internet" }',
        'const Vpc: Network = { label: "vpc", in: R }',
        'const PublicA: Network = { label: "public a", in: R, partOf: Vpc, routes: { default: Igw } }',
        'const PrivateA: Network = { label: "private a", in: R, partOf: Vpc, routes: { default: Egress, OnPrem: Edge } }',
        'const OnPrem: Network = { label: "on-prem", routes: { default: Edge } }',
        f'const Edge: Link = {{ label: "edge", {ty}estimate: 99.9, between: [PrivateA, OnPrem] }}',
        'const Igw: Component = { label: "igw", type: "igw", estimate: 99.999, in: R, attaches: [Vpc, Internet] }',
        'const Pc: Component = { label: "pc", type: "vm", estimate: 99.9, scope: "external", attaches: [OnPrem] }',
        'const Saas: Component = { label: "saas", type: "saas", estimate: 99.9, scope: "external", attaches: [Internet] }',
        'const Out: Flow = { label: "out", from: Pc, to: Saas }',
    ]
    deps = set()
    for m in members:
        place = m["zone"] or "R"
        req = ""
        if m["dep"]:
            d = f"Dep{m['name']}"
            deps.add(d)
            req = f", requires: [{d}Role]"
        t = "nat" if m["nat"] else "proxy"
        lines.append(
            f'const {m["name"]}: Component = {{ label: "{m["name"].lower()}", type: "{t}", '
            f'estimate: 99.9, in: {place}, attaches: [PublicA], fulfils: [Egress]{req} }}')
    role_req = ""
    if role_dep:
        deps.add("DepRole")
        role_req = ", requires: [DepRoleRole]"
    lines.append(f'const Egress: Role = {{ label: "egress", needs: {needs}{role_req} }}')
    for d in sorted(deps):
        # `requires` names a role or a flow, so each dependency is a role of one component.
        lines.append(f'const {d}: Component = {{ label: "{d.lower()}", type: "vm", estimate: 99.9, in: R, fulfils: [{d}Role] }}')
        lines.append(f'const {d}Role: Role = {{ label: "{d.lower()} role", needs: 1 }}')

    shape = {"edge": edge_ty, "members": members, "needs": needs, "role_dep": role_dep,
             "deps": sorted(deps)}
    return "\n".join(lines) + "\n", shape


def events(shape):
    names = ["Edge", "Igw", "R", "Z1", "Z2"] + [m["name"] for m in shape["members"]]
    return names + shape["deps"]


def up_fn(shape):
    """The flow's structure function over a set of events that are down."""
    members = shape["members"]
    edge = shape["edge"] in EDGE and any(m["nat"] for m in members) and not NO_RULE
    k = shape["needs"]

    def up(down):
        if {"Edge", "Igw", "R"} & down:
            return False
        if shape["role_dep"] and "DepRole" in down:
            return False

        def member_up(m):
            return (m["name"] not in down
                    and (m["zone"] is None or m["zone"] not in down)
                    and not (m["dep"] and f"Dep{m['name']}" in down))

        live = [m for m in members if member_up(m)]
        if len(live) < k:
            return False
        if edge and sum(1 for m in live if not m["nat"]) < k:
            return False
        return True

    return up


def reachable(shape):
    if NO_RULE:
        return any(not m["nat"] for m in shape["members"]) or shape["edge"] not in EDGE
    if shape["edge"] not in EDGE or not any(m["nat"] for m in shape["members"]):
        return True
    return sum(1 for m in shape["members"] if not m["nat"]) >= shape["needs"]


def expected_cuts(shape):
    names = events(shape)
    up = up_fn(shape)
    cuts = []
    for size in range(1, MAX_CUT + 1):
        for combo in itertools.combinations(names, size):
            s = set(combo)
            if any(c <= s for c in cuts):
                continue
            if not up(s):
                cuts.append(s)
    return {frozenset(c) for c in cuts}


def actual(binary, path):
    run = subprocess.run([binary, "cuts", path], capture_output=True, text=True)
    out = run.stdout + run.stderr
    if "error[Unreachable]" in out:
        return "unreachable"
    if run.returncode != 0:
        return "rc=%d %s" % (run.returncode, out.strip())
    cuts = set()
    inflow = False
    for line in run.stdout.splitlines():
        if line.startswith("flow Out"):
            inflow = True
            continue
        if inflow and not line.startswith(" "):
            break
        m = re.match(r"\s+\{(.*)\}$", line)
        if inflow and m:
            cuts.add(frozenset(x.strip() for x in m.group(1).split(",")))
    return cuts


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    rng = random.Random(seed)
    diffs = 0
    tried = {"rule": 0, "unreachable": 0}
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(count):
            text, shape = model(rng)
            path = os.path.join(tmp, f"m{i}.infra")
            with open(path, "w") as f:
                f.write(text)
            want = expected_cuts(shape) if reachable(shape) else "unreachable"
            edge = shape["edge"] in EDGE and any(m["nat"] for m in shape["members"])
            if edge and want != "unreachable" and any(not m["nat"] for m in shape["members"]):
                # The rule changes something only when ignoring it gives other cut sets.
                plain = dict(shape, edge=None)
                if expected_cuts(plain) != want:
                    tried["rule"] += 1
            if want == "unreachable":
                tried["unreachable"] += 1
            got = actual(binary, path)
            if got != want:
                diffs += 1
                if diffs <= 5:
                    print(f"--- model {i}: want {fmt(want)}\n    got  {fmt(got)}")
                    print(text)
    print(f"models {count}, rule changes cut sets {tried['rule']}, "
          f"unreachable {tried['unreachable']}, diffs {diffs}")
    sys.exit(1 if diffs else 0)


def fmt(cuts):
    if isinstance(cuts, str):
        return cuts
    return " ".join("{" + ",".join(sorted(c)) + "}" for c in sorted(cuts, key=lambda c: (len(c), sorted(c))))


if __name__ == "__main__":
    main()
