"""Prototype of the network layer of docs/network.md.

It checks the rules of docs/network.md#how-routes-are-chosen on a small model in two independent ways:

1. `paths` enumerates the simple paths of a flow by the routing rules, turns each path into the
   set of basic events it needs, and the flow is up when every event of some path is up.
2. `forward` simulates the forwarding in one state of the world: from the current network it
   picks the route the rules pick, tries every hop that is up, and stops at a network it has
   already visited.

The availability of each flow is summed exactly (fractions) over every state of the basic events,
once from (1) and once from (2). The two must agree. The minimal cut sets come from (1).

Run: python3 prototype/network_proto.py
"""

from fractions import Fraction as F
from itertools import combinations, product


def pct(s):
    return F(s) / 100


def mtbf(mtbf_h, mttr_h):
    return F(mtbf_h) / (F(mtbf_h) + F(mttr_h))


# ---- the model (docs/network.md#example) ---------------------------------------------------------
EVENTS = {
    "Tokyo": mtbf(43800, 2),
    "Az1": mtbf(8760, 4),
    "Az2": mtbf(8760, 4),
    "TY2": mtbf(17520, 6),  # a Direct Connect location
    "OS1": mtbf(17520, 6),  # another Direct Connect location
    "Internet": pct("99.99"),
    "Igw": pct("99.999"),
    "NatA": mtbf(4000, F(1, 2)),
    "NatB": mtbf(4000, F(1, 2)),
    "Dx1": mtbf(4380, 4),
    "Dx2": mtbf(4380, 4),
    "Dx3": mtbf(4380, 4),
    "CoreRouter": mtbf(8760, 2),
}

DOMAINS = {  # name -> parents
    "Tokyo": [],
    "Az1": ["Tokyo"],
    "Az2": ["Tokyo"],
    "TY2": [],
    "OS1": [],
}

# name -> in (domains), partOf, own event, routes {key: [hops]}
NETWORKS = {
    "Internet": dict(in_=[], part_of=None, own="Internet",
                     routes={"PublicA": ["Igw"], "PublicB": ["Igw"]}),
    "Vpc": dict(in_=["Tokyo"], part_of=None, own=None,
                routes={}),
    "PublicA": dict(in_=["Az1"], part_of="Vpc", own=None, routes={"default": ["Igw"]}),
    "PublicB": dict(in_=["Az2"], part_of="Vpc", own=None, routes={"default": ["Igw"]}),
    "PrivateA": dict(in_=["Az1"], part_of="Vpc", own=None,
                     routes={"default": ["NatA"], "OnPrem": ["Dx1", "Dx2"]}),
    "PrivateB": dict(in_=["Az2"], part_of="Vpc", own=None,
                     routes={"default": ["NatB"], "OnPrem": ["Dx1", "Dx2"]}),
    "OnPrem": dict(in_=[], part_of=None, own=None, routes={"Vpc": ["Dx1", "Dx2"]}),
}

# name -> own event, in (domains), attaches
COMPONENTS = {
    "Igw": dict(own="Igw", in_=["Tokyo"], attaches=["Vpc", "Internet"]),
    "NatA": dict(own="NatA", in_=["Az1"], attaches=["PublicA"]),
    "NatB": dict(own="NatB", in_=["Az2"], attaches=["PublicB"]),
    "Lb": dict(own=None, in_=[], attaches=["PublicA", "PublicB"]),
    "App1": dict(own=None, in_=[], attaches=["PrivateA"]),
    "App2": dict(own=None, in_=[], attaches=["PrivateB"]),
    "PayGw": dict(own=None, in_=[], attaches=["Internet"]),
    "Ledger": dict(own=None, in_=[], attaches=["OnPrem"]),
}

# name -> own event, in (domains), between
LINKS = {
    # Both circuits end at the same location: a shared domain.
    "Dx1": dict(own="Dx1", in_=["TY2"], between=["PrivateA", "OnPrem"]),
    "Dx2": dict(own="Dx2", in_=["TY2"], between=["PrivateA", "OnPrem"]),
}

FLOWS = {
    "UserIn": ("Internet", "Lb"),
    "PayA": ("App1", "PayGw"),
    "PayB": ("App2", "PayGw"),
    "LedgerA": ("App1", "Ledger"),
    "LedgerB": ("App2", "Ledger"),
    # The Internet routes only to the public subnets, so a private subnet is not reachable from
    # it even though the VPC's local route joins the subnets (docs/network.md#example).
    "UserToApp1": ("Internet", "App1"),
}

# A second model: the circuits end at two locations, and both private subnets are attached.
LINKS_SPLIT = {
    "Dx1": dict(own="Dx1", in_=["TY2"], between=["Vpc", "OnPrem"]),
    "Dx2": dict(own="Dx2", in_=["OS1"], between=["Vpc", "OnPrem"]),
}


# ---- the up condition of a node, as the set of basic events it needs -------------------------
def domain_events(d):
    out = {d}
    for p in DOMAINS[d]:
        out |= domain_events(p)
    return out


def placed(in_):
    out = set()
    for d in in_:
        out |= domain_events(d)
    return out


def network_events(n):
    spec = NETWORKS[n]
    out = placed(spec["in_"])
    if spec["own"]:
        out.add(spec["own"])
    if spec["part_of"]:
        out |= network_events(spec["part_of"])
    return out


def hop_events(h, links):
    if h in COMPONENTS:
        spec = COMPONENTS[h]
    else:
        spec = links[h]
    out = placed(spec["in_"])
    if spec["own"]:
        out.add(spec["own"])
    return out


def ancestors_or_self(n):
    out = [n]
    while NETWORKS[n]["part_of"]:
        n = NETWORKS[n]["part_of"]
        out.append(n)
    return out


def depth(n):
    return len(ancestors_or_self(n))


def endpoint_networks(e):
    if e in NETWORKS:
        return [e]
    return COMPONENTS[e]["attaches"]


# ---- route selection (docs/network.md#how-routes-are-chosen) ------------------------------------------
def choose(n, dest_net):
    """The entry the rules pick at network n for destination network dest_net.

    Returns ("deliver", None), ("local", common ancestor), ("route", hops) or None.
    """
    if n == dest_net:
        return ("deliver", None)
    mine = ancestors_or_self(n)
    theirs = ancestors_or_self(dest_net)
    # Implicit local route: n and dest_net share an ancestor-or-self.
    local = next((a for a in theirs if a in mine), None)
    candidates = []
    if local is not None:
        candidates.append((depth(local), "local", local))
    for key, hops in NETWORKS[n]["routes"].items():
        if key == "default":
            candidates.append((0, "route", hops))
        elif key in theirs:
            candidates.append((depth(key), "route", hops))
    if not candidates:
        return None
    # The deepest key wins. A local route and an explicit route never share a key: an explicit
    # key that is an ancestor-or-self of n is rejected by the language.
    candidates.sort(key=lambda c: -c[0])
    return (candidates[0][1], candidates[0][2])


def next_networks(h, came_from, links):
    if h in COMPONENTS:
        return [m for m in COMPONENTS[h]["attaches"] if m != came_from]
    # A link carries the packet when one end is the current network or one of its ancestors.
    # The language rejects a route through a link that touches neither (LinkNotAttached); here
    # such a hop just leads nowhere, so model 1 can show the flow that has no path.
    a, b = links[h]["between"]
    here = ancestors_or_self(came_from)
    if a in here:
        return [b]
    if b in here:
        return [a]
    return []


# ---- (1) path enumeration -----------------------------------------------------------------
def paths(src, dst, links):
    """Every simple path from src to dst as (events needed, readable path)."""
    out = []
    for start in endpoint_networks(src):
        for target in endpoint_networks(dst):
            walk(start, target, [start], network_events(start), out, links)
    return out


def walk(n, target, seen, need, out, links):
    entry = choose(n, target)
    if entry is None:
        return
    kind, arg = entry
    if kind == "deliver":
        out.append((frozenset(need), list(seen)))
        return
    if kind == "local":
        # The common ancestor's fabric carries the packet straight to the target network.
        if target in seen:
            return
        need2 = need | network_events(arg) | network_events(target)
        out.append((frozenset(need2), seen + [f"local({arg})", target]))
        return
    for h in arg:
        for m in next_networks(h, n, links):
            if m in seen:
                continue
            walk(m, target, seen + [h, m], need | hop_events(h, links) | network_events(m),
                 out, links)


# ---- (2) forwarding simulation in one state ----------------------------------------------
def node_up(events_needed, state):
    return all(state[e] for e in events_needed)


def forward(src, dst, state, links):
    for start in endpoint_networks(src):
        if not node_up(network_events(start), state):
            continue
        for target in endpoint_networks(dst):
            if reach(start, target, state, {start}, links):
                return True
    return False


def reach(n, target, state, seen, links):
    entry = choose(n, target)
    if entry is None:
        return False
    kind, arg = entry
    if kind == "deliver":
        return True
    if kind == "local":
        return (target not in seen and node_up(network_events(arg), state)
                and node_up(network_events(target), state))
    for h in arg:
        if not node_up(hop_events(h, links), state):
            continue
        for m in next_networks(h, n, links):
            if m in seen or not node_up(network_events(m), state):
                continue
            if reach(m, target, state, seen | {m}, links):
                return True
    return False


# ---- exact availability -------------------------------------------------------------------
def states():
    names = sorted(EVENTS)
    for bits in product([True, False], repeat=len(names)):
        state = dict(zip(names, bits))
        p = F(1)
        for name, up in state.items():
            p *= EVENTS[name] if up else 1 - EVENTS[name]
        yield state, p


def availability(flow, links):
    src, dst = FLOWS[flow]
    ps = paths(src, dst, links)
    by_paths = F(0)
    by_forward = F(0)
    for state, p in states():
        if any(node_up(need, state) for need, _ in ps):
            by_paths += p
        if forward(src, dst, state, links):
            by_forward += p
    assert by_paths == by_forward, (flow, by_paths, by_forward)
    return by_paths, ps


def min_cuts(ps, limit=2):
    """Minimal sets of basic events whose failure breaks every path, up to `limit` events."""
    names = sorted({e for need, _ in ps for e in need})
    cuts = []
    for k in range(1, limit + 1):
        for c in combinations(names, k):
            if any(set(prev) <= set(c) for prev in cuts):
                continue
            if all(need & set(c) for need, _ in ps):
                cuts.append(c)
    return cuts


def show(links, title):
    print(f"== {title}")
    for flow in FLOWS:
        a, ps = availability(flow, links)
        print(f"{flow:8s} {float(a) * 100:.5f}%  ({a})")
        for need, path in ps:
            print(f"    path {' -> '.join(path)}")
        cuts = min_cuts(ps)
        print(f"    cuts {', '.join('{' + ', '.join(c) + '}' for c in cuts)}")
    print()


def hand_checks():
    # LedgerA with both circuits at TY2: up = Tokyo, Az1, TY2 and (Dx1 or Dx2).
    # The path set is {Tokyo, Az1, Dx1, TY2} and {Tokyo, Az1, Dx2, TY2}.
    e = EVENTS
    either = 1 - (1 - e["Dx1"]) * (1 - e["Dx2"])
    expect = e["Tokyo"] * e["Az1"] * e["TY2"] * either
    got, _ = availability("LedgerA", LINKS)
    assert got == expect, (got, expect)
    # The product of the two path availabilities is wrong in the same way as the shared zone.
    naive = 1 - (1 - e["Tokyo"] * e["Az1"] * e["TY2"] * e["Dx1"]) * (
        1 - e["Tokyo"] * e["Az1"] * e["TY2"] * e["Dx2"])
    assert naive != expect
    # PayA: Tokyo, Az1, NatA, Igw, Internet, Az1 again through PublicA. NatB is not on it.
    expect_pay = e["Tokyo"] * e["Az1"] * e["NatA"] * e["Igw"] * e["Internet"]
    got_pay, _ = availability("PayA", LINKS)
    assert got_pay == expect_pay, (got_pay, expect_pay)
    assert availability("UserToApp1", LINKS)[0] == 0
    # LedgerB has no route through Dx1/Dx2 at all: they do not touch PrivateB.
    print("hand checks: LedgerA, PayA match; naive product differs by",
          f"{float(naive - expect):.3e}")
    print()


if __name__ == "__main__":
    hand_checks()
    show(LINKS, "circuits at one location (TY2), attached to PrivateA")
    show(LINKS_SPLIT, "circuits at TY2 and OS1, attached to the VPC")
