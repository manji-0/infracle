"""Prototype of the compromise analysis of docs/compromise.md.

The attacker starts on a network (the origin: `Internet` unless a check says `.from(N)`). From a
position (the origin, a compromised component, or a relay the attacker sends requests through) it
can connect to a component when (1) the routes carry packets from a network of the position to a
network of the component, and (2) the component's firewalls admit the position. Compromising a
component it can connect to is one compromise event. A target is reached when some position can
connect to it (to any member, for a role).

The minimal compromise sets of a target are computed in two independent ways that must agree:

1. `by_subsets`: for every set of compromisable components of size <= MAX, the closure of what the
   attacker can reach with exactly those compromised; the minimal sets that reach the target.
2. `by_paths`: the simple paths of the position graph from the origin to the target; each path's
   compromised components form a candidate; the minimal candidates.

Run: python3 prototype/compromise_proto.py
"""

from itertools import combinations

MAX = 3

# ---- the model (samples/compromise/shop.infra) ------------------------------------------------

NETWORKS = {
    # name: (partOf, routes {key: [hops]})
    "Internet": (None, {"PublicA": ["Igw"], "PublicC": ["Igw"]}),
    "CorpLan": (None, {"Vpc": ["Vpn"]}),
    "Vpc": (None, {}),
    "PublicA": ("Vpc", {"default": ["Igw"]}),
    "PublicC": ("Vpc", {"default": ["Igw"]}),
    "PrivateA": ("Vpc", {"default": ["NatA"], "CorpLan": ["Vpn"]}),
    "PrivateC": ("Vpc", {"default": ["NatC"], "CorpLan": ["Vpn"]}),
}
LINKS = {"Vpn": ("Vpc", "CorpLan")}
FIREWALLS = {
    # name: (allowsAll, allows)
    "AlbSg": (True, []),
    "AppSg": (False, ["AlbSg"]),
    "BastionSg": (False, ["CorpLan"]),
    "DbSg": (False, ["AppSg", "BastionSg", "ReportsSg"]),
    "ReportsSg": (True, []),
    "AuditSg": (False, ["BastionSg"]),
}
COMPONENTS = {
    # name: (attaches, guardedBy, forwardsTo, type)
    "Igw": (["Vpc", "Internet"], None, None, "igw"),
    "NatA": (["PublicA"], None, None, "nat"),
    "NatC": (["PublicC"], None, None, "nat"),
    "Alb": (["PublicA", "PublicC"], ["AlbSg"], ["AppRole"], "lb"),
    "AppA": (["PrivateA"], ["AppSg"], None, "vm"),
    "AppC": (["PrivateC"], ["AppSg"], None, "vm"),
    "Bastion": (["PublicA"], ["BastionSg"], None, "vm"),
    "DbA": (["PrivateA"], ["DbSg"], None, "rdbms"),
    "DbC": (["PrivateC"], ["DbSg"], None, "rdbms"),
    "Reports": (["PrivateC"], ["ReportsSg"], None, "vm"),
    "Metrics": (["PrivateA"], None, None, "vm"),
    "Audit": (["PrivateC"], ["AuditSg"], None, "rdbms"),
}
# `compromisable` written on a declaration, overriding the rule of its type.
OVERRIDES = {}
COMPUTE = {"vm", "container", "function"}
ROLES = {"AppRole": ["AppA", "AppC"], "Orders": ["DbA", "DbC"]}
CHECKS = [
    ("Orders", "Internet", 1),
    ("Orders", "CorpLan", 1),
    ("Metrics", "Internet", 1),
    ("Reports", "Internet", 1),
    ("Audit", "Internet", 3),
    ("Audit", "CorpLan", 1),
]


# ---- routes (docs/network.md#経路の選び方, reachability only: every element is up) -------------

def ancestors(n):
    out = []
    while n is not None:
        out.append(n)
        n = NETWORKS[n][0]
    return out


def depth(n):
    return len(ancestors(n))


def candidates(cur, dst):
    """The routes the rules pick at `cur` toward `dst`: (kind, hops)."""
    cands = []
    common = [a for a in ancestors(cur) if a in ancestors(dst)]
    if common:
        cands.append((depth(common[0]), ("local", [common[0]])))
    for key, hops in NETWORKS[cur][1].items():
        if key == "default":
            cands.append((0, ("route", hops)))
        elif key in ancestors(dst):
            cands.append((depth(key), ("route", hops)))
    if not cands:
        return None
    return max(cands, key=lambda c: c[0])[1]



def routes_reach(src, dst, seen=()):
    if src == dst:
        return True
    seen = seen + (src,)
    pick = candidates(src, dst)
    if pick is None:
        return False
    kind, hops = pick
    nexts = []
    if kind == "local":
        nexts = [dst]
    else:
        for h in hops:
            if h in LINKS:
                a, b = LINKS[h]
                nexts.append(b if a in ancestors(src) else a)
            else:
                nexts += [n for n in COMPONENTS[h][0] if n != src]
    return any(routes_reach(n, dst, seen) for n in nexts if n not in seen)


# ---- positions and firewalls --------------------------------------------------------------------

def networks_of(pos):
    return [pos] if pos in NETWORKS else COMPONENTS[pos][0]


def admits(target, pos):
    guards = COMPONENTS[target][1]
    if guards is None:
        return True
    if pos == UNSAID:
        # Nobody says whose address the packet shows, so it may be any that a rule names.
        return any(all_ or allows for all_, allows in (FIREWALLS[fw] for fw in guards))
    for fw in guards:
        all_, allows = FIREWALLS[fw]
        if all_:
            return True
        for a in allows:
            if a in NETWORKS and any(a in ancestors(n) for n in networks_of(pos)):
                return True
            if pos in COMPONENTS and (a == pos or a in (COMPONENTS[pos][1] or [])):
                return True
    return False


def can_connect(pos, target, kept=frozenset(), via=False):
    """`pos` connects to `target`: a route from `pos`'s networks, and the firewall admits `pos`
    or, through a relay that keeps the source (`keepsSource`), one of the sources it kept. A
    passthrough relay (`passthrough`, S2b) is never a source itself: only what it kept counts."""
    own = not (via and pos in PASSTHROUGH)
    return ((own and admits(target, pos)) or any(admits(target, k) for k in kept)) and any(
        routes_reach(s, d) for s in networks_of(pos) for d in COMPONENTS[target][0])


# Relays that keep the source (`keepsSource: true`, S2a): a Network Load Balancer that preserves
# the client's IP. The next connection is admitted for the relay or for whoever reached it.
KEEPS = set()
# Passthrough relays (`passthrough: true`, S2b): a GCP passthrough Network Load Balancer, which
# never puts its own address on a packet. It keeps the source like `keepsSource`, and the next
# firewall sees only the sources it kept.
PASSTHROUGH = set()


# Channels (S3): a queue or topic. Who may put a message in it is a permission (`senders`), not a
# connection: routes and firewalls are not read. A message put in it is delivered to the members
# of `deliversTo`, who fetch it themselves. name: (senders, deliversTo); senders is a list of
# components and roles, or ALL (`sendersAll: true`, or `senders` not written).
CHANNELS = {}
ALL = "ALL"
# What a check is asked a second time with (docs/callers.md, Decisions 3 and 4): the channels whose senders the
# state shows in part (`sendersUnread`), and the functions that may have callers no state shows.
OPEN = set()
# The source that a relay keeps when a message got to it: a call comes from somewhere in the provider.
UNSAID = "UNSAID"


def unpack(p):
    """A position: an origin network, a component taken over, ("relay", c, kept) where kept
    is the set of sources a source-keeping relay carries, or ("channel", c): the attacker can put
    a message in channel c."""
    if isinstance(p, tuple) and p[0] == "relay":
        return p[1], True, p[2]
    if isinstance(p, tuple):
        return p, False, frozenset()
    return p, False, frozenset()


def is_channel_pos(name):
    return isinstance(name, tuple) and name[0] == "channel"


def may_send(name, chan):
    """An origin network or a component taken over may put a message in `chan` when the channel
    lets everyone send, or names it, or names a role it is a member of. A relay never sends."""
    senders = CHANNELS[chan][0]
    if senders == ALL or chan in OPEN:
        return True
    if name in NETWORKS:
        return False
    return name in senders or any(r in ROLES and name in ROLES[r] for r in senders)


def delivered(chan):
    return [m for r in CHANNELS[chan][1] for m in ROLES[r]]


def relay(c):
    return COMPONENTS[c][2] is not None


def compromisable(c):
    """A component that runs code can be taken over (RCE): its `type` is "vm", "container" or
    "function", unless the declaration writes `compromisable`."""
    return OVERRIDES.get(c, COMPONENTS[c][3] in COMPUTE)


def members(target):
    return ROLES.get(target, [target])


def forwards(c):
    return [m for r in COMPONENTS[c][2] for m in ROLES[r]]


def handed(m):
    """Where a message, or a call, puts the attacker at the component `m`: in the next channel, through a relay as if he
    had connected to it (docs/callers.md, Decision 2), and into what runs code, at the cost of taking it over."""
    if m in CHANNELS:
        return [(("channel", m), False)]
    keeps = frozenset({UNSAID}) if m in KEEPS or m in PASSTHROUGH else frozenset()
    return ([(("relay", m, keeps), False)] if relay(m) else []) + ([(m, True)] if compromisable(m) else [])


def edges(pos, relayed=False, kept=frozenset()):
    """Where the attacker can go from `pos`: (next position, is a compromise). From a relay it
    connects, in the relay's name, to the members of what the relay forwards to only; a member
    that is itself a relay is passed through in turn (Cloudflare -> load balancer -> app)."""
    out = []
    if is_channel_pos(pos):
        # A message in the channel reaches every consumer, whatever its routes and firewalls:
        # the consumer fetches it. A consumer that runs code can be taken over with it; a
        # consumer that is a channel carries the message on.
        for m in delivered(pos[1]):
            out += handed(m)
        return out
    if pos in COMPONENTS and relay(pos):
        # A relay calls what it forwards to, whoever the channel lets send. So does whoever took it over.
        out += [(("channel", m), False) for m in forwards(pos) if m in CHANNELS]
    if pos in NETWORKS:
        out += [step for m in sorted(OPEN - set(CHANNELS)) for step in handed(m)]
    if not relayed:
        out += [(("channel", c), False) for c in CHANNELS if c != pos and may_send(pos, c)]
    targets = forwards(pos) if relayed else COMPONENTS
    for c in targets:
        if c in CHANNELS:
            continue
        if c == pos or not can_connect(pos, c, kept, relayed):
            continue
        if relay(c):
            carried = frozenset({pos}) | kept if c in KEEPS or c in PASSTHROUGH else frozenset()
            out.append((("relay", c, carried), False))
        if compromisable(c):
            out.append((c, True))
    return out


def reached(target, pos):
    return any(can_connect(p, m) for p in [pos] for m in members(target))


# ---- 1: subsets ---------------------------------------------------------------------------------

def closure(origin, allowed):
    positions, frontier = {origin}, [origin]
    while frontier:
        p = frontier.pop()
        name, via, kept = unpack(p)
        for nxt, comp in edges(name, via, kept):
            if comp and nxt not in allowed:
                continue
            if nxt not in positions:
                positions.add(nxt)
                frontier.append(nxt)
    return positions


def hit_from(p, target):
    """The attacker at `p` reaches `target`: connects to a member, or, from a channel, has the
    member delivered a message or is in the member (a channel target is reached by sending)."""
    name, via, kept = unpack(p)
    if is_channel_pos(name):
        return any(m == name[1] or m in delivered(name[1]) for m in members(target))
    if name in NETWORKS and OPEN & set(members(target)) - set(CHANNELS):
        return True
    pool = [c for c in (forwards(name) if via else COMPONENTS) if c not in CHANNELS]
    return any(m in pool and can_connect(name, m, kept, via) for m in members(target))


def hits(target, positions):
    return any(hit_from(p, target) for p in positions)


def by_subsets(target, origin):
    comps = sorted(c for c in COMPONENTS if compromisable(c))
    found = []
    for k in range(0, MAX + 1):
        for s in combinations(comps, k):
            if any(set(f) <= set(s) for f in found):
                continue
            if hits(target, closure(origin, set(s))):
                found.append(s)
    return sorted(found, key=lambda s: (len(s), s))


# ---- 2: simple paths ----------------------------------------------------------------------------

def by_paths(target, origin):
    cands = set()

    def walk(pos, comp, seen):
        name, via, kept = unpack(pos)
        if hit_from(pos, target):
            cands.add(tuple(sorted(comp)))
        for nxt, is_comp in edges(name, via, kept):
            if nxt in seen:
                continue
            walk(nxt, comp + ([nxt] if is_comp else []), seen | {nxt})

    walk(origin, [], {origin})
    minimal = [c for c in cands if not any(set(o) < set(c) for o in cands)]
    return sorted((c for c in minimal if len(c) <= MAX), key=lambda s: (len(s), s))


def main():
    # Unguarded: a component with no firewall that the attacker can connect to from the origin of
    # some check, allowed to take over anything.
    unguarded = set()
    for _, origin, _ in CHECKS:
        for p in closure(origin, set(COMPONENTS)):
            name, via, kept = unpack(p)
            pool = forwards(name) if via else list(COMPONENTS)
            unguarded |= {c for c in pool if COMPONENTS[c][1] is None and compromisable(c) and c != name
                          and can_connect(name, c, kept, via)}
    print("unguarded:", ", ".join(sorted(unguarded)))
    for target, origin, k in CHECKS:
        a, b = by_subsets(target, origin), by_paths(target, origin)
        assert a == b, (target, origin, a, b)
        verdict = "met" if all(len(s) > k for s in a) else "unmet"
        sets = ", ".join("{" + ", ".join(s) + "}" for s in a) or "none"
        print(f"resistsCompromise({target}, {k}).from({origin}): {verdict}  sets: {sets}")
    variants()


def fmt(sets):
    return ", ".join("{" + ", ".join(s) + "}" for s in sets) or "none"


def both(target, origin):
    a, b = by_subsets(target, origin), by_paths(target, origin)
    assert a == b, (target, origin, a, b)
    return fmt(a)


def asked(target, origin, n, doubts):
    """A check with something in it that the state shows in part, or not at all: asked with it closed and with it open."""
    closed = by_subsets(target, origin)
    if any(len(s) <= n for s in closed):
        return "unmet"
    OPEN.update(doubts)
    both(target, origin)
    opened = by_subsets(target, origin)
    OPEN.clear()
    return "not decided" if any(len(s) <= n for s in opened) else "met"


def calls():
    """P54a (docs/callers.md, Decisions 2 to 4), on the shop: an API with a VPC link, and a load balancer that calls a
    function. `Fn` is a function in the VPC whose firewall admits nobody, and which may enter the audit log."""
    COMPONENTS["Fn"] = (["PrivateA"], ["FnSg"], None, "function")
    COMPONENTS["Call"] = ([], None, None, "call")
    COMPONENTS["Api"] = ([], None, None, "gateway")
    COMPONENTS["Link"] = (["PrivateA"], ["LinkSg"], ["Behind"], "link")
    COMPONENTS["Lb"] = (["PublicA"], ["AlbSg"], ["Tg"], "lb")
    COMPONENTS["App"] = (["PrivateA"], ["AppLinkSg"], None, "vm")
    ROLES.update({"Fns": ["Fn"], "Links": ["Link"], "Behind": ["App"], "Tg": ["Call"]})
    FIREWALLS.update({"FnSg": (False, []), "LinkSg": (False, []), "AppLinkSg": (False, ["LinkSg"]),
                      "AuditSg": (False, ["FnSg"])})
    CHANNELS.update({"Call": ([], ["Fns"]), "Api": (ALL, ["Links"])})

    def expect(label, target, want, origin="Internet"):
        got = both(target, origin)
        print(f"variant call, {label}: {target} from {origin}: {got}")
        assert got == want, got
    # The API puts the request into the link, which connects to what admits the link.
    expect("an API with a VPC link", "App", "{}")
    expect("an API with a VPC link", "Link", "{}")
    CHANNELS["Api"] = ([], ["Links"])
    expect("an API that nobody may call", "App", "none")
    CHANNELS["Api"] = (ALL, ["Links"])
    # What a relay that keeps the source shows of a call is not said. A rule that names somebody may let it in; one that
    # names nobody does not.
    for label, table in (("keepsSource", KEEPS), ("passthrough", PASSTHROUGH)):
        table.add("Link")
        FIREWALLS["AppLinkSg"] = (False, ["CorpLan"])
        expect(f"a link with {label}, the app allows the office", "App", "{}")
        FIREWALLS["AppLinkSg"] = (False, [])
        expect(f"a link with {label}, the app allows nobody", "App", "none")
        table.clear()
    FIREWALLS["AppLinkSg"] = (False, ["CorpLan"])
    expect("a plain link, the app allows the office", "App", "none")
    FIREWALLS["AppLinkSg"] = (False, ["LinkSg"])
    # The balancer calls the function, though the channel lets nobody send. The firewall of the balancer still counts.
    expect("a balancer with a function behind it", "Fn", "{}")
    expect("a balancer with a function behind it", "Audit", "{Fn}")
    COMPONENTS["Lb"] = (["PublicA"], ["BastionSg"], ["Tg"], "lb")
    expect("the balancer admits the office alone", "Fn", "none")
    expect("the balancer admits the office alone", "Fn", "{}", "CorpLan")
    # Named as a sender it still sends nothing.
    COMPONENTS["Lb"] = (["PublicA"], ["AlbSg"], ["AppRole"], "lb")
    CHANNELS["Call"] = (["Lb"], ["Fns"])
    expect("the balancer as a sender", "Fn", "none")
    # A proxy that was taken over by a message calls what it forwards to: nobody connects to it.
    CHANNELS["Call"] = ([], ["Fns"])
    COMPONENTS["Lb"] = (["PrivateA"], ["FnSg"], ["Tg"], "vm")
    COMPONENTS["Jobs"] = ([], None, None, "queue")
    ROLES["Proxies"] = ["Lb"]
    CHANNELS["Jobs"] = (["AppA"], ["Proxies"])
    expect("a proxy that reads a queue", "Fn", "{AppA}")
    del CHANNELS["Jobs"], COMPONENTS["Jobs"], ROLES["Proxies"], COMPONENTS["Lb"]
    # Decisions 3 and 4: closed, then open.
    for label, target, n, doubts, want in (
            ("the senders are unread", "Fn", 0, {"Call"}, "not decided"),
            ("the senders are unread", "Call", 0, {"Call"}, "not decided"),
            ("the senders are unread", "Audit", 0, {"Call"}, "met"),
            ("the senders are unread", "Audit", 1, {"Call"}, "not decided"),
            ("callers that no state shows", "Fn", 0, {"Fn"}, "not decided"),
            ("callers that no state shows", "Audit", 0, {"Fn"}, "met"),
            ("callers that no state shows", "Audit", 1, {"Fn"}, "not decided"),
            ("callers that no state shows", "Bastion", 3, {"Fn"}, "met"),
            ("nothing in doubt", "Fn", 3, set(), "met")):
        got = asked(target, "Internet", n, doubts)
        print(f"variant call, {label}: resistsCompromise({target}, {n}).from(Internet): {got}")
        assert got == want, (label, target, got)
    for c in ("Fn", "Call", "Api", "Link", "App"):
        del COMPONENTS[c]
    for r in ("Fns", "Links", "Behind", "Tg"):
        del ROLES[r]
    for f in ("FnSg", "LinkSg", "AppLinkSg"):
        del FIREWALLS[f]
    FIREWALLS["AuditSg"] = (False, ["BastionSg"])
    CHANNELS.clear()


def variants():
    """Two changes of the model, each checked against what the rules must give."""
    import copy
    saved = copy.deepcopy((COMPONENTS, FIREWALLS, ROLES))

    # A relay in front of a relay: a CDN on the Internet forwards to the ALB, and the ALB admits
    # only the CDN. The only way in is through both relays.
    COMPONENTS["Cdn"] = (["Internet"], None, ["Front"], "cdn")
    ROLES["Front"] = ["Alb"]
    FIREWALLS["AlbSg"] = (False, ["Cdn"])
    got = both("Orders", "Internet")
    print(f"variant relay chain: Orders from Internet: {got}")
    assert got == "{AppA}, {AppC}", got
    COMPONENTS.clear(), FIREWALLS.clear(), ROLES.clear()
    COMPONENTS.update(saved[0]), FIREWALLS.update(saved[1]), ROLES.update(saved[2])

    # A NAT instance: a VM the default route goes through, with no firewall. It is a route hop
    # and can still be taken over.
    attaches, guards, fwd, ty = COMPONENTS["NatA"]
    COMPONENTS["NatA"] = (attaches, guards, fwd, "vm")
    got = both("Metrics", "Internet")
    print(f"variant NAT instance: Metrics from Internet: {got}")
    assert got == "{AppA}, {AppC}, {NatA}", got
    COMPONENTS["NatA"] = (attaches, guards, fwd, ty)

    # The override, both ways: a bastion written `compromisable: false` is no foothold, so the
    # only way to Audit from the corporate LAN is gone; a NAT written `compromisable: true` is
    # the NAT instance again.
    OVERRIDES["Bastion"] = False
    got = both("Audit", "CorpLan")
    print(f"variant bastion not compromisable: Audit from CorpLan: {got}")
    assert got == "none", got
    OVERRIDES.clear()
    OVERRIDES["NatA"] = True
    got = both("Metrics", "Internet")
    print(f"variant NAT compromisable: Metrics from Internet: {got}")
    assert got == "{AppA}, {AppC}, {NatA}", got
    OVERRIDES.clear()

    # S2a: a partner's server (an external CIDR a group allows) reaches batch through a Network
    # Load Balancer with no security group. The balancer keeps the client's address, so batch's
    # group, which allows only the partner, admits the partner through it; an attacker on the
    # Internet who has not taken over the partner is refused.
    COMPONENTS["Partner"] = (["Internet"], None, None, "external")
    OVERRIDES["Partner"] = True
    COMPONENTS["Nlb"] = (["PublicA"], None, ["BatchRole"], "lb")
    COMPONENTS["Batch"] = (["PrivateC"], ["BatchSg"], None, "vm")
    ROLES["BatchRole"] = ["Batch"]
    FIREWALLS["BatchSg"] = (False, ["Partner"])
    got = both("Batch", "Internet")
    print(f"variant NLB without keepsSource: Batch from Internet: {got}")
    assert got == "none", got
    KEEPS.add("Nlb")
    got = both("Batch", "Internet")
    print(f"variant NLB with keepsSource: Batch from Internet: {got}")
    assert got == "{Partner}", got
    # The balancer's own name still counts: a group that allows the relay admits it too.
    FIREWALLS["BatchSg"] = (False, [])
    COMPONENTS["Batch"] = (["PrivateC"], ["BatchSg"], None, "vm")
    got = both("Batch", "Internet")
    print(f"variant NLB keepsSource, batch allows nothing: Batch from Internet: {got}")
    assert got == "none", got
    FIREWALLS["BatchSg"] = (False, ["Nlb"])
    got = both("Batch", "Internet")
    print(f"variant NLB keepsSource, batch allows the NLB: Batch from Internet: {got}")
    assert got == "{}", got
    # S2b: the same balancer as a GCP passthrough load balancer. Batch allows the balancer's
    # subnet: through a relay that keeps the source, the relay's own name is admitted, so the
    # Internet reaches batch; through a passthrough relay only the Internet's address arrives,
    # and it is refused. A partner the group allows still gets through.
    FIREWALLS["BatchSg"] = (False, ["PublicA"])
    got = both("Batch", "Internet")
    print(f"variant NLB keepsSource, batch allows the NLB's subnet: Batch from Internet: {got}")
    assert got == "{}", got
    KEEPS.clear()
    PASSTHROUGH.add("Nlb")
    got = both("Batch", "Internet")
    print(f"variant passthrough, batch allows the balancer's subnet: Batch from Internet: {got}")
    assert got == "none", got
    FIREWALLS["BatchSg"] = (False, ["Partner"])
    got = both("Batch", "Internet")
    print(f"variant passthrough, batch allows the partner: Batch from Internet: {got}")
    assert got == "{Partner}", got
    PASSTHROUGH.clear()
    KEEPS.clear()
    OVERRIDES.clear()
    for c in ("Partner", "Nlb", "Batch"):
        del COMPONENTS[c]
    del ROLES["BatchRole"], FIREWALLS["BatchSg"]

    # S3: a queue between the app and two workers. The workers accept no connection at all; the
    # app may send to the queue (its IAM role allows it), and the workers fetch from it. Taking
    # over one app instance is enough to reach a worker.
    COMPONENTS["W1"] = (["PrivateA"], ["WorkerSg"], None, "vm")
    COMPONENTS["W2"] = (["PrivateC"], ["WorkerSg"], None, "vm")
    FIREWALLS["WorkerSg"] = (False, [])
    ROLES["Workers"] = ["W1", "W2"]
    COMPONENTS["Queue"] = ([], None, None, "queue")
    ROLES["Jobs"] = ["Queue"]
    CHANNELS["Queue"] = (["AppRole"], ["Workers"])
    expect = {
        ("channel", "Workers"): "{AppA}, {AppC}",
        ("channel", "Queue"): "{AppA}, {AppC}",
    }
    for (label, target), want in expect.items():
        got = both(target, "Internet")
        print(f"variant {label}: {target} from Internet: {got}")
        assert got == want, got
    # Senders named one by one, not as a role: only AppA's IAM role may send.
    CHANNELS["Queue"] = (["AppA"], ["Workers"])
    got = both("Workers", "Internet")
    print(f"variant channel, one sender: Workers from Internet: {got}")
    assert got == "{AppA}", got
    # Anyone may send (a queue policy with Principal "*", or no senders written): the Internet
    # reaches the workers without taking anything over.
    CHANNELS["Queue"] = (ALL, ["Workers"])
    got = both("Workers", "Internet")
    print(f"variant channel, anyone sends: Workers from Internet: {got}")
    assert got == "{}", got
    # Nobody may send: the workers are out of reach.
    CHANNELS["Queue"] = ([], ["Workers"])
    got = both("Workers", "Internet")
    print(f"variant channel, no sender: Workers from Internet: {got}")
    assert got == "none", got
    # A relay never sends: naming the load balancer gives the attacker nothing.
    CHANNELS["Queue"] = (["Alb"], ["Workers"])
    got = both("Workers", "Internet")
    print(f"variant channel, only the relay may send: Workers from Internet: {got}")
    assert got == "none", got
    # A topic in front of the queue: the app publishes to the topic, the topic delivers to the
    # queue, and the queue to the workers. Nobody may send to the queue directly.
    COMPONENTS["Topic"] = ([], None, None, "topic")
    CHANNELS["Topic"] = (["AppRole"], ["Jobs"])
    CHANNELS["Queue"] = ([], ["Workers"])
    got = both("Workers", "Internet")
    print(f"variant channel chain: Workers from Internet: {got}")
    assert got == "{AppA}, {AppC}", got
    # A worker taken over sends on: workers may send to a results queue read by the reporting
    # host, and the reporting host is otherwise unreachable from the app.
    COMPONENTS["Results"] = ([], None, None, "queue")
    ROLES["Reporting"] = ["Audit2"]
    COMPONENTS["Audit2"] = (["PrivateC"], ["WorkerSg"], None, "vm")
    CHANNELS["Results"] = (["Workers"], ["Reporting"])
    got = both("Audit2", "Internet")
    print(f"variant channel, two hops: Audit2 from Internet: {got}")
    assert got == "{AppA, W1}, {AppA, W2}, {AppC, W1}, {AppC, W2}", got
    for c in ("W1", "W2", "Queue", "Topic", "Results", "Audit2"):
        del COMPONENTS[c]
    for r in ("Workers", "Jobs", "Reporting"):
        del ROLES[r]
    del FIREWALLS["WorkerSg"]
    CHANNELS.clear()
    calls()


# ---- a second model, not from the doc: python3 prototype/compromise_proto.py office --------------

def office():
    """An office behind a reverse proxy: the proxy is nginx on a VM, written `type: "lb"` with
    `compromisable: true`, that relays to two web containers and can be taken over; a backup
    appliance written `compromisable: true` and an admin host written `compromisable: false`;
    a monitor that is a function; minimal sets of size 2 and 3; a firewall that admits itself, one that admits a
    component and one that admits an ancestor network; a check whose n is above the default
    largest set, and one with n = 0. Prints what `main` prints for the sample."""
    global MAX
    for table in (NETWORKS, LINKS, FIREWALLS, COMPONENTS, ROLES):
        table.clear()
    NETWORKS.update({
        "Internet": (None, {"Dmz": ["Gw"]}),
        "Corp": (None, {}),
        "Dmz": ("Corp", {"default": ["Gw"]}),
        "Apps": ("Corp", {}),
        "Ops": ("Corp", {}),
        "Data": ("Corp", {}),
    })
    FIREWALLS.update({
        "ProxySg": (True, []),
        "WebSg": (False, ["ProxySg"]),
        "JumpSg": (False, ["WebSg"]),
        "AdminSg": (False, ["JumpSg", "AdminSg"]),
        "BackupSg": (False, ["Corp"]),
        "VaultSg": (False, ["AdminSg", "BackupSg", "Monitor"]),
    })
    COMPONENTS.update({
        "Gw": (["Internet", "Dmz"], None, None, "igw"),
        "Proxy": (["Dmz"], ["ProxySg"], ["WebRole"], "lb"),
        "Web1": (["Apps"], ["WebSg"], None, "container"),
        "Web2": (["Apps"], ["WebSg"], None, "container"),
        "Jump": (["Dmz"], ["JumpSg"], None, "vm"),
        "Admin": (["Ops"], ["AdminSg"], None, "vm"),
        "Admin2": (["Ops"], ["AdminSg"], None, "vm"),
        "Monitor": (["Ops"], None, None, "function"),
        "Backup": (["Data"], ["BackupSg"], None, "nas"),
        "Vault": (["Data"], ["VaultSg"], None, "kms"),
    })
    # nginx on a VM, written as a load balancer; a backup appliance that runs a partner's agent;
    # an admin host the vendor locks down.
    OVERRIDES.clear()
    OVERRIDES.update({"Proxy": True, "Backup": True, "Admin2": False})
    ROLES.update({"WebRole": ["Web1", "Web2"], "Secrets": ["Vault"]})
    CHECKS[:] = [
        ("Vault", "Internet", 1),
        ("Secrets", "Internet", 4),
        ("Vault", "Corp", 0),
        ("Admin2", "Internet", 3),
    ]
    # A check searches up to its n when that is above the largest set.
    MAX = max([MAX] + [k for _, _, k in CHECKS])
    unguarded = set()
    for _, origin, _ in CHECKS:
        for p in closure(origin, set(COMPONENTS)):
            name, via, kept = unpack(p)
            pool = forwards(name) if via else list(COMPONENTS)
            unguarded |= {c for c in pool if COMPONENTS[c][1] is None and compromisable(c) and c != name
                          and can_connect(name, c, kept, via)}
    print("unguarded:", ", ".join(sorted(unguarded)))
    for target, origin, k in CHECKS:
        a, b = by_subsets(target, origin), by_paths(target, origin)
        assert a == b, (target, origin, a, b)
        verdict = "met" if all(len(s) > k for s in a) else "unmet"
        print(f"resistsCompromise({target}, {k}).from({origin}): {verdict}  sets: {fmt(a)}")


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["office"]:
        office()
    else:
        main()
