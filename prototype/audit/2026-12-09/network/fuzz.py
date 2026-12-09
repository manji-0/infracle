#!/usr/bin/env python3
"""Random small models diffed against the infracle CLI.

Oracle written from the sentences of docs/network.md and docs/compromise.md, not from the
prototypes or the Rust source.  usage: fuzz.py flow|comp SEED_START SEED_END
"""
import itertools, os, random, re, subprocess, sys

BIN = "/private/tmp/claude-501/s/197959600708/scratchpad/audit/infracle"
OUT = "/private/tmp/claude-501/s/197959600708/scratchpad/audit/network/fuzz"
os.makedirs(OUT, exist_ok=True)


# ---------------------------------------------------------------- model
class M:
    def __init__(s):
        s.zones = []
        s.nets = {}     # name -> dict(parent, zone, est, routes{key:[hops]})
        s.links = {}    # name -> (a, b, zone)
        s.comps = {}    # name -> dict(attaches, zone, type, comp(None/True/False), guardedBy, forwardsTo, keeps, passthrough, deliversTo, senders(None|list), sendersAll(None|bool), fulfils)
        s.fws = {}      # name -> dict(allows, all)
        s.roles = []
        s.flows = []    # (name, from, to)
        s.checks = []   # (target, n, origin)

    def anc(s, n):
        out = [n]
        while s.nets[out[-1]]["parent"]:
            out.append(s.nets[out[-1]]["parent"])
        return out

    def depth(s, n):
        return len(s.anc(n))

    def text(s):
        L = []
        for z in s.zones:
            L.append(f'const {z}: Zone = {{ label: "{z}" }}')
        for n, d in s.nets.items():
            f = [f'label: "{n}"']
            if d["est"]:
                f.append("estimate: 99.9")
            if d["zone"]:
                f.append(f'in: {d["zone"]}')
            if d["parent"]:
                f.append(f'partOf: {d["parent"]}')
            if d["routes"]:
                r = ", ".join(f'{k}: [{", ".join(h)}]' for k, h in d["routes"].items())
                f.append(f"routes: {{ {r} }}")
            L.append(f'const {n}: Network = {{ {", ".join(f)} }}')
        for l, (a, b, z) in s.links.items():
            zz = f", in: {z}" if z else ""
            L.append(f'const {l}: Link = {{ label: "{l}", estimate: 99.9{zz}, between: [{a}, {b}] }}')
        for f, d in s.fws.items():
            if d["all"]:
                L.append(f'const {f}: Firewall = {{ label: "{f}", allowsAll: true }}')
            else:
                L.append(f'const {f}: Firewall = {{ label: "{f}", allows: [{", ".join(d["allows"])}] }}')
        for r in s.roles:
            L.append(f'const {r}: Role = {{ label: "{r}", needs: 1 }}')
        for c, d in s.comps.items():
            f = [f'label: "{c}"', "estimate: 99.9"]
            if d.get("type"):
                f.append(f'type: "{d["type"]}"')
            if d.get("zone"):
                f.append(f'in: {d["zone"]}')
            if d.get("attaches"):
                f.append(f'attaches: [{", ".join(d["attaches"])}]')
            if d.get("comp") is not None:
                f.append(f'compromisable: {"true" if d["comp"] else "false"}')
            if d.get("guardedBy"):
                f.append(f'guardedBy: [{", ".join(d["guardedBy"])}]')
            if d.get("forwardsTo"):
                f.append(f'forwardsTo: [{", ".join(d["forwardsTo"])}]')
            if d.get("keeps"):
                f.append("keepsSource: true")
            if d.get("passthrough"):
                f.append("passthrough: true")
            if d.get("deliversTo"):
                f.append(f'deliversTo: [{", ".join(d["deliversTo"])}]')
            if d.get("senders") is not None:
                f.append(f'senders: [{", ".join(d["senders"])}]')
            if d.get("sendersAll") is not None:
                f.append(f'sendersAll: {"true" if d["sendersAll"] else "false"}')
            if d.get("fulfils"):
                f.append(f'fulfils: [{", ".join(d["fulfils"])}]')
            L.append(f'const {c}: Component = {{ {", ".join(f)} }}')
        for n, a, b in s.flows:
            L.append(f'const {n}: Flow = {{ label: "{n}", from: {a}, to: {b} }}')
        for t, n, o in s.checks:
            L.append(f"resistsCompromise({t}, {n}).from({o})")
        return "\n".join(L) + "\n"


def gen_net(rng, m, nn, nh, nl):
    m.zones = ["Z0", "Z1"]
    names = [f"N{i}" for i in range(nn)]
    for i, n in enumerate(names):
        parent = rng.choice(names[:i]) if i and rng.random() < 0.45 else None
        m.nets[n] = dict(parent=parent, zone=rng.choice(m.zones + [None]), est=rng.random() < 0.3, routes={})
    for i in range(nl):
        a, b = rng.sample(names, 2)
        m.links[f"L{i}"] = (a, b, rng.choice(m.zones + [None]))
    for i in range(nh):
        k = rng.choice([1, 2, 2, 3])
        m.comps[f"H{i}"] = dict(attaches=rng.sample(names, min(k, nn)), zone=rng.choice(m.zones + [None]), type="gw")
    hops = [h for h in m.comps]
    for n in names:
        here = m.anc(n)
        keys = [k for k in names if k not in here] + ["default"]
        usable = hops + [l for l, (a, b, _) in m.links.items() if a in here or b in here]
        if not usable:
            continue
        for k in rng.sample(keys, min(len(keys), rng.choice([0, 1, 1, 2, 3]))):
            m.nets[n]["routes"][k] = rng.sample(usable, min(len(usable), rng.choice([1, 1, 2])))
    return names


# ---------------------------------------------------------------- path oracle (network.md)
def choose(m, at, dest):
    """('local', P) | ('route', hops) | None, per steps 3 and 4."""
    cands = []
    mine, theirs = m.anc(at), m.anc(dest)
    shared = [a for a in theirs if a in mine]
    if shared:
        cands.append((m.depth(shared[0]), ("local", shared[0])))
    for k, hops in m.nets[at]["routes"].items():
        if k == "default":
            cands.append((0, ("route", hops)))
        elif k in theirs:
            cands.append((m.depth(k), ("route", hops)))
    if not cands:
        return None
    best = max(d for d, _ in cands)
    top = [c for d, c in cands if d == best]
    assert len(top) == 1, ("tie", at, dest, cands)
    return top[0]


def step(m, at, hop):
    if hop in m.comps:
        return [x for x in m.comps[hop]["attaches"] if x != at]
    a, b, _ = m.links[hop]
    here = m.anc(at)
    if a in here:
        return [b]
    if b in here:
        return [a]
    return []


def paths_between(m, s, d):
    out = []

    def go(at, seen, segs):
        if at == d:
            out.append(segs)
            return
        c = choose(m, at, d)
        if c is None:
            return
        if c[0] == "local":
            if d in seen:
                return
            out.append(segs + [("local", c[1], d)])
            return
        for hop in c[1]:
            for nx in step(m, at, hop):
                if nx in seen:
                    continue
                go(nx, seen | {nx}, segs + [("hop", hop, nx)])

    go(s, {s}, [])
    return [(s, p) for p in out]


def ends(m, e):
    return [e] if e in m.nets else list(m.comps[e]["attaches"])


def flow_paths(m, a, b):
    out = []
    for s in ends(m, a):
        for d in ends(m, b):
            out += paths_between(m, s, d)
    return out


def path_str(p):
    s, segs = p
    t = [s]
    for kind, x, nx in segs:
        t.append(f"local({x})" if kind == "local" else x)
        t.append(nx)
    return " -> ".join(t)


def net_events(m, n):
    ev = set()
    for a in m.anc(n):
        if m.nets[a]["est"]:
            ev.add(a)
        if m.nets[a]["zone"]:
            ev.add(m.nets[a]["zone"])
    return ev


def path_events(m, p):
    s, segs = p
    ev = set(net_events(m, s))
    for kind, x, nx in segs:
        ev |= net_events(m, nx)
        if kind == "local":
            ev |= net_events(m, x)
        elif x in m.comps:
            ev.add(x)
            if m.comps[x]["zone"]:
                ev.add(m.comps[x]["zone"])
        else:
            ev.add(x)
            if m.links[x][2]:
                ev.add(m.links[x][2])
    return ev


def min_cuts(paths_ev, limit=3):
    universe = sorted(set().union(*paths_ev)) if paths_ev else []
    found = []
    for k in range(0, limit + 1):
        for c in itertools.combinations(universe, k):
            cs = set(c)
            if any(set(f) <= cs for f in found):
                continue
            if all(pe & cs for pe in paths_ev):
                found.append(c)
    return sorted("{" + ", ".join(c) + "}" for c in found)


# ---------------------------------------------------------------- compromise oracle (compromise.md)
def reach(m, srcs, dsts):
    return any(paths_between(m, s, d) for s in srcs for d in dsts)


def is_comp(m, c):
    d = m.comps[c]
    if d.get("comp") is not None:
        return d["comp"]
    return d.get("type") in ("vm", "container", "function")


def members(m, r):
    return [c for c, d in m.comps.items() if r in d.get("fulfils", [])]


def is_channel(m, c):
    return bool(m.comps[c].get("deliversTo"))


def fw_allows(m, f, src):
    """src: ('net', N) for the origin, ('comp', C)."""
    d = m.fws[f]
    if d["all"]:
        return True
    for a in d["allows"]:
        if a in m.nets:
            nets = [src[1]] if src[0] == "net" else m.comps[src[1]].get("attaches", [])
            if any(a in m.anc(n) for n in nets):
                return True
        elif src[0] == "comp":
            if a == src[1]:
                return True
            if a in m.fws and a in m.comps[src[1]].get("guardedBy", []):
                return True
    return False


def admitted(m, x, sources):
    g = m.comps[x].get("guardedBy", [])
    if not g:
        return True
    return any(fw_allows(m, f, s) for f in g for s in sources)


def src_nets(m, src):
    return [src[1]] if src[0] == "net" else m.comps[src[1]].get("attaches", [])


def may_send(m, ch, pos):
    d = m.comps[ch]
    if d.get("senders") is None and d.get("sendersAll") is None:
        return pos[0] in ("origin", "owned")
    if d.get("senders") is not None:
        if pos[0] != "owned":
            return False
        return any(pos[1] == s or (s in m.roles and pos[1] in members(m, s)) for s in d["senders"])
    if d.get("sendersAll"):
        return pos[0] in ("origin", "owned")
    return False


def closure(m, origin, allowed, target_members):
    """Returns True when the target is reached."""
    start = ("origin", origin, frozenset())
    seen = {start}
    stack = [start]
    hit = False
    while stack:
        p = stack.pop()
        kind = p[0]
        nxt = []
        if kind == "channel":
            ch = p[1]
            if ch in target_members:
                hit = True
            for r in m.comps[ch]["deliversTo"]:
                for x in members(m, r):
                    if x in target_members:
                        hit = True
                    if is_channel(m, x):
                        nxt.append(("channel", x, frozenset()))
                    elif is_comp(m, x) and x in allowed:
                        nxt.append(("owned", x, frozenset()))
        else:
            if kind == "origin":
                me = ("net", p[1])
                sources = [me]
                pool = [c for c in m.comps]
            elif kind == "owned":
                me = ("comp", p[1])
                sources = [me]
                pool = [c for c in m.comps]
            else:  # relay
                me = ("comp", p[1])
                d = m.comps[p[1]]
                sources = list(p[2])
                if not d.get("passthrough"):
                    sources.append(me)
                pool = [x for r in d["forwardsTo"] for x in members(m, r)]
            if kind in ("origin", "owned"):
                for ch in m.comps:
                    if is_channel(m, ch) and ch != p[1] and may_send(m, ch, p):
                        nxt.append(("channel", ch, frozenset()))
            for x in pool:
                if x == p[1] or is_channel(m, x):
                    continue
                dx = m.comps[x]
                if not reach(m, src_nets(m, me), dx.get("attaches", [])):
                    continue
                if not admitted(m, x, sources):
                    continue
                if x in target_members:
                    hit = True
                if dx.get("forwardsTo"):
                    if dx.get("keeps") or dx.get("passthrough"):
                        carried = frozenset(p[2] | {me})
                    else:
                        carried = frozenset()
                    nxt.append(("relay", x, carried))
                if is_comp(m, x) and x in allowed:
                    nxt.append(("owned", x, frozenset()))
        for q in nxt:
            if q not in seen:
                seen.add(q)
                stack.append(q)
    return hit


def comp_sets(m, target, origin, limit=3):
    tm = members(m, target) if target in m.roles else [target]
    cands = sorted(c for c in m.comps if is_comp(m, c))
    found = []
    for k in range(limit + 1):
        for s in itertools.combinations(cands, k):
            ss = set(s)
            if any(set(f) <= ss for f in found):
                continue
            if closure(m, origin, ss, tm):
                found.append(s)
    return sorted(found, key=lambda s: (len(s), s))


def comp_expect(m, target, n, origin):
    tm = members(m, target) if target in m.roles else [target]
    delivered = {x for c in m.comps if is_channel(m, c) for r in m.comps[c]["deliversTo"] for x in members(m, r)}
    if all(not m.comps[x].get("attaches") and not is_channel(m, x) and x not in delivered for x in tm):
        return "not decided (the target attaches to no network)", None
    sends = any(is_channel(m, c) and may_send(m, c, ("origin", origin)) for c in m.comps)
    if not sends and not any(m.comps[c].get("attaches") and reach(m, [origin], m.comps[c]["attaches"]) for c in m.comps):
        return "not decided (the origin reaches no component)", None
    sets = comp_sets(m, target, origin, max(3, n))
    v = "unmet" if any(len(s) <= n for s in sets) else "met"
    return v, ["{" + ", ".join(s) + "}" for s in sets]


# ---------------------------------------------------------------- CLI
def run(cmd, path):
    r = subprocess.run([BIN, cmd, path], capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


def cli_paths(out, flow):
    got, on = [], False
    for line in out.splitlines():
        if line.startswith(flow + " "):
            on = True
        elif on and line.startswith("  "):
            got.append(line.strip())
        elif on:
            break
    return got


def cli_cuts(out, flow):
    got, on = [], False
    for line in out.splitlines():
        if line.startswith(f"flow {flow} "):
            on = True
        elif on and line.strip().startswith("{"):
            got.append(line.strip())
        elif on and not line.strip():
            break
    return sorted(got)


def cli_comp(out):
    res, cur = [], None
    for line in out.splitlines():
        mm = re.match(r"resistsCompromise\((\w+), (\d+)\) from (\w+): (.*)$", line)
        if mm:
            cur = [mm.group(4), []]
            res.append(cur)
        elif cur is not None and line.strip().startswith("{"):
            cur[1].append(line.strip())
    return res


def fuzz_flow(seed):
    rng = random.Random(seed)
    m = M()
    names = gen_net(rng, m, rng.randint(3, 7), rng.randint(1, 4), rng.randint(0, 3))
    m.comps["E0"] = dict(attaches=rng.sample(names, rng.choice([1, 1, 2])), type="vm")
    m.comps["E1"] = dict(attaches=rng.sample(names, rng.choice([1, 1, 2])), type="vm")
    a = rng.choice(["E0", "E0", rng.choice(names)])
    b = rng.choice(["E1", "E1", rng.choice(names)])
    m.flows = [("F", a, b)]
    path = f"{OUT}/flow{seed}.infra"
    open(path, "w").write(m.text())
    exp = flow_paths(m, a, b)
    code, out, err = run("paths", path)
    if "error" in err and "Unreachable" not in err and "PathLimit" not in err:
        return f"seed {seed}: unexpected error {err.strip()[:300]}"
    got = cli_paths(out, "F")
    if sorted(got) != sorted(path_str(p) for p in exp):
        return f"seed {seed}: PATHS cli={got} oracle={[path_str(p) for p in exp]} err={err.strip()[:200]}"
    if exp:
        code, out, err = run("cuts", path)
        gc = cli_cuts(out, "F")
        ec = min_cuts([path_events(m, p) for p in exp])
        if gc != ec:
            return f"seed {seed}: CUTS cli={gc} oracle={ec}"
    os.remove(path)
    return None


def fuzz_comp(seed):
    rng = random.Random(seed)
    m = M()
    names = gen_net(rng, m, rng.randint(2, 5), rng.randint(0, 3), rng.randint(0, 2))
    nf, nr, nc = rng.randint(1, 4), rng.randint(1, 3), rng.randint(3, 7)
    m.roles = [f"R{i}" for i in range(nr)]
    cn = [f"C{i}" for i in range(nc)]
    fn = [f"F{i}" for i in range(nf)]
    for i, c in enumerate(cn):
        d = dict(type=rng.choice(["vm", "vm", "container", "lb", "rdbms", None]),
                 attaches=rng.sample(names, rng.choice([0, 1, 1, 1, 2]) if len(names) > 1 else 1),
                 fulfils=[m.roles[i]] if i < nr else rng.sample(m.roles, rng.choice([0, 1, 1])))
        if rng.random() < 0.15:
            d["comp"] = rng.random() < 0.5
        kind = rng.choice(["plain", "plain", "plain", "relay", "relay", "channel"])
        if kind == "channel":
            d["deliversTo"] = rng.sample(m.roles, 1)
            w = rng.choice(["none", "all", "allf", "named", "named"])
            if w == "all":
                d["sendersAll"] = True
            elif w == "allf":
                d["sendersAll"] = False
            elif w == "named":
                d["senders"] = rng.sample(cn + m.roles, rng.choice([0, 1, 2]))
            if rng.random() < 0.5:
                d["attaches"] = []
        else:
            if rng.random() < 0.75:
                d["guardedBy"] = rng.sample(fn, rng.choice([1, 1, 2]) if nf > 1 else 1)
            if kind == "relay":
                d["forwardsTo"] = rng.sample(m.roles, rng.choice([1, 1, 2]) if nr > 1 else 1)
                w = rng.choice(["", "", "keeps", "pass"])
                if w == "keeps":
                    d["keeps"] = True
                if w == "pass":
                    d["passthrough"] = True
        m.comps[c] = d
    for f in fn:
        if rng.random() < 0.15:
            m.fws[f] = dict(all=True, allows=[])
        else:
            m.fws[f] = dict(all=False, allows=rng.sample(fn + cn + names, rng.choice([0, 1, 1, 2, 3])))
    for _ in range(3):
        m.checks.append((rng.choice(cn + m.roles), rng.choice([0, 1, 2]), rng.choice(names)))
    path = f"{OUT}/comp{seed}.infra"
    open(path, "w").write(m.text())
    code, out, err = run("compromise", path)
    if "error" in err:
        return f"seed {seed}: error {err.strip()[:300]}"
    got = cli_comp(out)
    if len(got) != len(m.checks):
        return f"seed {seed}: parsed {len(got)} checks: {out[:300]} {err[:300]}"
    for (t, n, o), (gv, gs) in zip(m.checks, got):
        ev, es = comp_expect(m, t, n, o)
        if gv != ev or (es is not None and gs != es):
            return f"seed {seed}: COMP {t},{n} from {o}: cli={gv} {gs} oracle={ev} {es}"
    os.remove(path)
    return None


if __name__ == "__main__":
    mode, a, b = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    f = fuzz_flow if mode == "flow" else fuzz_comp
    bad = 0
    for seed in range(a, b):
        try:
            r = f(seed)
        except AssertionError as e:
            r = f"seed {seed}: oracle assert {e}"
        if r:
            bad += 1
            print(r)
    print(f"{mode}: {b - a} seeds, {bad} diffs")


def fuzz_dense(seed, stats=None):
    rng = random.Random(seed)
    m = M()
    m.zones = ["Z0"]
    subs = [f"S{i}" for i in range(rng.randint(1, 3))]
    m.nets["Net"] = dict(parent=None, zone=None, est=False, routes={s: ["Gw"] for s in subs})
    m.nets["Vpc"] = dict(parent=None, zone=None, est=False, routes={})
    for s in subs:
        m.nets[s] = dict(parent="Vpc", zone=None, est=False, routes={"default": ["Gw"]})
    m.comps["Gw"] = dict(attaches=["Vpc", "Net"], type="igw")
    names = subs
    nf, nr, nc = rng.randint(2, 5), rng.randint(2, 4), rng.randint(4, 8)
    m.roles = [f"R{i}" for i in range(nr)]
    cn = [f"C{i}" for i in range(nc)]
    fn = [f"F{i}" for i in range(nf)]
    for i, c in enumerate(cn):
        d = dict(type=rng.choice(["vm", "vm", "vm", "container", "lb", "rdbms"]),
                 attaches=rng.sample(names, 1),
                 fulfils=[m.roles[i]] if i < nr else rng.sample(m.roles, rng.choice([0, 1, 1])))
        kind = rng.choice(["plain", "plain", "plain", "relay", "relay", "channel"])
        if kind == "channel":
            d["deliversTo"] = rng.sample(m.roles, rng.choice([1, 1, 2]))
            w = rng.choice(["none", "all", "allf", "named", "named", "named", "named"])
            if w == "all":
                d["sendersAll"] = True
            elif w == "allf":
                d["sendersAll"] = False
            elif w == "named":
                d["senders"] = rng.sample(cn + m.roles, rng.choice([1, 1, 2]))
            if rng.random() < 0.5:
                d["attaches"] = []
        else:
            if rng.random() < 0.93:
                d["guardedBy"] = rng.sample(fn, rng.choice([1, 1, 2]))
            if kind == "relay":
                d["forwardsTo"] = rng.sample(m.roles, rng.choice([1, 1, 2]))
                w = rng.choice(["", "keeps", "pass"])
                if w == "keeps":
                    d["keeps"] = True
                if w == "pass":
                    d["passthrough"] = True
                if rng.random() < 0.3:
                    d["comp"] = True
        m.comps[c] = d
    for f in fn:
        if rng.random() < 0.08:
            m.fws[f] = dict(all=True, allows=[])
        else:
            m.fws[f] = dict(all=False, allows=rng.sample(fn + cn + names + ["Net"], rng.choice([1, 1, 2, 2])))
    for _ in range(4):
        m.checks.append((rng.choice(cn + m.roles), rng.choice([0, 1, 2]), rng.choice(["Net", "Net", "Net"] + names)))
    path = f"{OUT}/dense{seed}.infra"
    open(path, "w").write(m.text())
    code, out, err = run("compromise", path)
    if "error" in err:
        return f"seed {seed}: error {err.strip()[:300]}"
    got = cli_comp(out)
    for (t, n, o), (gv, gs) in zip(m.checks, got):
        ev, es = comp_expect(m, t, n, o)
        if stats is not None:
            stats[max([x.count(",") + 1 if x != "{}" else 0 for x in es], default=-1) if es is not None else "nd"] += 1
        if gv != ev or (es is not None and gs != es):
            return f"seed {seed}: COMP {t},{n} from {o}: cli={gv} {gs} oracle={ev} {es}"
    os.remove(path)
    return None
