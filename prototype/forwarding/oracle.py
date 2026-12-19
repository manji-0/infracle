"""Brute-force oracle for the hop rules: N4, N7, G1 and P42 (docs/forwarding.md, edge-to-edge.md).

P35's acceptance named "a brute-force check on random small networks: enumerate every walk under
the three rules directly, and compare the paths and the reach sets with the implementation". It
was never built; this is it. It shares no code with the implementation: it reads the rules from
docs/network.md#how-routes-are-chosen and docs/compromise.md#connection-conditions.

Each random model has an `Internet`, an on-premises network, two VPCs with subnets, and
sometimes a transit gateway with route tables (`partOf` the gateway) and attachments with
`entersAt` (N4). Links are edge links (`vpn`, `directconnect`), peerings (N7) or untyped. NATs,
internet gateways, an appliance and compute sit on random networks. Every network gets random
route entries, `drop` included.

Two comparisons per model:

1. `paths`: every simple path of each flow, enumerated by the rules (start and end networks,
   the deepest key, local routes, components to all their other networks, links to their far
   end or their `entersAt` entries under it, peering, edge links), against `infracle paths`.
2. `compromise`: the minimal compromise sets of a guarded target up to size 2, from `Internet`
   and from the on-premises network. A foothold connects to `X` when a simple path from one of
   its networks reaches one of `X`'s, and a firewall of `X` allows the source seen at the end of
   that path: the last NAT on it, or the foothold itself (G1).

Run: python3 prototype/forwarding/oracle.py BINARY [count] [seed]
"""

import itertools
import os
import random
import subprocess
import sys
import tempfile

MAX_SET = 2


class Model:
    def __init__(self):
        self.parent = {}  # network -> parent network or None
        self.routes = {}  # network -> list of (key, hops | "drop")
        self.comps = {}  # name -> dict(type, attaches, guarded)
        self.links = {}  # name -> dict(type, between, enters, part_of)
        self.fws = {}  # name -> dict(all, allows)
        self.lines = []
        self.off = set()  # rules switched off, to measure how often each one decides

    # ---- tree ------------------------------------------------------------------------------
    def anc(self, n):
        out = []
        while n is not None:
            out.append(n)
            n = self.parent[n]
        return out

    def depth(self, n):
        return len(self.anc(n))

    # ---- the route rules (network.md, How routes are chosen) ---------------------------------
    def choose(self, at, dest):
        if at == dest:
            return ("deliver",)
        mine, theirs = self.anc(at), self.anc(dest)
        best = None
        shared = next((a for a in theirs if a in mine), None)
        if shared is not None:
            best = (self.depth(shared), ("local", shared))
        for key, value in self.routes.get(at, []):
            if key == "default":
                d = 0
            elif key in theirs:
                d = self.depth(key)
            else:
                continue
            if best is None or d > best[0]:
                best = (d, ("drop",) if value == "drop" else ("route", value))
        return None if best is None else best[1]

    def next_networks(self, hop, at):
        if hop in self.comps:
            return [m for m in self.comps[hop]["attaches"] if m != at]
        link = self.links[hop]
        a, b = link["between"]
        here = self.anc(at)
        ia = here.index(a) if a in here else None
        ib = here.index(b) if b in here else None
        if ia is not None and ib is not None:
            end = b if ia <= ib else a
        elif ib is not None:
            end = a
        elif ia is not None:
            end = b
        else:
            return []
        if "N4" in self.off:
            return [end]
        lands = [n for n in link["enters"] if n != end and end in self.anc(n)]
        return lands or [end]

    def is_nat(self, hop):
        return hop in self.comps and self.comps[hop]["type"] == "nat"

    def link_type(self, hop):
        return self.links[hop]["type"] if hop in self.links else None

    def walks(self, start, target):
        """Every simple path from `start` to `target`: (networks, hops) with `local(P)` hops."""
        out = []

        def go(nets, hops):
            at = nets[-1]
            ch = self.choose(at, target)
            if ch is None or ch[0] == "drop":
                return
            if ch[0] == "deliver":
                out.append((tuple(nets), tuple(hops)))
                return
            if ch[0] == "local":
                if target in nets:
                    return
                out.append((tuple(nets + [target]), tuple(hops + [f"local({ch[1]})"])))
                return
            last = hops[-1] if hops else None
            if "N7" not in self.off and last is not None and self.link_type(last) == "peering":
                return  # N7: a packet that came over a peering takes no other hop
            came_over_edge = ("P42" not in self.off and last is not None
                              and self.link_type(last) in ("vpn", "directconnect"))
            for hop in ch[1]:
                if came_over_edge and self.is_nat(hop):
                    continue  # P42
                for m in self.next_networks(hop, at):
                    if m in nets:
                        continue
                    go(nets + [m], hops + [hop])

        go([start], [])
        return out

    def endpoint_networks(self, e):
        return self.comps[e]["attaches"] if e in self.comps else [e]

    def flow_paths(self, a, b):
        out = set()
        for s in self.endpoint_networks(a):
            for t in self.endpoint_networks(b):
                for nets, hops in self.walks(s, t):
                    seq = [nets[0]]
                    for h, n in zip(hops, nets[1:]):
                        seq += [h, n]
                    out.add(" -> ".join(seq))
        return out

    # ---- compromise (compromise.md, Connection conditions) -----------------------------------
    def allows(self, fw, src):
        f = self.fws[fw]
        if f["all"]:
            return True
        if src in f["allows"]:
            return True
        if src in self.comps:
            if any(g in f["allows"] for g in self.comps[src]["guarded"]):
                return True
            nets = self.comps[src]["attaches"]
        else:
            nets = [src]  # an origin network
        return any(a in f["allows"] for n in nets for a in self.anc(n))

    def seen(self, foothold, nets_from, x):
        """The sources `x` can see from `foothold`: the last NAT of each simple path, or the
        foothold itself."""
        out = set()
        for s in nets_from:
            for t in self.comps[x]["attaches"]:
                for _, hops in self.walks(s, t):
                    nats = [h for h in hops if self.is_nat(h)] if "G1" not in self.off else []
                    out.add(nats[-1] if nats else foothold)
        return out

    def connects(self, foothold, nets_from, x, src_of):
        guarded = self.comps[x]["guarded"]
        for src in self.seen(foothold, nets_from, x):
            src = src_of(src)
            for s in src:
                if not guarded or any(self.allows(g, s) for g in guarded):
                    return True
        return False

    def minimal_sets(self, target, origin):
        origin_nets = [n for n in self.parent if origin in self.anc(n)]
        cands = sorted(c for c, d in self.comps.items() if d["type"] == "vm" and c != target)
        found = []
        for size in range(MAX_SET + 1):
            for s in itertools.combinations(cands, size):
                if any(set(f) <= set(s) for f in found):
                    continue
                if self.reaches(target, origin_nets, set(s)):
                    found.append(s)
            if found and found[0] == ():
                break
        return sorted(found, key=lambda s: (len(s), s))

    def reaches(self, target, origin_nets, taken):
        # Footholds: each origin network (it shows itself), and every component taken over.
        footholds = [(n, [n], lambda src, n=n: [src]) for n in origin_nets]
        held = set()
        changed = True
        while changed:
            changed = False
            for x in sorted(taken - held):
                if any(self.connects(f, nets, x, srcf) for f, nets, srcf in footholds):
                    held.add(x)
                    footholds.append((x, self.comps[x]["attaches"], lambda src: [src]))
                    changed = True
        return any(self.connects(f, nets, target, srcf) for f, nets, srcf in footholds)


def generate(rng):
    m = Model()
    L = m.lines

    def net(name, parent=None, extra=""):
        m.parent[name] = parent
        m.routes[name] = []
        part = f", partOf: {parent}" if parent else ""
        return name, part, extra

    decls = []
    nets = [net("Internet", extra=", estimate: 99.99"), net("OnPrem"), net("Vpc1"), net("Vpc2")]
    subnets = {"Vpc1": ["A1", "B1"], "Vpc2": ["A2", "B2"]}
    if rng.random() < 0.5:
        subnets["Vpc1"].append("C1")
    for v, ss in subnets.items():
        for s in ss:
            nets.append(net(s, v))
    tgw = rng.random() < 0.6
    tables = []
    if tgw:
        nets.append(net("Tgw", extra=", estimate: 99.99"))
        tables = ["T1", "T2"] if rng.random() < 0.7 else ["T1"]
        for t in tables:
            nets.append(net(t, "Tgw"))
    all_subnets = [s for ss in subnets.values() for s in ss]

    def comp(name, ty, attaches, guarded=()):
        m.comps[name] = dict(type=ty, attaches=list(attaches), guarded=list(guarded))

    comp("Igw1", "igw", ["Vpc1", "Internet"])
    if rng.random() < 0.6:
        comp("Igw2", "igw", ["Vpc2", "Internet"])
    comp("Nat1", "nat", [rng.choice(subnets["Vpc1"])])
    if rng.random() < 0.6:
        comp("Nat2", "nat", [rng.choice(subnets["Vpc2"])])
    if rng.random() < 0.6:
        comp("Fw", "appliance", rng.sample(all_subnets, 2))
    for i in range(1, 4):
        comp(f"App{i}", "vm", [rng.choice(all_subnets + ["OnPrem"])])

    def link(name, ty, a, b, enters=(), part_of=None):
        m.links[name] = dict(type=ty, between=(a, b), enters=list(enters), part_of=part_of)

    edge_end = rng.choice(["A1", "B1", "Vpc1", "A2"])
    link("Edge", rng.choice(["vpn", "directconnect", "peering", None]), edge_end, "OnPrem")
    if rng.random() < 0.6:
        link("Peer", rng.choice(["peering", "peering", None]),
             rng.choice(["Vpc1", "A1", "B1"]), rng.choice(["Vpc2", "A2", "B2"]))
    if tgw:
        for v, name in (("Vpc1", "Att1"), ("Vpc2", "Att2")):
            if rng.random() < 0.85:
                enters = [rng.choice(tables)]
                if rng.random() < 0.7:
                    enters.append(rng.choice(subnets[v]))
                link(name, "attachment", v, "Tgw", enters, "Tgw" if rng.random() < 0.5 else None)
        if rng.random() < 0.5:
            link("AttOn", rng.choice(["vpn", "directconnect", "attachment"]), "OnPrem", "Tgw",
                 [rng.choice(tables)], None)

    def hops_for(n):
        here = m.anc(n)
        pool = [c for c in m.comps if not c.startswith("App")]
        links = [l for l, d in m.links.items()
                 if (d["between"][0] in here) != (d["between"][1] in here)]
        return pool + links * 3  # links are where N4, N7 and P42 decide

    for n in list(m.parent):
        pool = hops_for(n)
        if not pool:
            continue
        forbidden = set(m.anc(n))
        keys = ["default"] + [k for k in m.parent if k not in forbidden]
        if n == "Internet":
            keys = all_subnets
        for key in rng.sample(keys, min(len(keys), rng.choice([0, 1, 2, 2, 3]))):
            if rng.random() < 0.1 and n != "Internet":
                m.routes[n].append((key, "drop"))
            else:
                hops = []
                for _ in range(rng.choice([1, 1, 2])):
                    h = rng.choice(pool)
                    if h not in hops:
                        hops.append(h)
                m.routes[n].append((key, hops))

    # Firewalls: the target's, and sometimes one on the apps.
    fw_pool = [c for c in m.comps if c.startswith(("Nat", "App"))] + ["Internet", "OnPrem", "Vpc1", "Vpc2"] + all_subnets
    if rng.random() < 0.15:
        m.fws["VaultFw"] = dict(all=True, allows=[])
    else:
        m.fws["VaultFw"] = dict(all=False, allows=rng.sample(fw_pool, rng.choice([1, 2, 3])))
    if rng.random() < 0.5:
        allows = rng.sample(["Internet", "OnPrem", "Vpc1", "Vpc2", "AppSg", "Nat1"], rng.choice([1, 2]))
        m.fws["AppSg"] = dict(all=False, allows=allows)
        if "VaultFw" in m.fws and rng.random() < 0.3:
            m.fws["VaultFw"]["allows"].append("AppSg")
        for a in ("App1", "App2", "App3"):
            if rng.random() < 0.6:
                m.comps[a]["guarded"] = ["AppSg"]
    comp("Vault", "saas", [rng.choice(["Internet", "OnPrem"] + all_subnets)], ["VaultFw"])

    # ---- text ----------------------------------------------------------------------------
    L.append('const R: Region = { label: "r" }')
    for name, part, extra in nets:
        routes = m.routes[name]
        r = ""
        if routes:
            items = []
            for key, value in routes:
                v = "drop" if value == "drop" else (value[0] if len(value) == 1 else "[" + ", ".join(value) + "]")
                items.append(f"{key}: {v}")
            r = ", routes: { " + ", ".join(items) + " }"
        L.append(f'const {name}: Network = {{ label: "{name}"{part}{extra}{r} }}')
    for name, d in m.comps.items():
        g = f", guardedBy: [{', '.join(d['guarded'])}]" if d["guarded"] else ""
        scope = ', scope: "external"' if name == "Vault" else ""
        L.append(f'const {name}: Component = {{ label: "{name}", type: "{d["type"]}", estimate: 99.9{scope}, '
                 f'attaches: [{", ".join(d["attaches"])}]{g} }}')
    for name, d in m.links.items():
        ty = f'type: "{d["type"]}", ' if d["type"] else ""
        fig = f"partOf: {d['part_of']}, " if d["part_of"] else "estimate: 99.9, "
        en = f", entersAt: [{', '.join(d['enters'])}]" if d["enters"] else ""
        L.append(f'const {name}: Link = {{ label: "{name}", {ty}{fig}between: [{d["between"][0]}, {d["between"][1]}]{en} }}')
    for name, d in m.fws.items():
        body = "allowsAll: true" if d["all"] else f"allows: [{', '.join(d['allows'])}]"
        L.append(f'const {name}: Firewall = {{ label: "{name}", {body} }}')
    return m


def run(binary, path, cmd, extra=()):
    r = subprocess.run([binary, cmd, path, *extra], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def parse_paths(out):
    errors = [l for l in out.splitlines() if "error[" in l]
    if errors:
        return set() if all("error[Unreachable]" in e for e in errors) else None
    ps, inflow = set(), False
    for line in out.splitlines():
        if line.startswith("  ") and inflow:
            ps.add(line.strip())
        elif line and not line.startswith((" ", "bounds:", "/")) and "[" not in line:
            inflow = True
    return ps


def parse_sets(out):
    if any("error[" in l for l in out.splitlines()):
        return None
    sets = []
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            inner = s[1:-1].strip()
            sets.append(tuple(x.strip() for x in inner.split(",")) if inner else ())
    return sorted(sets, key=lambda s: (len(s), s))


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    decided = {r: 0 for r in ("N4", "N7", "P42", "G1")}
    stats = dict(models=0, flows=0, flows_with_path=0, paths=0, flow_skip=0, sets=0,
                 sets_nonempty=0, set_skip=0, diffs=0)
    with tempfile.TemporaryDirectory() as d:
        for i in range(count):
            m = generate(rng)
            stats["models"] += 1
            base = "\n".join(m.lines) + "\n"
            ends = list(m.comps) + ["Internet", "OnPrem"]
            for j in range(8):
                a, b = rng.sample(ends, 2)
                p = os.path.join(d, f"m{i}f{j}.infra")
                open(p, "w").write(base + f'const F: Flow = {{ label: "f", from: {a}, to: {b} }}\n')
                got = parse_paths(run(binary, p, "paths")[1])
                if got is None:
                    stats["flow_skip"] += 1
                    continue
                want = m.flow_paths(a, b)
                for r in ("N4", "N7", "P42"):
                    m.off = {r}
                    decided[r] += m.flow_paths(a, b) != want
                    m.off = set()
                stats["flows"] += 1
                stats["flows_with_path"] += bool(want)
                stats["paths"] += len(want)
                if got != want:
                    stats["diffs"] += 1
                    if stats["diffs"] <= 5:
                        print(f"PATHS DIFF m{i} {a} -> {b}\n  only oracle: {sorted(want - got)}\n  only binary: {sorted(got - want)}\n{base}")
            for origin in ("Internet", "OnPrem"):
                frm = "" if origin == "Internet" else f".from({origin})"
                p = os.path.join(d, f"m{i}c{origin}.infra")
                open(p, "w").write(base + f"resistsCompromise(Vault, {MAX_SET}){frm}\n")
                got = parse_sets(run(binary, p, "compromise", ["--max-set", str(MAX_SET)])[1])
                if got is None:
                    stats["set_skip"] += 1
                    continue
                want = m.minimal_sets("Vault", origin)
                for r in ("N4", "N7", "P42", "G1"):
                    m.off = {r}
                    decided[r] += m.minimal_sets("Vault", origin) != want
                    m.off = set()
                stats["sets"] += 1
                stats["sets_nonempty"] += bool(want)
                if got != want:
                    stats["diffs"] += 1
                    if stats["diffs"] <= 5:
                        print(f"COMPROMISE DIFF m{i} from {origin}\n  oracle {want}\n  binary {got}\n{base}")
    print(" ".join(f"{k} {v}" for k, v in stats.items()))
    print("answers that change with the rule off: " + " ".join(f"{k} {v}" for k, v in decided.items()))
    sys.exit(1 if stats["diffs"] else 0)


if __name__ == "__main__":
    main()
