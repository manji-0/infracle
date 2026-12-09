#!/usr/bin/env python3
"""Random .infra models + independent brute-force evaluator, diffed against the infracle CLI.

Semantics are transcribed from docs (design.md, degraded.md, delayed.md, replicas.md, outage.md,
formal.md), not from the Rust source. Usage: fuzz.py <seed_from> <seed_to> [--keep]
"""
import itertools, os, random, re, subprocess, sys
from fractions import Fraction as Fr

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "..", "infracle")
OUT = os.path.join(HERE, "fuzz")
os.makedirs(OUT, exist_ok=True)

DUR = [("30s", Fr(1, 120)), ("5m", Fr(1, 12)), ("30m", Fr(1, 2)), ("1h", Fr(1)), ("2h", Fr(2)), ("6h", Fr(6))]


def gen(seed):
    r = random.Random(seed)
    m = {"domains": [], "comps": [], "roles": [], "services": [], "scen": [], "checks": []}

    def figs():
        mtbf = r.choice([50, 100, 500, 2000, 8760])
        mttr = r.choice([1, 2, 10, 50])
        f = {"mtbf": Fr(mtbf), "mttr": Fr(mttr), "est": None, "rep": None}
        if r.random() < 0.15:
            f["est"] = Fr(r.choice(["99.5", "90", "50", "99.99"]))
        if r.random() < 0.5:
            f["rep"] = r.choice(DUR)
        return f

    has_region = r.random() < 0.6
    if has_region:
        m["domains"].append({"name": "Rg", "type": "Region", "level": "region", "in": [], **figs()})
    nz = r.randint(1, 3)
    for i in range(nz):
        m["domains"].append({"name": f"Z{i}", "type": "Zone", "level": "zone",
                             "in": ["Rg"] if has_region and r.random() < 0.8 else [], **figs()})
    if r.random() < 0.3:
        m["domains"].append({"name": "Rk", "type": "Rack", "level": "rack", "in": [r.choice([f"Z{i}" for i in range(nz)])], **figs()})
    nroles = r.randint(1, 4)
    budget = 10 - len(m["domains"])
    ncomp = r.randint(nroles, max(nroles, min(budget, 7)))
    roles = [{"name": f"R{i}", "members": [], "needs": 1, "db": None, "failover": None, "replicas": None,
              "spread": None, "requires": [], "primary": None} for i in range(nroles)]

    def dep(lo):
        tgt = f"R{r.randint(lo, nroles - 1)}"
        k = r.random()
        if k < 0.5:
            return (tgt, "hard", None)
        if k < 0.75:
            return (tgt, "soft", None)
        return (tgt, "softfor", r.choice(DUR))

    dnames = [d["name"] for d in m["domains"]]
    for i in range(ncomp):
        ri = i if i < nroles else r.randrange(nroles)
        ful = [ri]
        if r.random() < 0.15:
            o = r.randrange(nroles)
            if o not in ful:
                ful.append(o)
        lo = max(ful) + 1
        req = []
        if lo < nroles:
            for _ in range(r.choice([0, 0, 1, 1, 2])):
                d = dep(lo)
                if d[0] not in [x[0] for x in req]:
                    req.append(d)
        k = r.random()
        place = [] if k < 0.1 else ([r.choice(dnames)] if k < 0.9 else r.sample(dnames, min(2, len(dnames))))
        c = {"name": f"C{i}", "in": place, "fulfils": ful, "requires": req, **figs()}
        m["comps"].append(c)
        for x in ful:
            roles[x]["members"].append(c["name"])
    for i, ro in enumerate(roles):
        n = len(ro["members"])
        if i + 1 < nroles:
            for _ in range(r.choice([0, 0, 1])):
                d = dep(i + 1)
                if d[0] not in [x[0] for x in ro["requires"]]:
                    ro["requires"].append(d)
        k = r.random()
        if k < 0.3 and n >= 2:
            ro["failover"] = r.choice(DUR)
            ro["primary"] = r.choice(ro["members"])
            if r.random() < 0.4:
                ro["db"] = r.randint(1, n + (1 if r.random() < 0.1 else 0))
        elif k < 0.5 and n >= 2:
            # replicas: need units >= R
            spread = None
            units = n
            if r.random() < 0.5:
                zs = []
                ok = True
                for cn in ro["members"]:
                    c = next(c for c in m["comps"] if c["name"] == cn)
                    z = zones_of(m, c, "zone")
                    if len(z) != 1:
                        ok = False
                        break
                    zs.append(next(iter(z)))
                if ok:
                    spread = "zone"
                    units = len(set(zs))
            R = r.randint(1, units)
            Q = r.randint(1, R)
            ro["replicas"], ro["spread"], ro["needs"] = R, spread, Q
            if r.random() < 0.5:
                ro["db"] = r.randint(Q, R)
        else:
            ro["needs"] = r.randint(1, n)
            if r.random() < 0.4:
                ro["db"] = r.randint(ro["needs"], n + (1 if r.random() < 0.1 else 0))
    m["roles"] = roles
    for i in range(r.randint(1, 2)):
        req = []
        for _ in range(r.randint(1, 3)):
            d = dep(0)
            if d[0] not in [x[0] for x in req]:
                req.append(d)
        if all(x[1] == "soft" for x in req):
            req[0] = (req[0][0], "hard", None)
        m["services"].append({"name": f"S{i}", "requires": req})
    evs = dnames + [c["name"] for c in m["comps"]]
    for i in range(3):
        m["scen"].append({"name": f"Sc{i}", "fails": r.sample(evs, r.randint(1, min(3, len(evs))))})
    levels = sorted({d["level"] for d in m["domains"]})
    for s in m["services"]:
        for sc in m["scen"]:
            m["checks"].append(("survives", s["name"], sc["name"]))
        for n in (0, 1, 2):
            m["checks"].append(("tolerates", s["name"], n, None, False))
            m["checks"].append(("tolerates", s["name"], n, None, True))
        for lv in levels:
            m["checks"].append(("tolerates", s["name"], r.randint(1, 2), lv, r.random() < 0.3))
    return m


def zones_of(m, c, level):
    dm = {d["name"]: d for d in m["domains"]}
    seen, found, stack = set(), set(), list(c["in"])
    while stack:
        d = stack.pop()
        if d in seen:
            continue
        seen.add(d)
        if dm[d]["level"] == level:
            found.add(d)
        stack.extend(dm[d]["in"])
    return found


def fmt_fig(f):
    s = f", mtbf: {f['mtbf']}h, mttr: {f['mttr']}h"
    if f["est"] is not None:
        s += f", estimate: {f['est'].numerator / f['est'].denominator:g}"
    if f["rep"]:
        s += f", maxRepair: {f['rep'][0]}"
    return s


def fmt_dep(d):
    if d[1] == "hard":
        return d[0]
    if d[1] == "soft":
        return f"soft({d[0]})"
    return f"soft({d[0]}, {d[2][0]})"


def emit(m):
    L = ["module fuzz.m", 'interface Rack extends Domain { level: "rack" }'] if any(d["type"] == "Rack" for d in m["domains"]) else ["module fuzz.m"]
    for d in m["domains"]:
        inn = f", in: [{', '.join(d['in'])}]" if d["in"] else ""
        L.append(f'const {d["name"]}: {d["type"]} = {{ label: "{d["name"]}"{fmt_fig(d)}{inn} }}')
    rm = {ro["name"]: ro for ro in m["roles"]}
    for c in m["comps"]:
        ful = []
        for x in c["fulfils"]:
            rn = f"R{x}"
            ful.append(f"primary({rn})" if rm[rn]["primary"] == c["name"] else rn)
        s = f'const {c["name"]}: Component = {{ label: "{c["name"]}"{fmt_fig(c)}'
        s += f", in: [{', '.join(c['in'])}]" if c["in"] else ', scope: "global"'
        s += f", fulfils: [{', '.join(ful)}]"
        if c["requires"]:
            s += f", requires: [{', '.join(fmt_dep(d) for d in c['requires'])}]"
        L.append(s + " }")
    for ro in m["roles"]:
        s = f'const {ro["name"]}: Role = {{ label: "{ro["name"]}", needs: {ro["needs"]}'
        if ro["db"] is not None:
            s += f", degradedBelow: {ro['db']}"
        if ro["failover"]:
            s += f', mode: "failover", switchover: {ro["failover"][0]}'
        if ro["replicas"]:
            s += f", replicas: {ro['replicas']}"
            if ro["spread"]:
                s += f', spreadOver: "{ro["spread"]}"'
        if ro["requires"]:
            s += f", requires: [{', '.join(fmt_dep(d) for d in ro['requires'])}]"
        L.append(s + " }")
    for sv in m["services"]:
        L.append(f'const {sv["name"]}: Service = {{ label: "{sv["name"]}", requires: [{", ".join(fmt_dep(d) for d in sv["requires"])}] }}')
    for sc in m["scen"]:
        L.append(f'const {sc["name"]}: Scenario = {{ label: "{sc["name"]}", fails: [{", ".join(sc["fails"])}] }}')
    for ck in m["checks"]:
        L.append(check_text(ck))
    return "\n".join(L) + "\n"


def check_text(ck):
    if ck[0] == "survives":
        return f"survives({ck[1]}, {ck[2]})"
    s = f"tolerates({ck[1]}, {ck[2]})"
    if ck[3]:
        s += f'.over("{ck[3]}")'
    if ck[4]:
        s += ".fullyUp()"
    return s


class Ev:
    """Independent evaluator. mode: 'core' | 'full'. t: None or hours (Fraction)."""

    def __init__(self, m):
        self.m = m
        self.dm = {d["name"]: d for d in m["domains"]}
        self.cm = {c["name"]: c for c in m["comps"]}
        self.rm = {r["name"]: r for r in m["roles"]}
        self.sm = {s["name"]: s for s in m["services"]}
        self.fig = {**self.dm, **self.cm}

    def units(self, ro):
        if not ro["replicas"] or not ro["spread"]:
            return [[c] for c in ro["members"]]
        g = {}
        for cn in ro["members"]:
            z = next(iter(zones_of(self.m, self.cm[cn], ro["spread"])))
            g.setdefault(z, []).append(cn)
        return list(g.values())

    def ev_up(self, e, failed, t):
        rep = self.fig[e]["rep"]
        if t is not None and rep is not None and rep[1] <= t:
            return True
        return e not in failed

    def deps(self, reqs, failed, mode, t, memo):
        for tgt, kind, g in reqs:
            if kind == "hard":
                if not self.up(tgt, failed, mode, t, memo):
                    return False
            elif kind == "soft":
                if mode == "full" and not self.up(tgt, failed, mode, t, memo):
                    return False
            else:
                if mode == "full" and not self.up(tgt, failed, mode, t, memo):
                    return False
                later = g[1] if t is None or g[1] > t else t
                if not self.up(tgt, failed, mode, later, memo):
                    return False
        return True

    def up(self, n, failed, mode, t, memo):
        key = (n, t)
        if key in memo:
            return memo[key]
        if n in self.dm:
            v = self.ev_up(n, failed, t) and all(self.up(p, failed, mode, t, memo) for p in self.dm[n]["in"])
        elif n in self.cm:
            c = self.cm[n]
            v = (self.ev_up(n, failed, t) and all(self.up(p, failed, mode, t, memo) for p in c["in"])
                 and self.deps(c["requires"], failed, mode, t, memo))
        elif n in self.rm:
            ro = self.rm[n]
            us = self.units(ro)
            if ro["replicas"]:
                k = len(us) - (ro["replicas"] - ro["needs"])
            else:
                k = ro["needs"]
            spare = (ro["db"] - ro["needs"]) if ro["db"] is not None else 0
            need = k + spare if mode == "full" else k
            cnt = sum(all(self.up(c, failed, mode, t, memo) for c in u) for u in us)
            v = cnt >= need and self.deps(ro["requires"], failed, mode, t, memo)
        else:
            v = self.deps(self.sm[n]["requires"], failed, mode, t, memo)
        memo[key] = v
        return v

    def sf(self, n, failed, mode, t=None):
        return self.up(n, failed, mode, t, {})

    # reach in core: (node, t) pairs
    def reach(self, n, t, mode, seen):
        if (n, t) in seen:
            return
        seen.add((n, t))

        def deps(reqs):
            for tgt, kind, g in reqs:
                if kind == "hard":
                    self.reach(tgt, t, mode, seen)
                elif kind == "soft":
                    if mode == "full":
                        self.reach(tgt, t, mode, seen)
                else:
                    if mode == "full":
                        self.reach(tgt, t, mode, seen)
                    self.reach(tgt, g[1] if t is None or g[1] > t else t, mode, seen)

        if n in self.dm:
            for p in self.dm[n]["in"]:
                self.reach(p, t, mode, seen)
        elif n in self.cm:
            for p in self.cm[n]["in"]:
                self.reach(p, t, mode, seen)
            deps(self.cm[n]["requires"])
        elif n in self.rm:
            for c in self.rm[n]["members"]:
                self.reach(c, t, mode, seen)
            deps(self.rm[n]["requires"])
        else:
            deps(self.sm[n]["requires"])

    def support(self, n, mode="core", t=None):
        seen = set()
        self.reach(n, t, mode, seen)
        out = set()
        for (x, tt) in seen:
            if x in self.fig:
                rep = self.fig[x]["rep"]
                if not (tt is not None and rep is not None and rep[1] <= tt):
                    out.add(x)
        return sorted(out)


def prob(f, basis):
    if basis == "est" and f["est"] is not None:
        return f["est"] / 100
    return f["mtbf"] / (f["mtbf"] + f["mttr"])


def analyse(m):
    ev = Ev(m)
    res = {}
    allev = sorted(ev.fig)
    for s in m["services"]:
        sn = s["name"]
        sup = ev.support(sn, "core")
        supf = ev.support(sn, "full")
        r = {"support": sup}
        # state tables
        def table(events, mode):
            t = {}
            for bits in itertools.product([0, 1], repeat=len(events)):
                failed = frozenset(e for e, b in zip(events, bits) if b)
                t[failed] = ev.sf(sn, failed, mode)
            return t
        core = table(sup, "core")
        full = table(supf, "full")

        def P(tab, events, basis):
            tot = Fr(0)
            for failed, v in tab.items():
                if v:
                    p = Fr(1)
                    for e in events:
                        pe = prob(ev.fig[e], basis)
                        p *= (1 - pe) if e in failed else pe
                    tot += p
            return tot
        r["avail"] = P(core, sup, "est")
        r["full"] = P(full, supf, "est")
        r["avail_rate"] = P(core, sup, "rate")
        # cuts
        cuts = []
        for k in range(0, 4):
            for comb in itertools.combinations(sup, k):
                fs = frozenset(comb)
                if not core[fs] and not any(set(c) <= fs for c in cuts):
                    cuts.append(comb)
        r["cuts"] = sorted(cuts, key=lambda c: (len(c), c))
        # structure outage frequency
        F = Fr(0)
        for e in sup:
            others = [x for x in sup if x != e]
            imp = Fr(0)
            for bits in itertools.product([0, 1], repeat=len(others)):
                failed = frozenset(x for x, b in zip(others, bits) if b)
                if core[failed] and not core[failed | {e}]:
                    p = Fr(1)
                    for x in others:
                        px = prob(ev.fig[x], "rate")
                        p *= (1 - px) if x in failed else px
                    imp += p
            F += imp / (ev.fig[e]["mtbf"] + ev.fig[e]["mttr"])
        r["F"] = F * 8760
        # failover term
        seen = set()
        ev.reach(sn, None, "core", seen)
        by_role = {}
        for (n, t) in seen:
            if n in ev.rm and ev.rm[n]["failover"]:
                sw = ev.rm[n]["failover"][1]
                if t is not None and sw <= t:
                    continue
                by_role.setdefault(n, []).append(t)
        def fo(basis):
            usw, fsw = Fr(0), Fr(0)
            for rn, ts in by_role.items():
                ro = ev.rm[rn]
                # keep the copy whose primary has the most events
                best = max(ts, key=lambda t: len(ev.support(ro["primary"], "core", t)))
                psup = ev.support(ro["primary"], "core", best)
                for e in psup:
                    others = [x for x in sup if x != e]
                    acc = Fr(0)
                    for bits in itertools.product([0, 1], repeat=len(others)):
                        failed = frozenset(x for x, b in zip(others, bits) if b)
                        if (ev.sf(ro["primary"], failed, "core", best) and not ev.sf(ro["primary"], failed | {e}, "core", best)
                                and core[failed | {e}]):
                            p = Fr(1)
                            for x in others:
                                px = prob(ev.fig[x], basis)
                                p *= (1 - px) if x in failed else px
                            acc += p
                    f = prob(ev.fig[e], basis) / ev.fig[e]["mtbf"] * acc
                    fsw += f
                    usw += f * ro["failover"][1]
            return usw, fsw
        r["usw"], _ = fo("est")
        _, fsw = fo("rate")
        r["Fsw"] = fsw * 8760
        res[sn] = r
    # checks
    cres = []
    for ck in m["checks"]:
        sn = ck[1]
        if ck[0] == "survives":
            sc = next(x for x in m["scen"] if x["name"] == ck[2])
            failed = frozenset(sc["fails"])
            lvl = "up" if ev.sf(sn, failed, "full") else ("degraded" if ev.sf(sn, failed, "core") else "down")
            cres.append(("met" if lvl != "down" else "unmet", lvl))
        else:
            _, _, n, over, fu = ck
            mode = "full" if fu else "core"
            cand = ev.support(sn, mode)
            if over:
                cand = [e for e in cand if e in ev.dm and ev.dm[e]["level"] == over]
            bad = None
            for k in range(0, n + 1):
                for comb in itertools.combinations(cand, k):
                    if not ev.sf(sn, frozenset(comb), mode):
                        bad = comb
                        break
                if bad is not None:
                    break
            cres.append(("met" if bad is None else "unmet", bad))
    return res, cres


PCT = re.compile(r"([\d.]+)%")


def run_cli(path):
    p = subprocess.run([BIN, "verify", path], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def parse(out):
    svc = {}
    cur = None
    checks = []
    incuts = False
    for line in out.splitlines():
        mm = re.match(r"service (\w+) ", line)
        if mm:
            cur = svc.setdefault(mm.group(1), {"cuts": []})
            incuts = False
            continue
        if cur is not None and line.startswith("  "):
            s = line.strip()
            if s.startswith("basic events:"):
                cur["support"] = sorted(x.strip() for x in s.split(":", 2)[2].split(",")) if s.count(":") >= 2 and s.split(":", 2)[2].strip() else []
            elif s.startswith("availability (exact):"):
                cur["avail"] = s.split(":")[1].strip()
            elif s.startswith("switchover term:"):
                cur["usw"] = s.split(":")[1].strip()
            elif s.startswith("fully up:"):
                cur["full"] = s.split(":")[1].strip()
            elif s.startswith("avail. (mtbf/mttr):"):
                cur["avail_rate"] = s.split(":")[1].strip()
            elif s.startswith("outages:"):
                cur["outages"] = s.split(":", 1)[1].strip()
            elif s.startswith("minimal cut sets"):
                incuts = True
            elif s.startswith("importance"):
                incuts = False
            elif incuts and s.startswith("{"):
                cur["cuts"].append(tuple(x.strip() for x in s.strip("{}").split(",") if x.strip()))
        mm = re.match(r"(survives|tolerates)\(.*?: (met|unmet|not decided)(.*)$", line)
        if mm and not line.startswith(" "):
            checks.append((line.split(": ")[0], mm.group(2), mm.group(3).strip()))
    return svc, checks


def pct(x, places=5):
    # round half up on exact rational
    q = x * 100 * 10 ** places
    n = (2 * q.numerator + q.denominator) // (2 * q.denominator)
    return f"{Fr(n, 10 ** places):.{places}f}%" if False else f"{n // 10**places}.{n % 10**places:0{places}d}%"


def close(a, b, tol=Fr(2, 10 ** 7)):
    return abs(a - b) <= tol


def compare(seed, m, keep=False):
    path = os.path.join(OUT, f"m{seed}.infra")
    open(path, "w").write(emit(m))
    rc, out = run_cli(path)
    diffs = []
    if "error[" in out:
        codes = set(re.findall(r"error\[(\w+)\]", out))
        if not keep:
            os.remove(path)
        return ("skip", codes)
    res, cres = analyse(m)
    svc, checks = parse(out)
    for sn, r in res.items():
        g = svc.get(sn)
        if g is None:
            diffs.append(f"{sn}: missing section")
            continue
        if g.get("support") != r["support"]:
            diffs.append(f"{sn}: support cli={g.get('support')} exp={r['support']}")
        for key in ("avail", "full", "usw"):
            if key not in g or "not decided" in g[key]:
                diffs.append(f"{sn}: {key} cli={g.get(key)}")
                continue
            v = Fr(PCT.search(g[key]).group(1)) / 100
            if not close(v, r[key]):
                diffs.append(f"{sn}: {key} cli={g[key]} exp={pct(r[key])}")
        if sorted(g["cuts"], key=lambda c: (len(c), c)) != [tuple(c) for c in r["cuts"]]:
            diffs.append(f"{sn}: cuts cli={g['cuts']} exp={r['cuts']}")
        o = g.get("outages", "")
        mm = re.search(r"structure ([\d.]+)/y.*switchover ([\d.]+)/y", o)
        if not mm:
            diffs.append(f"{sn}: outages cli={o}")
        else:
            if abs(Fr(mm.group(1)) - r["F"]) > Fr(6, 1000):
                diffs.append(f"{sn}: F cli={mm.group(1)} exp={float(r['F']):.4f}")
            if abs(Fr(mm.group(2)) - r["Fsw"]) > Fr(6, 1000):
                diffs.append(f"{sn}: Fsw cli={mm.group(2)} exp={float(r['Fsw']):.4f}")
    if len(checks) != len(cres):
        diffs.append(f"check count cli={len(checks)} exp={len(cres)}")
    else:
        for ck, (text, verdict, rest), (ev_, extra) in zip(m["checks"], checks, cres):
            if verdict != ev_:
                diffs.append(f"{check_text(ck)}: cli={verdict} {rest} exp={ev_} {extra}")
            elif ck[0] == "survives" and f"[{extra}]" not in rest:
                diffs.append(f"{check_text(ck)}: level cli={rest} exp={extra}")
            elif ck[0] == "tolerates" and verdict == "unmet":
                mm = re.search(r"\{(.*?)\}", rest)
                got = tuple(x.strip() for x in mm.group(1).split(",") if x.strip()) if mm else None
                if got is None or len(got) != len(extra):
                    diffs.append(f"{check_text(ck)}: counterexample cli={rest} exp={extra}")
    if not diffs and not keep:
        os.remove(path)
    return ("diff" if diffs else "ok", diffs)


if __name__ == "__main__":
    a, b = int(sys.argv[1]), int(sys.argv[2])
    keep = "--keep" in sys.argv
    stats = {"ok": 0, "diff": 0, "skip": 0}
    skips = {}
    for seed in range(a, b):
        try:
            kind, info = compare(seed, gen(seed), keep)
        except Exception as e:  # evaluator bug: report
            print(f"seed {seed}: EXC {type(e).__name__} {e}")
            continue
        stats[kind] += 1
        if kind == "diff":
            print(f"seed {seed}:")
            for d in info[:8]:
                print("   ", d)
        elif kind == "skip":
            for c in info:
                skips[c] = skips.get(c, 0) + 1
    print(stats, skips)
