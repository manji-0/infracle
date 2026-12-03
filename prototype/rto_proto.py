"""Throwaway check for the P9 recovery-time rule (docs/rto.md).

Compares two definitions of "when is node n up again after the events in `failed` fail at
time 0":

- earliest(): the closed form. Each node's earliest up time is a max (all inputs needed) or
  a k-th smallest (k of n members) or, for a failover role, min(primary, standby + switch).
- simulate(): step time one second at a time and evaluate the state at t directly, with a
  failover role up at t when its primary is up at t or a standby was up at t - switch.

Repair times come from `mttr` here only to exercise the rule; docs/rto.md decides which
clause supplies them.
"""

import itertools
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import infracle_proto as ip  # noqa: E402

INF = float("inf")


def secs(h):
    return int(round(float(h) * 3600))


def repair(m, e):
    v = m.d[e].get("mttr")
    return secs(ip.hours(v)) if v else None


def switch(m, r):
    v = m.d[r].get("switchover")
    return secs(ip.hours(v)) if v else None


def earliest(m, n, failed, memo):
    if n in memo:
        return memo[n]
    v = m.d[n]
    k = v["kind"]
    deps = [earliest(m, x, failed, memo) for x in m.deps(n, False)]
    if k in ("domain", "component"):
        own = 0 if n not in failed else repair(m, n)
        own = INF if own is None else own
        inputs = [own] + deps
        if k == "domain" and n in m.parent:
            inputs.append(earliest(m, m.parent[n], failed, memo))
        if k == "component":
            inputs += [earliest(m, x, failed, memo) for x in m.placed.get(n, [])]
        r = max(inputs)
    elif k == "role":
        ts = sorted(earliest(m, c, failed, memo) for c in m.members.get(n, []))
        if v.get("mode") == "failover":
            p = m.primary[n]
            tp = earliest(m, p, failed, memo)
            sw = switch(m, n)
            others = [earliest(m, c, failed, memo) + sw for c in m.members[n] if c != p]
            base = min([tp] + others)
        else:
            need = int(v.get("needs", 1))
            base = ts[need - 1] if need <= len(ts) else INF
        r = max([base] + deps)
    elif k == "service":
        r = max([0] + deps)
    memo[n] = r
    return r


def up_at(m, n, failed, t, memo):
    key = (n, t)
    if key in memo:
        return memo[key]
    if t < 0:
        return False
    v = m.d[n]
    k = v["kind"]
    deps = all(up_at(m, x, failed, t, memo) for x in m.deps(n, False))
    if k in ("domain", "component"):
        own = n not in failed or (repair(m, n) is not None and repair(m, n) <= t)
        r = own and deps
        if k == "domain" and n in m.parent:
            r = r and up_at(m, m.parent[n], failed, t, memo)
        if k == "component":
            r = r and all(up_at(m, x, failed, t, memo) for x in m.placed.get(n, []))
    elif k == "role":
        if v.get("mode") == "failover":
            p = m.primary[n]
            sw = switch(m, n)
            r = up_at(m, p, failed, t, memo) or any(
                up_at(m, c, failed, t - sw, memo) for c in m.members[n] if c != p)
        else:
            live = sum(up_at(m, c, failed, t, memo) for c in m.members.get(n, []))
            r = live >= int(v.get("needs", 1))
        r = r and deps
    elif k == "service":
        r = deps
    memo[key] = r
    return r


def simulate(m, n, failed, horizon):
    memo = {}
    prev = False
    first = INF
    for t in range(horizon + 1):
        now = up_at(m, n, failed, t, memo)
        if prev and not now:
            raise SystemExit(f"not monotone: {n} under {sorted(failed)} goes down at {t}s")
        if now and first == INF:
            first = t
        prev = now
    return first


def main():
    path = sys.argv[1]
    decls, preds = ip.parse(Path(path).read_text())
    m = ip.Model(decls, preds)
    events = [e for e in m.basic if repair(m, e) is not None]
    services = [n for n, v in decls.items() if v["kind"] == "service"]
    horizon = sum(repair(m, e) for e in events) + sum(
        switch(m, r) or 0 for r, v in decls.items() if v.get("mode") == "failover") + 1
    sets = [set(c) for k in (1, 2) for c in itertools.combinations(events, k)]
    sets += [set(v) for v in m.scen.values()]
    checked = 0
    for failed in sets:
        for s in services:
            a = earliest(m, s, failed, {})
            b = simulate(m, s, failed, horizon)
            if a != b:
                raise SystemExit(f"mismatch {s} {sorted(failed)}: closed {a} vs simulated {b}")
            checked += 1
    for name, fs in m.scen.items():
        for s in services:
            t = earliest(m, s, set(fs), {})
            print(f"{s} after {name}: {t}s ({Fraction(t, 60)} min)")
    print(f"ok: {checked} (service, failure set) pairs agree, all monotone")


if __name__ == "__main__":
    main()
