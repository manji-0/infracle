"""Throwaway check for the P9 recovery-time rule (docs/rto.md).

Compares two definitions of "when is node n up again after the events in `failed` fail at
time 0":

- earliest(): the closed form. Each node's earliest up time is a max (all inputs needed) or
  a k-th smallest (k of n members) or, for a failover role, min(primary, standby + switch).
- simulate(): evaluate the state at time t directly, with a failover role up at t when its
  primary is up at t or a standby was up at t - switch. The state only changes at times built
  from the inputs (a `max_repair` plus any sum of distinct switchovers), so the simulation
  visits those times in order and never calls earliest().

Repair times are `max_repair`. An event with none is either `never` repaired or repaired at 0
(`free`), which gives the two bounds the verdict uses: T_bound and T_free.

Data. A role with `replication` whose every data holder is destroyed (every member, or the
primary alone under `replication none`) is back only after a restore: a member is up at t when
some surviving backup of the role was up at t - restore, restore being the backup's
`max_restore`. A backup without one is `never` or `free` like an event without `max_repair`
(one flag per component). Where a member keeps its data, repair alone brings it back.

Output, on stdout and stable for tests/oracle:

    <Service> after <Scenario>: bound=<seconds|never> free=<seconds>
    meets_rto(<Service>, <Scenario>) <met|unmet|notdecided> [waiting=<events> mean=<seconds|none>]
"""

import itertools
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import infracle_proto as ip  # noqa: E402

INF = float("inf")


class Data:
    """What destroyed data adds: which roles lost every copy, and what a restore costs."""

    def __init__(self, m, destroys, rest):
        self.rest = rest
        self.destroyed = set()
        for c, v in m.d.items():
            if v["kind"] == "component" and (c in destroys or any(self.under(m, d, destroys) for d in m.placed.get(c, []))):
                self.destroyed.add(c)
        self.lost = {}
        for r, v in m.d.items():
            if v["kind"] == "role" and "replication" in v:
                holders = [m.primary.get(r, m.members[r][0])] if v["replication"] == "none" else m.members[r]
                if all(h in self.destroyed for h in holders):
                    self.lost[r] = [b for b in m.backups.get(r, []) if b not in self.destroyed]

    @staticmethod
    def under(m, d, destroys):
        while True:
            if d in destroys:
                return True
            if d not in m.parent:
                return False
            d = m.parent[d]

    def roles_of(self, m, c):
        return [r for r in self.lost if c in m.members[r]]


def restore_policy(m, missing):
    """Seconds to restore from a backup: its `max_restore`, or `missing` (INF or 0) without."""
    def rest(b):
        v = m.d[b].get("max_restore")
        return secs(ip.hours(v)) if v else missing
    return rest


def secs(h):
    s = Fraction(h) * 3600
    assert s.denominator == 1, f"{h}h is not a whole number of seconds"
    return int(s)


def policy(m, missing):
    """Seconds until a failed event is up: its `max_repair`, or `missing` (INF or 0) without."""
    def rep(e):
        v = m.d[e].get("max_repair")
        return secs(ip.hours(v)) if v else missing
    return rep


def mttr_policy(m):
    def rep(e):
        v = m.d[e].get("mttr")
        return secs(ip.hours(v)) if v else INF
    return rep


def switch(m, r):
    v = m.d[r].get("switchover")
    return secs(ip.hours(v)) if v else None


def earliest(m, n, failed, rep, memo, x):
    if n in memo:
        return memo[n]
    v = m.d[n]
    k = v["kind"]
    sub = lambda y: earliest(m, y, failed, rep, memo, x)  # noqa: E731
    deps = [sub(y) for y in m.deps(n, False)]
    if k in ("domain", "component"):
        inputs = [rep(n) if n in failed else 0] + deps
        if k == "domain" and n in m.parent:
            inputs.append(sub(m.parent[n]))
        if k == "component":
            inputs += [sub(y) for y in m.placed.get(n, [])]
            for role in x.roles_of(m, n):
                inputs.append(min([sub(b) + x.rest(b) for b in x.lost[role]] + [INF]))
        r = max(inputs)
    elif k == "role":
        if v.get("mode") == "failover":
            p = m.primary[n]
            sw = switch(m, n)
            base = min([sub(p)] + [sub(c) + sw for c in m.members[n] if c != p])
        else:
            ts = sorted(sub(c) for c in m.members.get(n, []))
            need = int(v.get("needs", 1))
            base = ts[need - 1] if need <= len(ts) else INF
        r = max([base] + deps)
    elif k == "service":
        r = max([0] + deps)
    memo[n] = r
    return r


def up_at(m, n, failed, rep, t, memo, x):
    key = (n, t)
    if key in memo:
        return memo[key]
    if t < 0:
        return False
    v = m.d[n]
    k = v["kind"]
    sub = lambda y, at=t: up_at(m, y, failed, rep, at, memo, x)  # noqa: E731
    deps = all(sub(y) for y in m.deps(n, False))
    if k in ("domain", "component"):
        r = (n not in failed or rep(n) <= t) and deps
        if k == "domain" and n in m.parent:
            r = r and sub(m.parent[n])
        if k == "component":
            r = r and all(sub(y) for y in m.placed.get(n, []))
            r = r and all(any(sub(b, t - x.rest(b)) for b in x.lost[role]) for role in x.roles_of(m, n))
    elif k == "role":
        if v.get("mode") == "failover":
            p = m.primary[n]
            sw = switch(m, n)
            r = sub(p) or any(sub(c, t - sw) for c in m.members[n] if c != p)
        else:
            live = sum(sub(c) for c in m.members.get(n, []))
            r = live >= int(v.get("needs", 1))
        r = r and deps
    elif k == "service":
        r = deps
    memo[key] = r
    return r


def change_times(m, failed, rep, x):
    """Every time the state can change: a repair time plus any sum of distinct switchovers and
    restores."""
    base = {0} | {rep(e) for e in failed} - {INF}
    sws = [switch(m, r) for r, v in m.d.items() if v.get("mode") == "failover"]
    sws += [x.rest(b) for r in m.backups for b in m.backups[r] if x.rest(b) != INF]
    sums = {sum(c) for k in range(len(sws) + 1) for c in itertools.combinations(sws, k)}
    return sorted({b + x for b in base for x in sums})


def simulate(m, n, failed, rep, x):
    memo = {}
    first, prev = INF, False
    for t in change_times(m, failed, rep, x):
        now = up_at(m, n, failed, rep, t, memo, x)
        if prev and not now:
            raise SystemExit(f"not monotone: {n} under {sorted(failed)} goes down at {t}s")
        if now and first == INF:
            first = t
        prev = now
    return first


def both(m, s, failed, destroys=()):
    """(T_bound, T_free) from the closed form, each checked against the simulation."""
    out = []
    for name, missing in (("never", INF), ("free", 0)):
        rep = policy(m, missing)
        x = Data(m, set(destroys), restore_policy(m, missing))
        a = earliest(m, s, failed, rep, {}, x)
        b = simulate(m, s, failed, rep, x)
        if a != b:
            raise SystemExit(f"mismatch {s} {sorted(failed)} {name}: closed {a} vs simulated {b}")
        out.append(a)
    return out


def text(t):
    return "never" if t == INF else str(t)


def waiting(m, s, failed, rto, destroys=()):
    """The events without max_repair, and the surviving backups without max_restore, whose
    time decides the verdict: those that, for some choice of the others being never or free,
    flip it."""
    wait = Data(m, set(destroys), restore_policy(m, 0))
    unbounded = {e for e in failed if not m.d[e].get("max_repair")}
    unbounded |= {b for bs in wait.lost.values() for b in bs if not m.d[b].get("max_restore")}
    unbounded = sorted(unbounded)

    def late(never):
        rep = policy(m, 0)
        bounded = lambda e: rep(e) if m.d[e].get("max_repair") else (INF if e in never else 0)  # noqa: E731
        rest = lambda b: secs(ip.hours(m.d[b]["max_restore"])) if m.d[b].get("max_restore") else (INF if b in never else 0)  # noqa: E731
        return earliest(m, s, failed, bounded, {}, Data(m, set(destroys), rest)) > rto

    out = []
    for e in unbounded:
        rest = [x for x in unbounded if x != e]
        for k in range(len(rest) + 1):
            if any(late(set(c) | {e}) and not late(set(c)) for c in itertools.combinations(rest, k)):
                out.append(e)
                break
    return out


def main():
    path = sys.argv[1]
    decls, preds = ip.parse(Path(path).read_text())
    m = ip.Model(decls, preds)
    events = [e for e in m.basic]
    services = [n for n, v in decls.items() if v["kind"] == "service"]
    sets = [(set(c), ()) for k in (1, 2) for c in itertools.combinations(events, k)]
    sets += [(set(v), m.destroys.get(name, ())) for name, v in m.scen.items()]
    checked = 0
    for failed, destroys in sets:
        for s in services:
            both(m, s, failed, destroys)
            checked += 1
    print(f"# {checked} (service, failure set) pairs agree with the simulation and are monotone")
    for name, fs in m.scen.items():
        for s in services:
            bound, free = both(m, s, set(fs), m.destroys.get(name, ()))
            print(f"{s} after {name}: bound={text(bound)} free={text(free)}")
    for svc, sc in m.rto_asserts:
        rto = secs(ip.hours(m.d[svc]["rto"]))
        failed = set(m.scen[sc])
        destroys = m.destroys.get(sc, ())
        bound, free = both(m, svc, failed, destroys)
        if bound <= rto:
            print(f"meets_rto({svc}, {sc}) met")
        elif free > rto:
            print(f"meets_rto({svc}, {sc}) unmet")
        else:
            mean = earliest(m, svc, failed, mttr_policy(m), {}, Data(m, set(destroys), restore_policy(m, INF)))
            names = ",".join(waiting(m, svc, failed, rto, destroys))
            print(f"meets_rto({svc}, {sc}) notdecided waiting={names} mean={'none' if mean == INF else mean}")


if __name__ == "__main__":
    main()
