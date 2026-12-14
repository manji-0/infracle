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
`max_restore`, and the member itself was up at t - restore: the restore onto it starts once
both are. A backup without one is `never` or `free` like an event without `max_repair` (one flag
per component). Where a member keeps its data, repair alone brings it back, and a `sync` or
`async` failover role promotes only the members that kept theirs while any did: one destroyed
comes back empty.

Corruption (docs/corruption.md). A scenario that `corrupts` a role is noticed at time 0 and the
corruption happened at some time c in [-max_detection, 0]. A backup takes a snapshot every
`backup_interval` at some phase and keeps each for `retention`. The newest snapshot taken
strictly before c is the one a restore uses (one taken at c holds the corruption), and it is
still there at time 0 when its age is at most `retention`. A backup is usable when that holds
for every phase and every c. `usable()` enumerates them on the grid of the gcd of the three
durations, which holds the worst case, and never evaluates `retention >= interval +
max_detection`. A corrupted role is then `lost` like one whose every copy is destroyed, but
only its usable backups restore it.

Output, on stdout and stable for tests/oracle:

    <Service> after <Scenario>: bound=<seconds|never> free=<seconds>
    meets_rto(<Service>, <Scenario>) <met|unmet|notdecided> [waiting=<events> mean=<seconds|none>]
"""

import itertools
import math
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import infracle_proto as ip  # noqa: E402

INF = float("inf")


def usable(interval, retention, detection):
    """Whether a backup kept `retention` that snapshots every `interval` always has a snapshot
    from before the corruption left at time 0, whenever it happened in [-detection, 0] and
    whatever phase the snapshots have. All three are whole seconds; the answer is found by
    trying every phase and corruption time on the grid of their gcd."""
    g = math.gcd(math.gcd(interval, detection), retention) or interval
    for phase in range(0, interval, g):
        for c in range(-detection, 1, g):
            newest = (c - g) - ((c - g - phase) % interval)  # the newest snapshot before c
            if -newest > retention:
                return False
    return True


class Data:
    """What destroyed or corrupted data adds: which roles lost every copy or are corrupted, and
    what a restore costs."""

    def __init__(self, m, destroys, rest, corrupts=(), detection=0):
        self.rest = rest
        self.destroyed = set()
        for c, v in m.d.items():
            if v["kind"] == "component" and (c in destroys or any(self.under(m, d, destroys) for d in m.placed.get(c, []))):
                self.destroyed.add(c)
        self.lost = {}
        for r, v in m.d.items():
            if v["kind"] == "role" and "replication" in v:
                holders = (m.primaries.get(r) or m.members[r][:1]) if v["replication"] == "none" else m.members[r]
                if all(h in self.destroyed for h in holders):
                    self.lost[r] = [b for b in m.backups.get(r, []) if b not in self.destroyed]
        for r in corrupts:
            self.lost[r] = [b for b in m.backups.get(r, []) if b not in self.destroyed and self.fresh(m, b, detection)]

    @staticmethod
    def fresh(m, b, detection):
        """A backup that outlives detection, by enumeration."""
        v = m.d[b]
        if "retention" not in v or "backup_interval" not in v:
            return False
        return usable(secs(ip.hours(v["backup_interval"])), secs(ip.hours(v["retention"])), detection)

    @staticmethod
    def under(m, d, destroys):
        while True:
            if d in destroys:
                return True
            if d not in m.parent:
                return False
            d = m.parent[d]

    def serves(self, m, r, c):
        """Whether failover member `c` of `r` has its data once up. While some member kept
        its copy, only those that did: with `none` only the primary holds one, so a standby
        is never promoted; with `sync` or `async` one destroyed has nothing to serve."""
        v = m.d[r]
        partial = v.get("replication") is not None and r not in self.lost
        if not partial:
            return True
        if v["replication"] == "none":
            return c in (m.primaries.get(r) or m.members[r][:1])
        return c not in self.destroyed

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
            bare = max(inputs)
            for role in x.roles_of(m, n):
                inputs.append(min([max(bare, sub(b)) + x.rest(b) for b in x.lost[role]] + [INF]))
        r = max(inputs)
    elif k == "role":
        if m.switching(n):
            # docs/transitions.md: the primaries hold the slots, a spare takes one switchover
            # after it is up; with no primary every member serves, and the load of a member
            # that is down moves onto the others switchover after enough are up
            sw = switch(m, n)
            need = int(v.get("needs", 1))
            prims = m.primaries.get(n, [])
            if prims:
                ts = sorted([sub(p) for p in prims if x.serves(m, n, p)]
                            + [sub(c) + sw for c in m.members[n] if c not in prims and x.serves(m, n, c)])
                base = ts[need - 1] if need <= len(ts) else INF
            else:
                ts = sorted(sub(c) for c in m.members[n] if x.serves(m, n, c))
                tk = ts[need - 1] if need <= len(ts) else INF
                base = max([tk] + [min(sub(c), tk + sw) for c in m.members[n] if sub(c) > 0])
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
        def bare(at):
            if at < 0:
                return False
            ok = (n not in failed or rep(n) <= at) and all(sub(y, at) for y in m.deps(n, False))
            if k == "domain" and n in m.parent:
                ok = ok and sub(m.parent[n], at)
            if k == "component":
                ok = ok and all(sub(y, at) for y in m.placed.get(n, []))
            return ok
        r = bare(t)
        if k == "component":
            r = r and all(any(sub(b, t - x.rest(b)) and bare(t - x.rest(b)) for b in x.lost[role])
                          for role in x.roles_of(m, n))
    elif k == "role":
        if m.switching(n):
            sw = switch(m, n)
            need = int(v.get("needs", 1))
            prims = m.primaries.get(n, [])
            if prims:
                r = (sum(1 for p in prims if sub(p) and x.serves(m, n, p))
                     + sum(1 for c in m.members[n] if c not in prims and x.serves(m, n, c) and sub(c, t - sw))) >= need
            else:
                def live(at):
                    return sum(1 for c in m.members[n] if x.serves(m, n, c) and sub(c, at)) >= need
                r = live(t) and all(sub(c) or live(t - sw) for c in m.members[n] if not sub(c, 0))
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
    sws = [switch(m, r) for r, v in m.d.items() if v["kind"] == "role" and m.switching(r)]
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


def corruption(m, scenario):
    """(corrupted roles, max_detection in seconds) of a scenario."""
    roles = m.corrupts.get(scenario, ())
    return roles, secs(ip.hours(m.d[scenario]["max_detection"])) if roles else 0


def both(m, s, failed, destroys=(), corrupt=((), 0)):
    """(T_bound, T_free) from the closed form, each checked against the simulation."""
    out = []
    for name, missing in (("never", INF), ("free", 0)):
        rep = policy(m, missing)
        x = Data(m, set(destroys), restore_policy(m, missing), *corrupt)
        a = earliest(m, s, failed, rep, {}, x)
        b = simulate(m, s, failed, rep, x)
        if a != b:
            raise SystemExit(f"mismatch {s} {sorted(failed)} {name}: closed {a} vs simulated {b}")
        out.append(a)
    return out


def text(t):
    return "never" if t == INF else str(t)


def waiting(m, s, failed, rto, destroys=(), corrupt=((), 0)):
    """The events without max_repair, and the surviving backups without max_restore, whose
    time decides the verdict: those that, for some choice of the others being never or free,
    flip it."""
    wait = Data(m, set(destroys), restore_policy(m, 0), *corrupt)
    unbounded = {e for e in failed if not m.d[e].get("max_repair")}
    unbounded |= {b for bs in wait.lost.values() for b in bs if not m.d[b].get("max_restore")}
    unbounded = sorted(unbounded)

    def late(never):
        rep = policy(m, 0)
        bounded = lambda e: rep(e) if m.d[e].get("max_repair") else (INF if e in never else 0)  # noqa: E731
        rest = lambda b: secs(ip.hours(m.d[b]["max_restore"])) if m.d[b].get("max_restore") else (INF if b in never else 0)  # noqa: E731
        return earliest(m, s, failed, bounded, {}, Data(m, set(destroys), rest, *corrupt)) > rto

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
    sets = [(set(c), (), ((), 0)) for k in (1, 2) for c in itertools.combinations(events, k)]
    sets += [(set(v), m.destroys.get(name, ()), corruption(m, name)) for name, v in m.scen.items()]
    checked = 0
    for failed, destroys, corrupt in sets:
        for s in services:
            both(m, s, failed, destroys, corrupt)
            checked += 1
    print(f"# {checked} (service, failure set) pairs agree with the simulation and are monotone")
    for name, fs in m.scen.items():
        for s in services:
            bound, free = both(m, s, set(fs), m.destroys.get(name, ()), corruption(m, name))
            print(f"{s} after {name}: bound={text(bound)} free={text(free)}")
    for svc, sc in m.rto_asserts:
        rto = secs(ip.hours(m.d[svc]["rto"]))
        failed = set(m.scen[sc])
        destroys = m.destroys.get(sc, ())
        corrupt = corruption(m, sc)
        bound, free = both(m, svc, failed, destroys, corrupt)
        if bound <= rto:
            print(f"meets_rto({svc}, {sc}) met")
        elif free > rto:
            print(f"meets_rto({svc}, {sc}) unmet")
        else:
            mean = earliest(m, svc, failed, mttr_policy(m), {}, Data(m, set(destroys), restore_policy(m, INF), *corrupt))
            names = ",".join(waiting(m, svc, failed, rto, destroys, corrupt))
            print(f"meets_rto({svc}, {sc}) notdecided waiting={names} mean={'none' if mean == INF else mean}")


if __name__ == "__main__":
    main()
