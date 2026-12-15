#!/usr/bin/env python3
"""Independent check of docs/ordered-failures.md: a scenario whose events happen at different
times (`after(X, d)`), against `infracle verify`.

A random model has a failover pair `Db` (primary `P`, standby `Q`) with `replication: "sync"`
(sometimes `"async"` with a `maxLag`), and `withoutStandby` unwritten, `"async"` or `"block"`
on a sync role. The members sit in zones `Z1` and `Z2`, sometimes both in one. Each of `P`, `Q`,
`Z1`, `Z2` may fail at a random time, with or without `maxRepair`; `P` or `Q` may be destroyed.

The reference simulates the pair on a time line:

- Each event is down from its time until its time plus its `maxRepair` (for ever without one).
  A member is down while its own event or its zone is.
- Loss: the primary's writes stop at the first time `t_p` it is down. If the standby is down
  then too, it missed the writes since the start `t_s` of that down period: promoting it loses
  `t_p - t_s` (plus `maxLag` when async). A standby up at `t_p` caught up: nothing is lost.
  With `"block"` nothing is lost. A destroyed standby is never promoted (those cases are left
  out, as are cases where the primary is never down).
- Outages (each event recomputed with the primary serving, docs/ordered-failures.md): at each
  event time the role, served by `P`, is back when `P` is, or `switchover` after `Q` is up and
  `P` has stopped, whichever is first. With `"block"` it also waits until two members are up
  (a destroyed member is back empty at its repair and catches up). The longest outage is
  compared with the CLI's.

Run from the repository root:
    python3 prototype/ordered/oracle.py target/release/infracle [cases]
"""
import os, random, re, subprocess, sys, tempfile
from fractions import Fraction as Fr

INF = float("inf")
SW = Fr(1)  # switchover, minutes


def gen(rng):
    m = {}
    m["zone_p"] = "Z1"
    m["zone_q"] = rng.choice(["Z1", "Z2", "Z2"])
    m["repl"] = rng.choice(["sync", "sync", "async"])
    m["lag"] = rng.choice([0, 2]) if m["repl"] == "async" else None
    m["without"] = rng.choice([None, "async", "block"]) if m["repl"] == "sync" else None
    m["mr"] = {e: rng.choice([None, 2, 5, 8]) for e in ["P", "Q", "Z1", "Z2"]}
    m["mr"]["P"] = m["mr"]["P"] or 5  # a primary back by its repair keeps cases decided
    events = {}
    for e in ["P", "Q", "Z1", "Z2"]:
        if rng.random() < 0.5:
            events[e] = rng.choice([0, 0, 1, 3, 4, 6, 10])
    m["events"] = events
    m["destroys"] = [e for e in ["P"] if e in events and rng.random() < 0.4]
    return m


def text(m):
    def mr(e):
        return f", maxRepair: {m['mr'][e]}m" if m["mr"][e] is not None else ""

    out = []
    for z in ["Z1", "Z2"]:
        out.append(f'const {z}: Zone = {{ label: "{z}", mtbf: 2000h, mttr: 1h{mr(z)} }}')
    out.append(f'const P: Component = {{ label: "p", in: {m["zone_p"]}, mtbf: 1000h, mttr: 1h{mr("P")}, fulfils: primary(Db) }}')
    out.append(f'const Q: Component = {{ label: "q", in: {m["zone_q"]}, mtbf: 1000h, mttr: 1h{mr("Q")}, fulfils: Db }}')
    extra = f', maxLag: {m["lag"]}m' if m["lag"] is not None else ""
    if m["without"]:
        extra += f', withoutStandby: "{m["without"]}"'
    out.append(f'const Db: Role = {{ label: "db", mode: "failover", switchover: 60s, replication: "{m["repl"]}"{extra} }}')
    out.append('const S: Service = { label: "s", rto: 1000h, rpo: 1000h, requires: [Db] }')

    def item(e):
        t = m["events"][e]
        return f"after({e}, {t}m)" if t else e

    fails = [item(e) for e in m["events"] if e not in m["destroys"]]
    destroys = [item(e) for e in m["destroys"]]
    fields = []
    if fails:
        fields.append(f"fails: [{', '.join(fails)}]")
    if destroys:
        fields.append(f"destroys: [{', '.join(destroys)}]")
    out.append(f'const X: Scenario = {{ label: "x", {", ".join(fields)} }}')
    out.append("meetsRpo(S, X)")
    out.append("meetsRto(S, X)")
    return "\n".join(out) + "\n"


def intervals(m, member):
    """The down intervals of a member: its own event and its zone's."""
    zone = m["zone_p"] if member == "P" else m["zone_q"]
    out = []
    for e in [member, zone]:
        if e in m["events"]:
            t = Fr(m["events"][e])
            r = m["mr"][e]
            out.append((t, t + r if r is not None else INF))
    return out


def down_at(ivs, t):
    return any(a <= t < b for a, b in ivs)


def period_start(ivs, t):
    """The start of the maximal down period containing `t`."""
    start = t
    changed = True
    while changed:
        changed = False
        for a, b in ivs:
            if a < start <= b and down_at(ivs, a) and all(down_at(ivs, x) for x in [a]):
                # the interval [a, b) reaches `start`, so the period started at `a` or earlier
                start, changed = a, True
    return start


def back_at(ivs, t):
    """When a member down at `t` is up again for good after `t`."""
    end = t
    changed = True
    while changed:
        changed = False
        for a, b in ivs:
            if a <= end < b:
                end, changed = b, True
    return end


def loss(m):
    """None when the case is out of scope."""
    if "Q" in m["destroys"]:
        return None
    p = intervals(m, "P")
    if not p:
        return None
    tp = min(a for a, _ in p)
    if m["without"] == "block":
        return Fr(0)
    q = intervals(m, "Q")
    window = tp - period_start(q, tp) if down_at(q, tp) else Fr(0)
    return window + (m["lag"] or 0)


def longest_outage(m):
    """The longest outage, in minutes; INF when the service is never back."""
    p, q = intervals(m, "P"), intervals(m, "Q")
    destroyed_p = "P" in m["destroys"]
    times = sorted({Fr(t) for t in m["events"].values()})
    outages = []  # [from, end]
    current = None
    for tau in times:
        pj = [(a, b) for a, b in p if a <= tau]
        qj = [(a, b) for a, b in q if a <= tau]
        p_back = max((b for _, b in pj), default=Fr(0))
        q_back = max((b for _, b in qj), default=Fr(0))
        if not pj:
            role = Fr(0)
        else:
            p_stop = min(a for a, _ in pj)
            takeover = max(p_stop, q_back) + SW
            # A destroyed primary has nothing to serve: only the standby can take over.
            p_gone = destroyed_p and m["events"]["P"] <= tau
            role = takeover if p_gone else min(p_back, takeover)
        if m["without"] == "block":
            role = max(role, max(p_back, q_back))
        if current is not None and current[1] <= tau:
            outages.append(current)
            current = None
        if role <= tau:
            continue
        current = [current[0] if current else tau, role]
    if current:
        outages.append(current)
    if not outages:
        return Fr(0)
    return max(b - a for a, b in outages)


def minutes(text):
    total = Fr(0)
    for n, u in re.findall(r"([0-9.]+)(h|m|s)", text):
        total += Fr(n) * {"h": 60, "m": 1, "s": Fr(1, 60)}[u]
    return total


def check(binary, m):
    body = text(m)
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as t:
        t.write(body)
    try:
        out = subprocess.run([binary, "verify", t.name], capture_output=True, text=True).stdout
    finally:
        os.unlink(t.name)
    errs = []
    want = loss(m)
    if want is not None:
        got = re.search(r"meetsRpo\(S, X\): \w+  \(loss (\S+?):", out)
        if not got or minutes(got.group(1)) != want:
            errs.append(f"loss {got and got.group(1)} vs {want}m")
    want = longest_outage(m)
    got = re.search(r"meetsRto\(S, X\): (\w+)[^\n]*", out)
    line = got.group(0) if got else ""
    span = re.search(r"down from (\S+), recovers (?:at|within|no earlier than) (\S+) ", line)
    at = re.search(r"recovers (?:at|within|no earlier than) (\S+) ", line)
    if want == INF:
        if "not decided" not in line:
            errs.append(f"rto {line!r} vs never")
    elif want == 0:
        if not re.search(r"recovers (?:at|within) 0s", line):
            errs.append(f"rto {line!r} vs 0")
    else:
        length = minutes(span.group(2)) - minutes(span.group(1)) if span else (minutes(at.group(1)) if at else None)
        if length != want:
            errs.append(f"rto {line!r} vs {want}m")
    return errs, body, out


def main():
    binary = sys.argv[1]
    cases = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    bad = 0
    for seed in range(cases):
        m = gen(random.Random(seed))
        errs, body, out = check(binary, m)
        if errs:
            bad += 1
            print(f"seed {seed}: " + "; ".join(errs))
    print(f"{cases - bad}/{cases} agree")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
