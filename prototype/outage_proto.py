#!/usr/bin/env python3
"""Throwaway check of the switchover count of docs/outage.md (plan F, FO). Not the product.

A switchover is a step of the state chain in which one event fails, the primary of a failover
role goes from up to down, and the service stays up. Each event is an independent two-state
chain: up to down at 1 / mtbf, down to up at 1 / mttr. On random small models this prints, per
model, three figures of the switchovers per hour:

- steps: infracle_proto's enumeration of the steps over every state of the service's events.
- closed: the closed form sum_e w_e * (P[prim(e up) and svc(e down)] - P[prim(e down) and
  svc(e down)]), with w_e = q_e / mtbf_e = 1 / (mtbf_e + mttr_e).
- old: the first-order count before FO, sum of 1 / mtbf_e over the events that stop the
  primary alone.

and checks steps == closed as rationals. With --simulate it also runs an event-driven simulation
of the chain on the reproduction of docs/formal.md, on a model whose primary stops only on two
failures, and on a few random models, and compares the
counted structure stops and switchovers per hour with the enumeration.

usage: python3 -I -B prototype/outage_proto.py [--models N] [--simulate]
"""
import itertools
import os
import random
import sys
from fractions import Fraction

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import infracle_proto as ip  # noqa: E402

MTBFS = ["100h", "720h", "2000h", "8760h", "43800h"]
MTTRS = ["0s", "5m", "45m", "1h", "4h", "30h"]
SWITCHOVERS = ["30s", "1m", "7m"]

REPRO = """
const Reg: Region = { label: "r", mtbf: 1000000h, mttr: 1h }
const Z: Zone = { label: "z", in: Reg, mtbf: 1000000h, mttr: 1h }
const P: Component = { label: "p", type: "vm", mtbf: 100h, mttr: 100h, in: Z, fulfils: [primary(Db)] }
const S: Component = { label: "s", type: "vm", mtbf: 100h, mttr: 100h, in: Z, fulfils: [Db] }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 1m }
const Svc: Service = { label: "svc", requires: [Db] }
"""

# The primary needs one of A and B: neither stops it alone, so the old count misses the
# switchovers that A or B cause while the other is down.
COMBINATION = """
const Z: Zone = { label: "z", mtbf: 1000000h, mttr: 1h }
const A: Component = { label: "a", type: "vm", mtbf: 100h, mttr: 100h, in: Z, fulfils: [X] }
const B: Component = { label: "b", type: "vm", mtbf: 100h, mttr: 100h, in: Z, fulfils: [X] }
const X: Role = { label: "x", needs: 1 }
const P: Component = { label: "p", type: "vm", mtbf: 8760h, mttr: 1h, in: Z, requires: [X], fulfils: [primary(Db)] }
const S: Component = { label: "s", type: "vm", mtbf: 8760h, mttr: 1h, in: Z, fulfils: [Db] }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 1m }
const Svc: Service = { label: "svc", requires: [Db] }
"""


def random_model(rng):
    """Zones in an optional region, components in them, failover or k-of-n roles, `requires`
    (some soft) to lower roles, and a service over one or more roles."""
    def fig():
        return f"mtbf: {rng.choice(MTBFS)}, mttr: {rng.choice(MTTRS)}"
    zones, comps, roles = rng.randint(2, 3), rng.randint(4, 6), rng.randint(2, 3)
    text = ""
    region = rng.random() < 0.5
    if region:
        text += f'const Reg: Region = {{ label: "r", {fig()} }}\n'
    for z in range(zones):
        text += f'const Z{z}: Zone = {{ label: "z", {fig()}{", in: Reg" if region else ""} }}\n'
    specs = []
    lowest = [roles] * comps
    for r in range(roles):
        members = rng.sample(range(comps), rng.randint(2, min(4, comps)))
        failover = rng.random() < 0.55
        needs = 1 if failover else rng.randint(1, len(members))
        for c in members:
            lowest[c] = min(lowest[c], r)
        req = (rng.randint(0, r - 1), rng.random() < 0.25) if r > 0 and rng.random() < 0.35 else None
        specs.append((failover and rng.choice(SWITCHOVERS), needs, members, req))

    def dep(d):
        return f"soft(R{d[0]})" if d[1] else f"R{d[0]}"
    for c in range(comps):
        fulfils = [("primary(R%d)" if sw and members[0] == c else "R%d") % r
                   for r, (sw, _, members, _) in enumerate(specs) if c in members]
        line = f'const C{c}: Component = {{ label: "c", type: "vm", {fig()}, in: Z{rng.randrange(zones)}'
        if fulfils:
            line += f", fulfils: [{', '.join(fulfils)}]"
        if lowest[c] > 0 and rng.random() < 0.35:
            line += f", requires: [{dep((rng.randint(0, lowest[c] - 1), rng.random() < 0.25))}]"
        text += line + " }\n"
    for r, (sw, needs, _, req) in enumerate(specs):
        line = (f'const R{r}: Role = {{ label: "r", needs: 1, mode: "failover", switchover: {sw}'
                if sw else f'const R{r}: Role = {{ label: "r", needs: {needs}')
        if req:
            line += f", requires: [{dep(req)}]"
        text += line + " }\n"
    served = [f"R{r}" for r in range(roles) if r == 0 or rng.random() < 0.5]
    text += f'const Svc: Service = {{ label: "s", requires: [{", ".join(served)}] }}\n'
    return text


def model_of(text):
    return ip.Model(*ip.parse(text))


def q(m, b):
    f, r = ip.hours(m.d[b]["mtbf"]), ip.hours(m.d[b]["mttr"])
    return f / (f + r)


def prob(m, sup, ps, holds):
    """P[holds(failed)] over every state of sup."""
    total = Fraction(0)
    for bits in itertools.product((True, False), repeat=len(sup)):
        failed = {b for b, ok in zip(sup, bits) if not ok}
        if holds(failed):
            pr = Fraction(1)
            for b, ok in zip(sup, bits):
                pr *= ps[b] if ok else 1 - ps[b]
            total += pr
    return total


def failover_roles(m, svc):
    return [r for r in sorted(m.roles_in(svc)) if m.d[r].get("mode") == "failover"]


def closed_form(m, svc):
    """sum over roles and events of w_e * (P[prim(e up) and svc(e down)] - P[prim(e down) and
    svc(e down)]), each P over the other events."""
    sup = sorted(m.support(svc))
    ps = {b: q(m, b) for b in sup}
    total = Fraction(0)
    for r in failover_roles(m, svc):
        prim = m.primary[r]
        for e in sorted(m.support(prim)):
            others = [b for b in sup if b != e]
            hi = prob(m, others, ps, lambda f: m.up(prim, f) and m.up(svc, f | {e}))
            lo = prob(m, others, ps, lambda f: m.up(prim, f | {e}) and m.up(svc, f | {e}))
            total += (hi - lo) * ps[e] * m.rate(e)
    return total


def old_count(m, svc):
    total = Fraction(0)
    for r in failover_roles(m, svc):
        prim = m.primary[r]
        for e in sorted(m.support(prim)):
            if not m.up(prim, {e}) and m.up(svc, {e}):
                total += m.rate(e)
    return total


def steps(m, svc):
    sup = sorted(m.support(svc))
    rows, _ = m.failover_rows(svc, {b: q(m, b) for b in sup})
    return sum((f for _, _, _, f in rows), Fraction(0))


def simulate(m, svc, hours, seed):
    """Event-driven run of the chain for `hours`: stops of the service and switchovers per hour."""
    rng = random.Random(seed)
    sup = sorted(m.support(svc))
    roles = [(r, m.primary[r]) for r in failover_roles(m, svc)]
    failed = {b for b in sup if rng.random() > q(m, b)}
    t, stops, switches = 0.0, 0, 0
    while True:
        rates = []
        for b in sup:
            v = m.d[b]
            mean = ip.hours(v["mttr"] if b in failed else v["mtbf"])
            rates.append(float("inf") if mean == 0 else 1 / float(mean))
        if any(x == float("inf") for x in rates):
            b = sup[rates.index(float("inf"))]
            failed.discard(b)
            continue
        total = sum(rates)
        t += rng.expovariate(total)
        if t > hours:
            break
        b = rng.choices(sup, weights=rates)[0]
        after = failed ^ {b}
        if b not in failed:
            if m.up(svc, failed) and not m.up(svc, after):
                stops += 1
            if m.up(svc, after):
                switches += sum(1 for _, p in roles if m.up(p, failed) and not m.up(p, after))
        failed = after
    return stops / hours, switches / hours


def main():
    count = int(sys.argv[sys.argv.index("--models") + 1]) if "--models" in sys.argv else 200
    rng = random.Random(7)
    agree = with_switchover = differs = above = 0
    for i in range(count):
        text = random_model(rng)
        m = model_of(text)
        a, b = steps(m, "Svc"), closed_form(m, "Svc")
        if a != b:
            print(f"model {i}: steps {a} != closed {b}\n{text}")
            sys.exit(1)
        agree += 1
        old = old_count(m, "Svc")
        with_switchover += a != 0
        differs += a != old
        above += a > old
    print(f"random models: {agree} with steps == closed as rationals; "
          f"{with_switchover} with switchovers; old count differs in {differs}, "
          f"is below the new count in {above}")
    m = model_of(REPRO)
    per_year = steps(m, "Svc") * ip.HOURS_PER_YEAR
    print(f"reproduction: switchovers {float(per_year):.2f}/y (old {float(old_count(m, 'Svc') * ip.HOURS_PER_YEAR):.2f}/y), "
          f"structure {float(ip.transition_frequency(m, 'Svc', {b: q(m, b) for b in m.support('Svc')}) * ip.HOURS_PER_YEAR):.2f}/y")
    if "--simulate" in sys.argv:
        cases = [("reproduction", REPRO, 2_000_000), ("combination", COMBINATION, 2_000_000)]
        srng = random.Random(11)
        while len(cases) < 5:
            text = random_model(srng)
            mm = model_of(text)
            if steps(mm, "Svc") * 8760 > 2:
                cases.append((f"random {len(cases)}", text, 2_000_000))
        for name, text, hours in cases:
            mm = model_of(text)
            sup = sorted(mm.support("Svc"))
            ps = {b: q(mm, b) for b in sup}
            want_stop = ip.transition_frequency(mm, "Svc", ps) * 8760
            want_sw = steps(mm, "Svc") * 8760
            old = old_count(mm, "Svc") * 8760
            got_stop, got_sw = simulate(mm, "Svc", hours, 3)
            print(f"{name}: simulated {got_stop * 8760:.2f} stops/y, {got_sw * 8760:.2f} switchovers/y; "
                  f"exact {float(want_stop):.2f}, {float(want_sw):.2f}; old switchover {float(old):.2f}")


if __name__ == "__main__":
    main()
