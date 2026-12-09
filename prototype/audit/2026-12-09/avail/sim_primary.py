#!/usr/bin/env python3
"""CTMC simulation of a 2-member failover role. Counts real switchovers: the ACTIVE member fails
while the other is up (no failback), or failover + failback (failback policy). Compare with
infracle's count: failures of the declared primary while the standby is up."""
import random, sys
def sim(mtbf_p, mttr_p, mtbf_q, mttr_q, failback, hours=5_000_000, seed=1):
    r = random.Random(seed)
    up = {"P": True, "Q": True}; rate = {"P": (1/mtbf_p, 1/mttr_p), "Q": (1/mtbf_q, 1/mttr_q)}
    active = "P"; t = 0.0; sw = 0; tool = 0
    while t < hours:
        rp = rate["P"][0] if up["P"] else rate["P"][1]
        rq = rate["Q"][0] if up["Q"] else rate["Q"][1]
        t += r.expovariate(rp + rq)
        m = "P" if r.random() < rp / (rp + rq) else "Q"
        other = "Q" if m == "P" else "P"
        if up[m]:               # m fails
            up[m] = False
            if m == "P" and up["Q"]: tool += 1
            if active == m and up[other]: sw += 1; active = other
            elif active == m: active = None
        else:                   # m repaired
            up[m] = True
            if active is None: active = m           # recovery from a full outage, not a switchover
            elif failback and m == "P" and active == "Q": sw += 1; active = "P"
    y = hours / 8760
    return sw / y, tool / y
for name, a in [("solid primary, flaky standby", (10000, 1, 100, 1)), ("flaky primary, solid standby", (100, 1, 10000, 1)), ("symmetric", (1000, 1, 1000, 1))]:
    for fb in (False, True):
        s, t = sim(*a, fb)
        print(f"{name:32s} failback={fb!s:5s} real switchovers/y={s:8.2f}  primary-only count/y={t:8.2f}")
