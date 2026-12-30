"""What `soft(X, g)` leaves out when outages within the grace overlap (docs/delayed.md, Approximations).

X is n parts in series, each failing every M hours and repaired in r <= g. The tool counts no outage of the dependant. In
truth an outage of X runs on while failures overlap, and the dependant is down after g of it. Prints minutes a year: the
formula n(n-1)(r/M)^2/2, for r = g, beside a simulation of the outages of X one by one.

Run: python3 prototype/delayed/overlap.py   (a few seconds)
"""
import random

YEAR = 365 * 24 * 60


def left_out(n, mtbf, repair, g, outages, rng):
    """The share of time that the dependant is down, all in minutes."""
    over = down = 0.0
    for _ in range(outages):
        t, ends = 0.0, [repair]
        while ends:
            up = n - len(ends)
            fails = t + rng.expovariate(up / mtbf) if up else float("inf")
            back = min(ends)
            if fails < back:
                t = fails
                ends.append(t + repair)
            else:
                t = back
                ends.remove(back)
        down += t
        over += max(0.0, t - g)
    return over / (outages * mtbf / n + down)


print("parts  MTBF  repair  grace | formula | simulated   (minutes a year)")
for n, m, r, g in [(2, 720, 60, 60), (5, 720, 60, 60), (10, 720, 60, 60), (10, 8760, 60, 60), (5, 2000, 240, 240), (20, 720, 30, 60)]:
    formula = f"{n * (n - 1) * (r / 60 / m) ** 2 / 2 * YEAR:7.2f}" if r == g else "      -"
    got = left_out(n, m * 60, r, g, 300000, random.Random(7)) * YEAR
    print(f"{n:5} {m:5}h {r:5}m {g:5}m | {formula} | {got:7.2f}")
