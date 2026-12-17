#!/usr/bin/env python3
"""Independent check of docs/failback.md: the exact switchover rate of a role whose serving
members can move, from the Markov chain over (which events are up, which members hold the
role's slots), against `infracle avail`.

The model: a role `Db` of `n` members that needs `k` of them. With `k: 1` it is a failover role
(member 0 is `primary`); with `k` above 1 members 0 to k-1 are `primary` and the rest are spares
(docs/transitions.md, E2). Each member fails on its own (mtbf, mttr), some are placed in a zone
`Z` that also fails. The service needs `Db` and, when `shared`, a component `X` in `Z` too: a
failure of `Z` then stops the service outright, and moves the role off the members in `Z`
without a costed switchover. Every event fails and is repaired independently.

The role has `k` slots, each held by a member. A slot held by a member that is down is open.

No failback: an open slot is taken by a member that is up and holds no slot, chosen with equal
chance, as soon as there is one. Members that come back keep the slots they still hold. With
failback: an up primary always holds a slot, taking it from a spare when none is open (the spare,
chosen with equal chance, gives it up); a spare keeps its slot otherwise.

A change of who holds the slots costs a switchover when the role was serving before (every slot
held by an up member), serves after, and `X` is up. A change while the role is short of members
costs nothing: the structure counts that outage.

The first-order formula is exact only as mttr/mtbf goes to 0, so the check allows a relative
error of a few times the largest mttr/mtbf. Run from the repository root:
    python3 prototype/failback/ctmc.py target/release/infracle
"""
import itertools, math, os, random, re, subprocess, sys, tempfile


def settle(slots, ups, k, failback):
    """Who holds the slots once open slots are filled: [(slots', chance)]."""
    slots = frozenset(slots)
    if failback:
        primaries = frozenset(range(k))
        up_primaries = primaries & ups
        # An up primary holds a slot; the spares that serve keep theirs as room allows.
        held = up_primaries | (slots & ups)
        if len(held) > k:
            spares = sorted((slots & ups) - primaries)
            keep = k - len(up_primaries)
            out = []
            for kept in itertools.combinations(spares, keep):
                out += fill(up_primaries | frozenset(kept), slots, ups, k)
            return [(s, p / math.comb(len(spares), keep)) for s, p in out]
        return fill(held, slots, ups, k)
    return fill(slots & ups, slots, ups, k)


def fill(held, slots, ups, k):
    """`held` are up and hold slots; the other slots are open. Up members without a slot fill
    them with equal chance; slots still open stay with down members that held them."""
    free = sorted(ups - held)
    open_ = k - len(held)
    take = min(open_, len(free))
    waiting = sorted(slots - held - ups)
    out = []
    for got in itertools.combinations(free, take):
        rest = open_ - take
        # A slot nobody up can take stays with a member that held it, down.
        for hold in itertools.combinations(waiting, rest) if len(waiting) >= rest else [()]:
            out.append((held | frozenset(got) | frozenset(hold), 1.0))
    total = len(out)
    return [(s, p / total) for s, p in out]


def exact_rate(events, members, k, x, failback):
    """events: [(mtbf, mttr)]; members: [set of event indices it needs]; x: set or None."""
    n, m = len(events), len(members)
    upm = lambda up: frozenset(i for i in range(m) if all(up[e] for e in members[i]))
    x_up = lambda up: x is None or all(up[e] for e in x)
    start = tuple([1] * n), frozenset(range(k))
    idx, order, todo = {start: 0}, [start], [start]
    edges = []
    while todo:
        up, slots = todo.pop()
        i = idx[(up, slots)]
        serving = slots <= upm(up)
        for e in range(n):
            r = 1 / events[e][0] if up[e] else 1 / events[e][1]
            nu = tuple((1 - u) if j == e else u for j, u in enumerate(up))
            ups = upm(nu)
            for after, chance in settle(slots, ups, k, failback):
                costed = serving and after != slots and after <= ups and x_up(nu)
                if (nu, after) not in idx:
                    idx[(nu, after)] = len(order)
                    order.append((nu, after))
                    todo.append((nu, after))
                edges.append((i, idx[(nu, after)], r * chance, costed))
    N = len(order)
    Q = [[0.0] * N for _ in range(N)]
    cost = [0.0] * N
    for i, j, r, costed in edges:
        if i != j:
            Q[i][j] += r
        if costed:
            cost[i] += r
    for i in range(N):
        Q[i][i] = -sum(Q[i][j] for j in range(N) if j != i)
    A = [[Q[j][i] for j in range(N)] for i in range(N)]
    A[-1] = [1.0] * N
    pi = solve(A, [0.0] * (N - 1) + [1.0])
    return sum(p * c for p, c in zip(pi, cost)) * 8760


def solve(A, b):
    n = len(b)
    M = [row[:] + [b[i]] for i, row in enumerate(A)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(M[r][c]))
        M[c], M[p] = M[p], M[c]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c] / M[c][c]
                M[r] = [x - f * y for x, y in zip(M[r], M[c])]
    return [M[i][n] / M[i][i] for i in range(n)]


def case(rng, m, k, shared):
    """Draws a role of `m` members needing `k`, some in zone Z: (events, members, x, lines)."""
    zone = (rng.choice([2000, 8760]), rng.choice([1, 4]))
    events = [zone]
    members, lines = [], [f'const Z: Zone = {{ label: "z", mtbf: {zone[0]}h, mttr: {zone[1]}h }}']
    in_zone = [True] + [rng.random() < 0.4 for _ in range(m - 1)]
    for i in range(m):
        mtbf, mttr = rng.choice([100, 300, 1000, 3000]), rng.choice([0.5, 1, 2])
        events.append((mtbf, mttr))
        own = len(events) - 1
        members.append({own, 0} if in_zone[i] else {own})
        place = "in: Z" if in_zone[i] else 'scope: "global"'
        role = "primary(Db)" if i < k else "Db"
        lines.append(f'const M{i}: Component = {{ label: "m{i}", mtbf: {mtbf}h, mttr: {mttr}h, {place}, fulfils: {role} }}')
    x = None
    needs = "[Db]"
    if shared:
        events.append((rng.choice([1000, 4000]), 1))
        x = {len(events) - 1, 0}
        lines.append('const Xr: Role = { label: "x", needs: 1 }')
        lines.append(f'const X: Component = {{ label: "x", mtbf: {events[-1][0]}h, mttr: 1h, in: Z, fulfils: Xr }}')
        needs = "[Db, Xr]"
    lines.append(f'const S: Service = {{ label: "s", slo: 99.0, requires: {needs} }}')
    return events, members, x, lines


def cli_rate(binary, lines, k, failback):
    mode = ', mode: "failover"' if k == 1 else ""
    role = 'const Db: Role = { label: "db", needs: %d%s, switchover: 60s%s }' % (
        k, mode, ", failback: 60s" if failback else "")
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write("\n".join(lines + [role]) + "\n")
    out = subprocess.run([binary, "avail", f.name], capture_output=True, text=True).stdout
    os.unlink(f.name)
    found = re.search(r"switchover ([\d.]+)/y", out)
    if not found:
        raise SystemExit(out)
    return float(found.group(1))


def main():
    binary = sys.argv[1]
    shapes = [(int(a), int(b)) for a, b in (s.split("/") for s in sys.argv[2:])] or [
        (2, 1), (2, 1), (3, 1), (3, 2), (4, 2), (4, 3)]
    rng = random.Random(7)
    worst, cases, bad = 0.0, 0, 0
    for m, k in shapes:
        for shared in (False, True):
            for _ in range(8):
                events, members, x, lines = case(rng, m, k, shared)
                for failback in (False, True):
                    want = exact_rate(events, members, k, x, failback)
                    got = cli_rate(binary, lines, k, failback)
                    tol = 4 * max(r / u for u, r in events) * want + 0.01
                    worst = max(worst, abs(want - got) / want if want else 0)
                    cases += 1
                    if abs(want - got) > tol:
                        bad += 1
                        print(f"MISMATCH n={m} k={k} shared={shared} failback={failback}: exact {want:.3f}/y, infracle {got:.2f}/y")
    print(f"{cases} cases, {bad} mismatches, largest relative difference {worst:.4f}")


main()
