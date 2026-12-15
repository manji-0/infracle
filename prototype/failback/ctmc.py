#!/usr/bin/env python3
"""Independent check of docs/failback.md: the exact switchover rate of a role with one serving
member, from the Markov chain over (which events are up, which member serves), against
`infracle avail`.

The model: a role `Db` of 2 or 3 members, each failing on its own (mtbf, mttr), some placed in a
zone `Z` that also fails. The service needs `Db` and, when `shared`, a component `X` in `Z` too:
a failure of `Z` then stops the service outright, and moves the role off the members in `Z`
without a costed switchover. Every event fails and is repaired independently.

No failback: when the serving member stops and another is up, one of the others, chosen with
equal chance, takes over: a switchover, costed when the service stays up otherwise (X up). When
none is up the role is down, and the member that served last serves again once back (not a
switchover). With failback: as above, and when the primary (member 0) comes back while another
serves, it takes over again (a second switchover, costed when the service is up then); after a
stop of the whole role the primary serves.

The first-order formula is exact only as mttr/mtbf goes to 0, so the check allows a relative
error of a few times the largest mttr/mtbf. Run from the repository root:
    python3 prototype/failback/ctmc.py target/release/infracle
"""
import itertools, random, re, subprocess, sys, tempfile, os

def exact_rate(events, members, x, failback):
    """events: [(mtbf, mttr)]; members: [set of event indices it needs]; x: set or None.

    A state is which events are up and which member serves, or served last when none is up:
    after a stop of the whole role that member serves again, or the primary with failback.
    """
    n,k=len(events),len(members)
    upm=lambda up:[m for m in range(k) if all(up[e] for e in members[m])]
    rest=lambda up: x is None or all(up[e] for e in x)
    states=[(up,a) for up in itertools.product([0,1],repeat=n) for a in range(k)
            if (a in upm(up)) or not upm(up)]
    idx={s:i for i,s in enumerate(states)}; N=len(states)
    Q=[[0.0]*N for _ in range(N)]; cost=[0.0]*N
    for (up,a) in states:
        i=idx[(up,a)]
        for e in range(n):
            r=1/events[e][0] if up[e] else 1/events[e][1]
            nu=tuple((1-u) if j==e else u for j,u in enumerate(up)); ups=upm(nu)
            serving=a in upm(up)
            if not ups:
                Q[i][idx[(nu,a)]]+=r; continue
            if a in ups:
                if failback and a!=0 and 0 in ups:
                    Q[i][idx[(nu,0)]]+=r
                    if serving and rest(nu): cost[i]+=r
                    # from full stop, primary resumes uncosted
                else: Q[i][idx[(nu,a)]]+=r
            else:
                if failback and 0 in ups:
                    Q[i][idx[(nu,0)]]+=r
                else:
                    for b in ups: Q[i][idx[(nu,b)]]+=r/len(ups)
                if serving and rest(nu): cost[i]+=r
    for i in range(N): Q[i][i]=-sum(Q[i][j] for j in range(N) if j!=i)
    A=[[Q[j][i] for j in range(N)] for i in range(N)]; A[-1]=[1.0]*N
    pi=solve(A,[0.0]*(N-1)+[1.0])
    return sum(p*c for p,c in zip(pi,cost))*8760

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

def case(rng, k, shared):
    """Draws a role of `k` members, some in zone Z, and returns (events, members, x, text)."""
    zone = (rng.choice([2000, 8760]), rng.choice([1, 4]))
    events = [zone]
    members, lines = [], [f'const Z: Zone = {{ label: "z", mtbf: {zone[0]}h, mttr: {zone[1]}h }}']
    in_zone = [True] + [rng.random() < 0.4 for _ in range(k - 1)]
    for m in range(k):
        mtbf, mttr = rng.choice([100, 300, 1000, 3000]), rng.choice([0.5, 1, 2])
        events.append((mtbf, mttr))
        own = len(events) - 1
        members.append({own, 0} if in_zone[m] else {own})
        place = "in: Z" if in_zone[m] else 'scope: "global"'
        role = "primary(Db)" if m == 0 else "Db"
        lines.append(f'const M{m}: Component = {{ label: "m{m}", mtbf: {mtbf}h, mttr: {mttr}h, {place}, fulfils: {role} }}')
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

def cli_rate(binary, lines, failback):
    role = 'const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s%s }' % (
        ", failback: 60s" if failback else "")
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write("\n".join(lines + [role]) + "\n")
    out = subprocess.run([binary, "avail", f.name], capture_output=True, text=True).stdout
    os.unlink(f.name)
    m = re.search(r"switchover ([\d.]+)/y", out)
    if not m:
        raise SystemExit(out)
    return float(m.group(1))

def main():
    binary = sys.argv[1]
    rng = random.Random(7)
    worst, cases, bad = 0.0, 0, 0
    for k in (2, 2, 3):
        for shared in (False, True):
            for _ in range(8):
                events, members, x, lines = case(rng, k, shared)
                for failback in (False, True):
                    want = exact_rate(events, members, x, failback)
                    got = cli_rate(binary, lines, failback)
                    tol = 4 * max(r / u for u, r in events) * want + 0.01
                    worst = max(worst, abs(want - got) / want if want else 0)
                    cases += 1
                    if abs(want - got) > tol:
                        bad += 1
                        print(f"MISMATCH k={k} shared={shared} failback={failback}: exact {want:.3f}/y, infracle {got:.2f}/y")
    print(f"{cases} cases, {bad} mismatches, largest relative difference {worst:.4f}")

main()
