#!/usr/bin/env python3
"""Independent check of docs/failback.md: the exact switchover rate of a role with one serving
member, from the Markov chain over (which members are up, which one serves), against `infracle
avail`. Members fail and are repaired independently (mtbf, mttr); the service needs the role.

No failback: when the serving member fails and another is up, one of the up members, chosen
with equal chance, takes over (a switchover). When none is up the role is down; the first member
repaired serves (not a switchover). With failback: as above, and when the primary (member 0) is
repaired while another serves, it takes over again (a second switchover).

The first-order formula is exact only as mttr/mtbf goes to 0, so the check allows a relative
error of a few times the largest mttr/mtbf. Run from the repository root:
    python3 prototype/failback/ctmc.py target/release/infracle
"""
import itertools, random, re, subprocess, sys, tempfile, os

def exact_rate(mtbf, mttr, failback):
    n = len(mtbf)
    states = [(up, a) for up in itertools.product([0, 1], repeat=n) for a in [None] + list(range(n))
              if (a is None) == (not any(up)) and (a is None or up[a])]
    index = {s: i for i, s in enumerate(states)}
    N = len(states)
    Q = [[0.0] * N for _ in range(N)]
    switch = [[0.0] * N for _ in range(N)]
    for (up, a) in states:
        i = index[(up, a)]
        for m in range(n):
            if up[m]:
                nu = tuple(0 if k == m else u for k, u in enumerate(up))
                if a == m:
                    others = [k for k in range(n) if nu[k]]
                    if others:
                        for k in others:
                            j = index[(nu, k)]; Q[i][j] += 1 / mtbf[m] / len(others); switch[i][j] += 1 / mtbf[m] / len(others)
                    else:
                        Q[i][index[(nu, None)]] += 1 / mtbf[m]
                else:
                    Q[i][index[(nu, a)]] += 1 / mtbf[m]
            else:
                nu = tuple(1 if k == m else u for k, u in enumerate(up))
                if a is None:
                    Q[i][index[(nu, m)]] += 1 / mttr[m]
                elif failback and m == 0:
                    j = index[(nu, 0)]; Q[i][j] += 1 / mttr[m]; switch[i][j] += 1 / mttr[m]
                else:
                    Q[i][index[(nu, a)]] += 1 / mttr[m]
    for i in range(N):
        Q[i][i] = -sum(Q[i][j] for j in range(N) if j != i)
    # pi Q = 0 with sum(pi) = 1: the transposed system, its last equation replaced by the sum.
    A = [[Q[j][i] for j in range(N)] for i in range(N)]
    A[-1] = [1.0] * N
    b = [0.0] * (N - 1) + [1.0]
    pi = solve(A, b)
    return sum(pi[i] * sum(switch[i]) for i in range(N)) * 8760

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

def cli_rate(binary, mtbf, mttr, failback):
    names = [f"M{i}" for i in range(len(mtbf))]
    lines = ['const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s%s }'
             % (", failback: 60s" if failback else "")]
    for i, n in enumerate(names):
        role = "primary(Db)" if i == 0 else "Db"
        lines.append(f'const {n}: Component = {{ label: "{n}", mtbf: {mtbf[i]}h, mttr: {mttr[i]}h, scope: "global", fulfils: {role} }}')
    lines.append('const S: Service = { label: "s", slo: 99.0, requires: [Db] }')
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write("\n".join(lines) + "\n")
    out = subprocess.run([binary, "avail", f.name], capture_output=True, text=True).stdout
    os.unlink(f.name)
    m = re.search(r"switchover ([\d.]+)/y", out)
    return float(m.group(1))

def main():
    binary = sys.argv[1]
    rng = random.Random(7)
    worst = 0.0
    cases = 0
    for n in (2, 2, 2, 3, 3):
        for _ in range(8):
            mtbf = [rng.choice([100, 300, 1000, 3000, 10000]) for _ in range(n)]
            mttr = [rng.choice([0.5, 1, 2]) for _ in range(n)]
            for failback in (False, True):
                want, got = exact_rate(mtbf, mttr, failback), cli_rate(binary, mtbf, mttr, failback)
                tol = 4 * max(r / u for r, u in zip(mttr, mtbf)) * want + 0.01
                ok = abs(want - got) <= tol
                worst = max(worst, abs(want - got) / want if want else 0)
                cases += 1
                if not ok:
                    print(f"MISMATCH n={n} mtbf={mtbf} mttr={mttr} failback={failback}: exact {want:.3f}/y, infracle {got:.2f}/y")
    print(f"{cases} cases, largest relative difference {worst:.4f}")

main()
