"""P49: models of a given number of permission sets, in four shapes (docs/sat-performance.md).

Run: python3 prototype/permissions/perf/gen.py N SHAPE [SEED] > model.infra

The same (N, SHAPE, SEED) always gives the same text. Components: N, about one per set, as in the
largest imported state (prototype/terraform/pgq.expected.infra: 23 sets, 26 components). Every model
ends with the same five `cannot` checks, so `verify` has work at every size.

Shapes:

- `chain`: the audit's chain (prototype/permissions/audit/perf/gen.py): set i reads one component and
  assumes set i+1; the last deletes C0000. Unconditional, so the formula folds to constants.
- `sparse`: an imported AWS account. Each set reads and writes a few named components; a fifth of the
  writes, assumes and deletes carry a source-network condition (`.from(Vpc)`, `.notFrom(Internet)`);
  a third of the sets assume one other set, whose `trusts` names it; a tenth `pass` a set; a few
  deny a delete. Component j runs as set j; half the components are compute (a write takes them
  over).
- `dense`: a CI/admin-heavy account. Each set trusts three to five others; a fifth of the sets
  hold patterns (`assume("S00*")`, `read("C0*")`); three in a hundred hold `grant` of some set;
  conditions on a third of the statements.
- `guarded`: an organization after P47/P53/P48. Four accounts under an organization; every set
  and component in one; one `Policy` with denies per ten sets; one `Guardrail` (an SCP-like deny
  over an account, some with an `allow` ceiling, some with `over`) per twenty sets; `revoke` of a
  policy or guardrail on a twentieth of the sets; one `anyone` set; a created set per
  twenty-five sets with its creator; a `grant` on an account on a fiftieth; conditions as `sparse`.
"""

import random
import sys

NETS = [("Internet", None), ("Corp", None), ("Vpc", "Corp"), ("Private", "Vpc")]
ACCOUNTS = [("Org", None), ("Prod", "Org"), ("Dev", "Org"), ("Shared", "Org")]


def name(prefix, i):
    return f"{prefix}{i:04}"


def gen(n, shape, seed):
    rng = random.Random(f"{shape}-{n}-{seed}")
    m = max(4, n)
    S = [name("S", i) for i in range(n)]
    C = [name("C", j) for j in range(m)]
    out = [f"// generated: gen.py {n} {shape} {seed}",
           'const R: Region = { label: "r" }', 'const Z: Zone = { label: "z", in: R }']
    for net, parent in NETS:
        part = f", partOf: {parent}" if parent else ""
        out.append(f'const {net}: Network = {{ label: "{net.lower()}"{part} }}')
    out.append('const Data: Role = { label: "data", needs: 1 }')
    guarded = shape == "guarded"
    accts = [a for a, _ in ACCOUNTS[1:]]
    if guarded:
        for a, parent in ACCOUNTS:
            part = f", partOf: {parent}" if parent else ""
            out.append(f'const {a}: Account = {{ label: "{a.lower()}"{part} }}')
    acct_of_set = {s: rng.choice(accts) for s in S} if guarded else {}
    acct_of_comp = {c: rng.choice(accts) for c in C} if guarded else {}

    def cond():
        r = rng.random()
        if shape == "chain" or r > (0.33 if shape == "dense" else 0.2):
            return ""
        return rng.choice([".from(Vpc)", ".notFrom(Internet)", ".from(Corp)"])

    allow = {s: [] for s in S}
    deny = {s: [] for s in S}
    trusts = {s: None for s in S}
    policies = {s: [] for s in S}
    anyone, created = set(), {}
    pols, guards = [], []

    if shape == "chain":
        for i, s in enumerate(S):
            allow[s] = [f"read({C[i % m]})"] + ([f"assume({S[i + 1]})"] if i + 1 < n else [f"delete({C[0]})"])
    else:
        for i, s in enumerate(S):
            allow[s].append(f"read({C[i % m]}, {C[(i * 7 + 3) % m]})")
            allow[s].append(f"write({C[(i * 5 + 1) % m]}){cond()}")
            if rng.random() < 0.08:
                allow[s].append(f"delete({rng.choice(C)}){cond()}")
            if rng.random() < 0.05:
                deny[s].append(f"delete({rng.choice(C)})")
        if shape in ("sparse", "guarded"):
            for i, s in enumerate(S):
                if rng.random() < 1 / 3:
                    t = rng.choice(S)
                    if t != s:
                        allow[s].append(f"assume({t}){cond()}")
                        trusts[t] = (trusts[t] or []) + [s]
                if rng.random() < 0.1:
                    allow[s].append(f"pass({rng.choice(S)})")
            for s in S:
                if trusts[s] is None and rng.random() < 0.6:
                    trusts[s] = []
        if shape == "dense":
            for s in S:
                trusts[s] = sorted(set(rng.sample(S, min(len(S), rng.randint(3, 5)))) - {s})
            for s in S:
                for t in S:
                    if s in (trusts[t] or []) and rng.random() < 0.5:
                        allow[s].append(f"assume({t}){cond()}")
                if rng.random() < 0.2:
                    g = name("S", rng.randrange(max(1, n // 10)))[:4]
                    allow[s].append(f'assume("{g}*"){cond()}')
                    allow[s].append(f'read("{name("C", rng.randrange(m))[:3]}*")')
                if rng.random() < 0.03:
                    allow[s].append(f"grant({rng.choice(S)})")
                if rng.random() < 0.1:
                    deny[s].append(f"assume({rng.choice(S)}){cond()}")
        if guarded:
            for p in range(max(1, n // 10)):
                pn = name("Pol", p)
                owner = rng.choice(S)
                body = [f"delete({rng.choice(C)})", f"write({rng.choice(C)}){cond()}"]
                pols.append((pn, owner, body))
                policies[owner].append(pn)
            for g in range(max(1, n // 20)):
                gn = name("Gr", g)
                acct = rng.choice(accts)
                ceiling = rng.random() < 0.3
                over = rng.random() < 0.3
                guards.append((gn, acct, ceiling, over, [f"delete({rng.choice(C)}, {rng.choice(C)})"]))
            for i, s in enumerate(S):
                if rng.random() < 0.05 and (pols or guards):
                    x = rng.choice([p for p, _, _ in pols] + [g for g, *_ in guards])
                    allow[s].append(f"revoke({x}){cond()}")
                if rng.random() < 0.02:
                    allow[s].append(f"grant({acct_of_set[s]})")
            anyone.add(S[-1])
            allow[S[-1]] = [f"read({C[-1]})"]
            for k in range(max(1, n // 25)):
                c = S[-2 - k]
                creator = rng.choice([x for x in S[: n // 2] if x != c])
                created[c] = creator
                allow[creator].append(f"grant({c})")
                trusts[c] = [creator]
    for pn, owner, body in pols:
        out.append(f'const {pn}: Policy = {{ label: "{pn.lower()}", allow: [], deny: [{", ".join(body)}], '
                   f"account: {acct_of_set[owner]} }}")
    for gn, acct, ceiling, over, body in guards:
        fields = [f'label: "{gn.lower()}"', f"deny: [{', '.join(body)}]"]
        if ceiling:
            fields.append('allow: [read("*"), write("*"), assume("*"), pass("*"), revoke("*")]')
        fields.append(f"bounds: [{acct}]")
        if over:
            fields.append(f"over: [{acct}]")
        fields.append(f"account: {acct}")
        out.append(f"const {gn}: Guardrail = {{ {', '.join(fields)} }}")
    for s in S:
        fields = [f'label: "{s.lower()}"']
        if allow[s]:
            fields.append(f"allow: [{', '.join(allow[s])}]")
        if deny[s]:
            fields.append(f"deny: [{', '.join(deny[s])}]")
        if trusts[s] is not None:
            fields.append(f"trusts: [{', '.join(sorted(set(trusts[s])))}]")
        if guarded:
            fields.append(f"account: {acct_of_set[s]}")
        if policies[s]:
            fields.append(f"policies: [{', '.join(policies[s])}]")
        if s in anyone:
            fields.append("anyone: true")
        if s in created:
            fields.append(f"createdBy: [{created[s]}]")
        out.append(f"const {s}: PermissionSet = {{ {', '.join(fields)} }}")
    for j, c in enumerate(C):
        runs = f", runsAs: [{S[j % n]}]"
        typ = rng.choice(["vm", "function", "rdbms", "s3"]) if shape != "chain" else "vm"
        acct = f", account: {acct_of_comp[c]}" if guarded else ""
        out.append(f'const {c}: Component = {{ label: "{c.lower()}", type: "{typ}", in: Z, '
                   f"fulfils: [Data]{runs}{acct} }}")
    last = S[n // 2]
    out += [f'cannot({S[0]}, "delete", {C[0]})',
            f'cannot({S[1 % n]}, "hold", {S[-1 if shape != "guarded" else 0]})',
            f'cannot({C[0]}, "write", "C00*")',
            f'cannot({last}, "any", {C[1 % m]}).from(Internet)',
            f'cannot({S[2 % n]}, "hold", "S*")']
    return "\n".join(out) + "\n"


def main():
    n = int(sys.argv[1])
    shape = sys.argv[2]
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    if shape not in ("chain", "sparse", "dense", "guarded"):
        sys.exit(f"unknown shape {shape}")
    sys.stdout.write(gen(n, shape, seed))


if __name__ == "__main__":
    main()
