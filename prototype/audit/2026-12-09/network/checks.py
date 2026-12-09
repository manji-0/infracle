#!/usr/bin/env python3
"""Extra checks. usage: checks.py dense|avail|diagram|verify|shuffle N
dense   : compromise sets on guarded VPC-shaped models vs the oracle in fuzz.py
avail   : flow availability, survives and tolerates vs brute force over event states
diagram : network-view SPOF comment and highlights vs size-1 cuts of the oracle
verify  : `verify` and `compromise --max-set 1` verdict lines equal `compromise`
shuffle : oracle-free; declaration order, hop order and attaches order do not change
          paths, cuts or compromise sets
"""
import fuzz, random, subprocess, re, os, sys, itertools, collections
from fractions import Fraction

def flow_model(seed):
    rng = random.Random(seed); m = fuzz.M()
    names = fuzz.gen_net(rng, m, rng.randint(3, 7), rng.randint(1, 4), rng.randint(0, 3))
    m.comps["E0"] = dict(attaches=rng.sample(names, rng.choice([1, 1, 2])), type="vm")
    m.comps["E1"] = dict(attaches=rng.sample(names, rng.choice([1, 1, 2])), type="vm")
    a = rng.choice(["E0", "E0", rng.choice(names)]); b = rng.choice(["E1", "E1", rng.choice(names)])
    m.flows = [("F", a, b)]
    return rng, m, a, b

def cli(*args):
    return subprocess.run([fuzz.BIN, *args], capture_output=True, text=True)

def dense(n):
    st = collections.Counter(); bad = 0
    for seed in range(n):
        r = fuzz.fuzz_dense(seed, st)
        if r: bad += 1; print(r)
    print("dense", n, "diffs", bad, "set sizes", dict(st))

def avail(n):
    bad = cnt = 0; p9 = Fraction(999, 1000)
    for seed in range(n):
        rng, m, a, b = flow_model(seed)
        ps = fuzz.flow_paths(m, a, b)
        if not ps: continue
        pe = [fuzz.path_events(m, x) for x in ps]; ev = sorted(set().union(*pe))
        if len(ev) > 14: continue
        cnt += 1
        allev = m.zones + [x for x in m.nets if m.nets[x]['est']] + list(m.links) + [c for c in m.comps if c.startswith('H')]
        sc = rng.sample(allev, min(len(allev), rng.choice([1, 2])))
        txt = m.text().replace('{ label: "Z0" }', '{ label: "Z0", estimate: 99.9 }').replace('{ label: "Z1" }', '{ label: "Z1", estimate: 99.9 }')
        txt += f'const S: Scenario = {{ label: "s", fails: [{", ".join(sc)}] }}\nsurvives(F, S)\ntolerates(F, 1)\n'
        path = f"{fuzz.OUT}/a{seed}.infra"; open(path, "w").write(txt)
        A = Fraction(0)
        for bits in itertools.product([0, 1], repeat=len(ev)):
            up = {e for e, b_ in zip(ev, bits) if b_}
            if any(x <= up for x in pe):
                pr = Fraction(1)
                for b_ in bits: pr *= p9 if b_ else 1 - p9
                A += pr
        out = cli("verify", path).stdout
        mm = re.search(r'^\s+F\s+F\s+([\d.]+)%', out, re.M)
        surv = re.search(r'survives\(F, S\): (\w+)', out); tol = re.search(r'tolerates\(F, 1\): (\w+)', out)
        es = 'unmet' if all(x & set(sc) for x in pe) else 'met'
        et = 'unmet' if any(all(e in x for x in pe) for e in ev) else 'met'
        if (mm and mm.group(1)) != '%.5f' % (float(A) * 100) or not surv or surv.group(1) != es or not tol or tol.group(1) != et:
            bad += 1; print("avail diff seed", seed)
        else: os.remove(path)
    print("avail", cnt, "models, diffs", bad)

def diagram(n):
    bad = cnt = 0
    for seed in range(n):
        rng, m, a, b = flow_model(seed)
        p = fuzz.flow_paths(m, a, b)
        if not p: continue
        cnt += 1
        path = f"{fuzz.OUT}/d{seed}.infra"; open(path, "w").write(m.text())
        r = cli("diagram", "--view", "network", path)
        line = [l for l in r.stdout.splitlines() if 'single points of failure' in l]
        got = sorted(re.findall(r'(\w+) \(F\)', line[0])) if line else None
        exp = sorted(c.strip('{}') for c in fuzz.min_cuts([fuzz.path_events(m, x) for x in p], 1) if c != '{}')
        hl = set()
        for l in r.stdout.splitlines():
            mm = re.match(r'\s*class (.*) spof', l)
            if mm: hl |= set(mm.group(1).split(','))
            mm = re.match(r'\s*style (\w+) stroke:#c00', l)
            if mm: hl.add(mm.group(1))
        drawn = set(x for x in exp if x in m.comps or x in m.nets)
        if got != exp or drawn != hl:
            bad += 1; print("diagram diff seed", seed, got, exp, hl)
        else: os.remove(path)
    print("diagram", cnt, "models, diffs", bad)

def keep_dense(seed):
    rm = os.remove; os.remove = lambda p: None
    try: fuzz.fuzz_dense(seed)
    finally: os.remove = rm
    return f"{fuzz.OUT}/dense{seed}.infra"

def lines_of(out):
    return [l for l in out.splitlines() if l.startswith('resistsCompromise') or l.strip().startswith('{')]

def verify(n):
    bad = 0
    for seed in range(n):
        p = keep_dense(seed)
        la = [l for l in cli("compromise", p).stdout.splitlines() if l.startswith('resists')]
        lv = [l for l in cli("verify", p).stdout.splitlines() if l.startswith('resists')]
        l1 = [l for l in cli("compromise", "--max-set", "1", p).stdout.splitlines() if l.startswith('resists')]
        if la != lv or la != l1: bad += 1; print("verify diff seed", seed)
        os.remove(p)
    print("verify", n, "diffs", bad)

def shuffled(text, rng):
    decl = [l for l in text.splitlines() if l.startswith('const')]; rest = [l for l in text.splitlines() if not l.startswith('const')]
    rng.shuffle(decl)
    def rev(mm):
        items = [x.strip() for x in mm.group(2).split(',') if x.strip()]
        rng.shuffle(items)
        return mm.group(1) + ', '.join(items) + ']'
    decl = [re.sub(r'((?:attaches|guardedBy|allows|forwardsTo|deliversTo|senders|\w+): \[)([^\]\[]*)\]', rev, l) for l in decl]
    return '\n'.join(decl + rest) + '\n'

def shuffle(n):
    bad = 0
    for seed in range(n):
        rng, m, a, b = flow_model(seed)
        p = f"{fuzz.OUT}/s{seed}.infra"; q = f"{fuzz.OUT}/s{seed}x.infra"
        open(p, "w").write(m.text()); open(q, "w").write(shuffled(m.text(), rng))
        x = sorted(fuzz.cli_paths(cli("paths", p).stdout, "F")), fuzz.cli_cuts(cli("cuts", p).stdout, "F")
        y = sorted(fuzz.cli_paths(cli("paths", q).stdout, "F")), fuzz.cli_cuts(cli("cuts", q).stdout, "F")
        ok = x == y
        d = keep_dense(seed); dq = d.replace('.infra', 'x.infra')
        open(dq, "w").write(shuffled(open(d).read(), rng))
        ok &= lines_of(cli("compromise", d).stdout) == lines_of(cli("compromise", dq).stdout)
        if not ok: bad += 1; print("shuffle diff seed", seed)
        else:
            for f in (p, q, d, dq): os.remove(f)
    print("shuffle", n, "diffs", bad)

if __name__ == "__main__":
    {"dense": dense, "avail": avail, "diagram": diagram, "verify": verify, "shuffle": shuffle}[sys.argv[1]](int(sys.argv[2]))
