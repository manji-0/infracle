#!/usr/bin/env python3
"""Throwaway evaluator for the infracle design. Not the product.

Reads one .infra file and prints, per service: exact availability over the basic failure
events, the naive edge-multiplication figure the design rejects, the failover switchover term,
the SLO verdict, minimal cut sets, and the Birnbaum importance of every basic event by
exhaustive enumeration; then the blast radius of every basic event failing alone, and every
survives/tolerates assertion.

usage: python3 -I infracle_proto.py FILE.infra [--max-cut N]
"""
import itertools
import re
import sys
from fractions import Fraction

# The type of a `const` and the kind of node it declares. A type from `interface` or from a
# built-in module is not read here: the prototype evaluates models written with the built-in
# types alone.
TYPES = {"Domain": "domain", "Region": "domain", "Zone": "domain", "Component": "component",
         "Role": "role", "Service": "service", "Scenario": "scenario", "Property": "property"}
LEVELS = {"Region": "region", "Zone": "zone"}
# The fields each type may carry, under the prototype's inner names. A field outside the list
# stops the prototype: it read nothing of it, and an oracle built on a silent skip would check
# less than it appears to. A field here that no code of the prototype reads is carried on
# purpose (`type`, `scope`, `rpo`, `max_lag`, `max_detection`: the Rust side judges them).
FIELDS = {
    "Region": {"label", "mtbf", "mttr", "estimate"},
    "Zone": {"label", "mtbf", "mttr", "estimate", "in"},
    "Component": {"label", "type", "scope", "sla", "estimate", "mtbf", "mttr", "max_repair", "in",
                  "fulfils", "requires", "backup_interval", "retention", "max_restore", "backs_up"},
    "Role": {"label", "needs", "degradedBelow", "requires", "mode", "switchover", "sla", "fencing",
             "replication", "max_lag"},
    "Service": {"label", "slo", "window", "rto", "rpo", "max_outages", "requires"},
    "Scenario": {"label", "fails", "destroys", "corrupts", "max_detection"},
    "Property": {"label", "holds"},
}
# The names the prototype keeps inside: the fields and checks of the earlier notation. Its
# output is the oracle the CLI tests read, so it prints them the way it always has.
INNER = {"maxRepair": "max_repair", "backupInterval": "backup_interval", "maxRestore": "max_restore",
         "maxLag": "max_lag", "maxOutages": "max_outages", "maxDetection": "max_detection",
         "backsUp": "backs_up", "meetsRto": "meets_rto", "meetsRpo": "meets_rpo",
         "singleActive": "single_active"}
TOKEN = re.compile(r'\s*(?:(//[^\n]*)|("[^"]*")|([A-Za-z_][\w.]*|\d+(?:\.\d+)?[smhd](?!\w)|\d+(?:\.\d+)?)|([(),.{}\[\]:=|]))')
UNIT_H = {"s": Fraction(1, 3600), "m": Fraction(1, 60), "h": Fraction(1), "d": Fraction(24)}


def tokens(text):
    pos, out = 0, []
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip() == "":
                break
            raise SystemExit(f"lex error at {text[pos:pos+20]!r}")
        pos = m.end()
        if m.group(1):
            continue
        out.append(m.group(2) or m.group(3) or m.group(4))
    return out


# The relation fields of a declaration, each a name or a list of names. A name may be wrapped
# in the word that is its chain method in the Model below: `fulfils: primary(Db)`,
# `requires: [soft(S)]`.
RELATIONS = {"in", "fulfils", "requires", "backs_up", "fails", "destroys", "corrupts"}
WORDS = {"fulfils": "primary", "requires": "soft"}


def value(t, i):
    """The value at t[i]: ("list", [...]), ("call", name, args, chain) or ("atom", token)."""
    if t[i] == "[":
        items, i = [], i + 1
        while t[i] != "]":
            if t[i] == ",":
                i += 1
                continue
            item, i = value(t, i)
            items.append(item)
        return ("list", items), i + 1
    if i + 1 < len(t) and t[i + 1] == "(":
        name = t[i]
        i, args = group(t, i + 1)
        chain = {}
        while i < len(t) and t[i] == ".":
            cname = t[i + 1]
            i, cargs = group(t, i + 2)
            chain[cname] = cargs
        return ("call", name, args, chain), i
    return ("atom", t[i]), i + 1


def unquote(token):
    return token.strip('"')


def constant(t, i):
    """`const Id: Type = { field: value, ... }` at t[i]: the index after it, the kind, id and
    label, the value fields, and the relations as predicate tuples (name, args, chain) in the
    order written. A property has its form too: (name, args, chain)."""
    ident, ty = t[i + 1], t[i + 3]
    if t[i + 2] != ":" or t[i + 4] != "=" or t[i + 5] != "{":
        raise SystemExit(f"const {ident}: expected `: Type = {{`")
    if ty not in TYPES:
        raise SystemExit(f"const {ident}: the prototype reads the built-in types only, not `{ty}`")
    kind = TYPES[ty]
    i += 6
    clauses, preds, form = {}, [], None
    if ty in LEVELS:
        clauses["level"] = LEVELS[ty]
    while t[i] != "}":
        if t[i] == ",":
            i += 1
            continue
        written = t[i]
        name, i = INNER.get(written, written), i + 2
        if name not in FIELDS[ty]:
            raise SystemExit(f"const {ident}: the prototype does not read the field `{written}` of a {ty}")
        v, i = value(t, i)
        if name == "holds":
            _, form_name, args, chain = v
            form = (INNER.get(form_name, form_name), [unquote(a) for a in args],
                    {k: [unquote(a) for a in vs] for k, vs in chain.items()})
        elif name in RELATIONS:
            items = v[1] if v[0] == "list" else [v]
            for item in items:
                chain = {}
                if item[0] == "call":
                    assert item[1] == WORDS.get(name), f"{ident}: {item[1]}(...) in {name}"
                    chain[item[1]] = []
                    item = ("atom", item[2][0])
                name_out = ("within" if kind == "domain" else "placed") if name == "in" else name
                preds.append((name_out, [ident, item[1]], chain))
        else:
            word = unquote(v[1])
            clauses[name] = {"true": "on", "false": "off"}.get(word, word)
    label = clauses.pop("label", ident)
    return i + 1, kind, ident, label, clauses, preds, form


def parse_all(text):
    """The declarations by id, the predicates in the order written, and the properties."""
    t, i = tokens(text), 0
    decls, preds, props = {}, [], []
    while i < len(t):
        if t[i] == "module":
            i += 2
        elif t[i] == "import":
            while t[i] != "from":
                i += 1
            i += 2
        elif t[i] in ("interface", "export"):
            raise SystemExit("the prototype reads models without `interface`")
        elif t[i] == "const":
            i, kind, ident, label, clauses, relations, form = constant(t, i)
            preds.extend(relations)
            if kind == "property":
                props.append({"id": ident, "label": label, "form": form[0], "args": form[1],
                              "chain": form[2]})
            else:
                decls[ident] = {"kind": kind, "id": ident, "label": label, **clauses}
        else:
            name = INNER.get(t[i], t[i])
            i, args = group(t, i + 1)
            chain = {}
            while i < len(t) and t[i] == ".":
                cname = t[i + 1]
                i, cargs = group(t, i + 2)
                chain[cname] = [unquote(a) for a in cargs]
            preds.append((name, [unquote(a) for a in args], chain))
    return decls, preds, props


def parse(text):
    decls, preds, _ = parse_all(text)
    return decls, preds


def group(t, i):
    assert t[i] == "(", t[i:i + 3]
    args, i = [], i + 1
    while t[i] != ")":
        if t[i] != ",":
            args.append(t[i])
        i += 1
    return i + 1, args


def hours(s):
    return Fraction(s[:-1]) * UNIT_H[s[-1]]


def pct(s):
    return Fraction(s) / 100


class Model:
    def __init__(self, decls, preds, basis="estimate"):
        self.d = decls
        self.preds = preds
        self.basis = basis
        self.parent = {}
        self.placed = {}
        self.members = {}
        self.primaries = {}
        self.hard, self.soft = {}, {}
        self.scen = {}
        self.asserts = []
        self.rto_asserts = []
        self.destroys = {}   # scenario -> destroyed events (also in scen: a destroyed event is down)
        self.backups = {}    # role -> components that store its backups
        self.corrupts = {}   # scenario -> roles whose data is logically corrupted
        for name, a, ch in preds:
            if name == "within":
                self.parent[a[0]] = a[1]
            elif name == "placed":
                self.placed.setdefault(a[0], []).append(a[1])
            elif name == "fulfils":
                self.members.setdefault(a[1], []).append(a[0])
                if "primary" in ch:
                    self.primaries.setdefault(a[1], []).append(a[0])
            elif name == "requires":
                (self.soft if "soft" in ch else self.hard).setdefault(a[0], []).append(a[1])
            elif name == "fails":
                self.scen.setdefault(a[0], []).append(a[1])
            elif name == "destroys":
                self.scen.setdefault(a[0], []).append(a[1])
                self.destroys.setdefault(a[0], []).append(a[1])
            elif name == "corrupts":
                self.scen.setdefault(a[0], [])
                self.corrupts.setdefault(a[0], []).append(a[1])
            elif name == "backs_up":
                self.backups.setdefault(a[1], []).append(a[0])
            elif name == "meets_rpo":
                pass  # judged by the loss rule, not by this prototype
            elif name in ("survives", "tolerates"):
                self.asserts.append((name, a, ch))
            elif name == "meets_rto":
                # judged by prototype/rto_proto.py, not here
                self.rto_asserts.append(a)
            else:
                raise SystemExit(f"unknown predicate {name}")
        self.basic = [k for k, v in decls.items()
                      if v["kind"] in ("domain", "component") or self.collapsed(k)]
        self.check_acyclic()

    def need(self, n, with_soft):
        """The members a role needs to be up in a reading. The core reading wants `needs`; the
        full reading wants `degradedBelow` (default `needs`): fewer members is degraded."""
        v = self.d[n]
        k = int(v.get("needs", 1))
        return int(v.get("degradedBelow", k)) if with_soft else k

    # under --basis sla a node that carries an sla is one basic event: the contract covers
    # its members and its placement, not what it requires
    def collapsed(self, n):
        return self.basis == "sla" and "sla" in self.d[n] and self.d[n]["kind"] in ("component", "role")

    def diagnostics(self):
        out = []
        for n, v in self.d.items():
            k = v["kind"]
            if k == "component" and n not in self.placed and "scope" not in v:
                out.append(f"warning UnplacedComponent: {n}")
            if k == "component" and not any(n in ms for ms in self.members.values()):
                out.append(f"warning OrphanComponent: {n}")
            if k == "role" and int(v.get("needs", 1)) > len(self.members.get(n, [])):
                out.append(f"error RoleUnderfilled: {n}")
            if k == "role" and int(v.get("degradedBelow", v.get("needs", 1))) < int(v.get("needs", 1)):
                out.append(f"error DegradedBelowUnderNeeds: {n}")
            if k == "role" and v.get("mode") == "failover" and n not in self.primaries:
                out.append(f"error PrimaryMissing: {n}")
        return out

    def check_acyclic(self):
        state = {}

        def visit(n, path):
            if state.get(n) == 1:
                raise SystemExit("RequiresCycle: " + " -> ".join(path + [n]))
            if state.get(n) == 2:
                return
            state[n] = 1
            for m in self.deps(n, True):
                visit(m, path + [n])
            state[n] = 2

        for n in self.d:
            visit(n, [])

    def deps(self, n, with_soft):
        out = list(self.hard.get(n, []))
        if with_soft:
            out += self.soft.get(n, [])
        return out

    # structure function: True = up, given the set of failed basic events
    def up(self, n, failed, with_soft=False, memo=None):
        memo = {} if memo is None else memo
        if n in memo:
            return memo[n]
        v = self.d[n]
        k = v["kind"]
        if self.collapsed(n):
            r = n not in failed and all(self.up(x, failed, with_soft, memo) for x in self.deps(n, with_soft))
        elif k == "domain":
            r = n not in failed and (n not in self.parent or self.up(self.parent[n], failed, with_soft, memo))
        elif k == "component":
            r = (n not in failed
                 and all(self.up(x, failed, with_soft, memo) for x in self.placed.get(n, []))
                 and all(self.up(x, failed, with_soft, memo) for x in self.deps(n, with_soft)))
        elif k == "role":
            live = sum(self.up(c, failed, with_soft, memo) for c in self.members.get(n, []))
            r = live >= self.need(n, with_soft) and all(self.up(x, failed, with_soft, memo) for x in self.deps(n, with_soft))
            # a switching role's serving members serve while they are up: one serving
            # degraded keeps the role from fully up, whatever the idle spares are (audit H1)
            if r and with_soft and self.switching(n):
                r = all(self.up(m, failed, True, memo) or not self.up(m, failed, False)
                        for m in self.serving(n))
        elif k == "service":
            r = all(self.up(x, failed, with_soft, memo) for x in self.deps(n, with_soft))
        else:
            raise SystemExit(f"{n} is a {k}, not a node")
        memo[n] = r
        return r

    def support(self, n, with_soft=False, seen=None):
        seen = set() if seen is None else seen
        if n in seen:
            return set()
        seen.add(n)
        out = {n} if n in self.basic else set()
        nexts = list(self.deps(n, with_soft))
        if not self.collapsed(n):
            nexts += self.members.get(n, []) + self.placed.get(n, [])
        if n in self.parent:
            nexts.append(self.parent[n])
        for m in nexts:
            out |= self.support(m, with_soft, seen)
        return out

    def p_up(self, b):
        v = self.d[b]
        if self.basis == "sla":
            return pct(v["sla"]) if "sla" in v else None
        if "estimate" in v:
            return pct(v["estimate"])
        if "mtbf" in v and "mttr" in v:
            f, r = hours(v["mtbf"]), hours(v["mttr"])
            return f / (f + r)
        return None

    def rate(self, b):
        v = self.d[b]
        return 1 / hours(v["mtbf"]) if "mtbf" in v else None

    def availability(self, n, with_soft=False, fix=None):
        """`fix` = (event, up) conditions on one event being certainly up or down."""
        sup = sorted(self.support(n, with_soft))
        ps = {b: self.p_up(b) for b in sup}
        if fix is not None and fix[0] in ps:
            ps[fix[0]] = Fraction(1) if fix[1] else Fraction(0)
        missing = [b for b, p in ps.items() if p is None]
        if missing:
            return None, missing, len(sup)
        total = Fraction(0)
        for bits in itertools.product((True, False), repeat=len(sup)):
            failed = {b for b, ok in zip(sup, bits) if not ok}
            if self.up(n, failed, with_soft):
                pr = Fraction(1)
                for b, ok in zip(sup, bits):
                    pr *= ps[b] if ok else 1 - ps[b]
                total += pr
        return total, [], len(sup)

    # the figure the design rejects: multiply along each edge as if every path were independent
    def naive(self, n):
        v = self.d[n]
        k = v["kind"]
        if self.collapsed(n):
            prod = self.p_up(n)
            for x in self.deps(n, False):
                prod *= self.naive(x)
            return prod
        if k == "domain":
            return self.p_up(n) * (self.naive(self.parent[n]) if n in self.parent else 1)
        deps = [self.naive(x) for x in self.deps(n, False)]
        prod = Fraction(1)
        for x in deps:
            prod *= x
        if k == "component":
            for x in self.placed.get(n, []):
                prod *= self.naive(x)
            return self.p_up(n) * prod
        if k == "role":
            ms = [self.naive(c) for c in self.members.get(n, [])]
            need = int(v.get("needs", 1))
            ok = Fraction(0)
            for bits in itertools.product((True, False), repeat=len(ms)):
                if sum(bits) >= need:
                    pr = Fraction(1)
                    for p, b in zip(ms, bits):
                        pr *= p if b else 1 - p
                    ok += pr
            return ok * prod
        return prod

    def roles_in(self, n, seen=None):
        seen = set() if seen is None else seen
        if n in seen:
            return set()
        seen.add(n)
        out = {n} if self.d[n]["kind"] == "role" else set()
        for m in self.deps(n, False) + self.members.get(n, []):
            out |= self.roles_in(m, seen)
        return out

    @property
    def primary(self):
        """The first primary of each role, for the prototypes that read one."""
        return {r: ps[0] for r, ps in self.primaries.items()}

    def serving(self, r):
        """The members that serve: the primaries, or every member when none is marked
        (docs/transitions.md)."""
        return self.primaries.get(r) or self.members.get(r, [])

    def switching(self, r):
        """Whether losing a serving member costs `switchover`: a failover role, or a role with
        `switchover` and more than one member (docs/transitions.md)."""
        v = self.d[r]
        return v.get("mode") == "failover" or ("switchover" in v and len(self.members.get(r, [])) > 1)

    # the failover term: the switchovers that leave the service up, each costing switchover
    def failover_costs(self, svc, ps=None):
        """(role, event, frequency * switchover or None when the event has no mtbf) per term,
        plus the roles that lack a primary."""
        rows, no_primary = self.failover_rows(svc, ps)
        return [(r, b, None if f is None else f * sw) for r, b, sw, f in rows], no_primary

    def failover_rows(self, svc, ps=None):
        """(role, event, switchover, frequency or None when the event has no mtbf) per term.

        The frequency counts state transitions by enumerating every state x of the service's
        events: when `event` is up in x, the primary is up in x, and failing `event` stops the
        primary but not the service, and the service is down while the role switches, the step
        adds P(x) * (1 / mtbf). `ps` gives P (default
        p_up). A row is kept when some state has such a step, whatever its probability."""
        sup = sorted(self.support(svc))
        ps = {b: self.p_up(b) for b in sup} if ps is None else ps
        costs, no_primary = [], []
        for r in sorted(self.roles_in(svc)):
            v = self.d[r]
            if not self.switching(r) or self.collapsed(r):
                continue
            if v.get("mode") == "failover" and not self.primaries.get(r):
                no_primary.append(f"{r}: no primary member")
                continue
            switchover = hours(v["switchover"])
            serving = self.serving(r)
            for b in sorted(set().union(*(self.support(m) for m in serving))):
                steps = Fraction(0)
                possible = False
                for bits in itertools.product((True, False), repeat=len(sup)):
                    failed = {x for x, ok in zip(sup, bits) if not ok}
                    # failing b takes down a serving member that was up (once per role)
                    if b in failed or not any(
                        self.up(m, failed) and not self.up(m, failed | {b}) for m in serving
                    ):
                        continue
                    if not self.up(svc, failed | {b}):
                        continue
                    # the role is down while it switches: that stops the service only when
                    # nothing else carries it meanwhile (audit P1)
                    if self.up(svc, failed | {b}, memo={r: False}):
                        continue
                    possible = True
                    pr = Fraction(1)
                    for x, ok in zip(sup, bits):
                        pr *= ps[x] if ok else 1 - ps[x]
                    steps += pr
                if possible:
                    lam = self.rate(b)
                    costs.append((r, b, switchover, None if lam is None else steps * lam))
        return costs, no_primary

    def failover_term(self, svc):
        terms, missing = Fraction(0), []
        costs, no_primary = self.failover_costs(svc)
        missing += no_primary
        for r, b, cost in costs:
            if cost is None:
                missing.append(f"{r}: {b} has no mtbf")
            else:
                terms += cost
        return terms, missing

    # events a contract hides from the service: members and placement of a collapsed node
    # the service reaches, as the estimate-basis structure sees them
    def absorbed(self, svc, with_soft):
        if self.basis != "sla":
            return {}
        est = Model(self.d, self.preds, "estimate")
        reached = self.support(svc, with_soft)
        by = {}
        for n in sorted(reached):
            if not self.collapsed(n):
                continue
            covered = self.placed.get(n, []) if self.d[n]["kind"] == "component" else self.members.get(n, [])
            for x in covered:
                for e in est.support(x, with_soft):
                    by.setdefault(e, set()).add(n)
        return {e: sorted(ns) for e, ns in by.items()}

    def min_cuts(self, n, max_size, over=None, with_soft=False):
        """Minimal failure sets of at most `max_size` events after which `n` is not up in the
        reading (the full one when `with_soft`). The empty set counts: a node that is not up
        with nothing failed has it as its only minimal set."""
        sup = sorted(self.support(n, with_soft))
        if over:
            sup = [b for b in sup if self.d[b].get("level") == over]
        cuts = []
        for size in range(0, max_size + 1):
            for combo in itertools.combinations(sup, size):
                s = set(combo)
                if any(c <= s for c in cuts):
                    continue
                if not self.up(n, s, with_soft):
                    cuts.append(s)
        return cuts


def exact_pct(x):
    """Five decimals of a percentage, rounded half up on the exact value."""
    n = x * 100 * 10**5
    q = (2 * n.numerator + n.denominator) // (2 * n.denominator)
    sign = "-" if q < 0 else ""
    q = abs(q)
    return f"{sign}{q // 10**5}.{q % 10**5:05d}%"


def fixed(x, places):
    """x rounded half up to `places` decimals, as text."""
    q = (2 * abs(x) * 10**places + 1) // 2
    sign = "-" if x < 0 and q else ""
    text = f"{q:0{places + 1}d}"
    return f"{sign}{text[:-places]}.{text[-places:]}" if places else f"{sign}{text}"


def exact(x):
    """x in the fewest decimals that write it exactly."""
    return fixed(x, next(d for d in range(13) if (x * 10**d).denominator == 1))


HOURS_PER_YEAR = 8760


def transition_frequency(m, s, ps):
    """Stops per hour by enumerating every state x: when the service is up in x, each up event
    whose failure alone stops it adds P(x) * (1 / mtbf), the rate of its up-to-down step."""
    sup = sorted(m.support(s))
    total = Fraction(0)
    for bits in itertools.product((True, False), repeat=len(sup)):
        failed = {b for b, ok in zip(sup, bits) if not ok}
        if not m.up(s, failed):
            continue
        pr = Fraction(1)
        for b, ok in zip(sup, bits):
            pr *= ps[b] if ok else 1 - ps[b]
        total += pr * sum((m.rate(b) for b in sup if b not in failed and not m.up(s, failed | {b})), Fraction(0))
    return total


def outage_lines(m, s, v, a):
    """The outages line and the max_outages verdict of one service (docs/outage.md)."""
    sup = sorted(m.support(s))
    out = []
    if m.basis == "sla":
        why = "NoRatesUnderSla"
    else:
        missing = [b for b in sup if "mtbf" not in m.d[b] or "mttr" not in m.d[b]]
        why = f"RateMissing: {', '.join(missing)}" if missing else None
    if why:
        out.append(f"  {'outages:':<24} not decided ({why})")
        if "max_outages" in v:
            out.append(f"  {'outage objective ' + exact(Fraction(v['max_outages'])) + '/y:':<24} not decided ({why})")
        return out
    ps = {b: hours(m.d[b]["mtbf"]) / (hours(m.d[b]["mtbf"]) + hours(m.d[b]["mttr"])) for b in sup}
    rates_a = Fraction(0)
    for bits in itertools.product((True, False), repeat=len(sup)):
        if m.up(s, {b for b, ok in zip(sup, bits) if not ok}):
            pr = Fraction(1)
            for b, ok in zip(sup, bits):
                pr *= ps[b] if ok else 1 - ps[b]
            rates_a += pr
    structure = transition_frequency(m, s, ps)
    rows, _ = m.failover_rows(s, ps)
    switchover = sum((f for _, _, _, f in rows), Fraction(0))
    term = sum((f * sw for _, _, sw, f in rows), Fraction(0))
    structure_down = 1 - rates_a
    total = structure + switchover

    def year(x):
        return fixed(x * HOURS_PER_YEAR, 2)

    def mins(x):
        return f"{fixed(x * 60, 1)} min"

    def part(count, down):
        return f"{year(count)}/y" + (f" x {mins(down / count)}" if count else "")

    if a is None or rates_a != a:
        out.append(f"  {'avail. (mtbf/mttr):':<24} {fmt_pct(rates_a)}")
    mean = f", mean {mins((structure_down + term) / total)}" if total else ""
    out.append(f"  {'outages:':<24} {year(total)} per year{mean}  "
               f"(structure {part(structure, structure_down)}; switchover {part(switchover, term)})")
    if "max_outages" in v:
        limit = Fraction(v["max_outages"])
        out.append(f"  {'outage objective ' + exact(limit) + '/y:':<24} {'met' if total * HOURS_PER_YEAR <= limit else 'unmet'}")
    return out


def importance_lines(m, s):
    """The importance section of one service, by exhaustive enumeration."""
    a, miss, _ = m.availability(s)
    if a is None:
        return [f"  importance: not decided (no figure for {', '.join(miss)})"]
    costs, _ = m.failover_costs(s)
    share = {}
    for r, b, cost in costs:
        have = share.setdefault(b, [Fraction(0), []])
        if cost is None:
            have[1].append(f"{r}: {b} has no mtbf")
        else:
            have[0] += cost
    hidden = m.absorbed(s, False)
    rows = []
    for e in sorted(m.support(s)):
        if e in hidden:
            continue
        up, _, _ = m.availability(s, fix=(e, True))
        down, _, _ = m.availability(s, fix=(e, False))
        rows.append((up - down, up - a, e))
    rows.sort(key=lambda r: (-r[0], r[2]))
    table = [(r[2], r) for r in rows] + [(e, None) for e in sorted(hidden)]
    width = max((len(e) for e, _ in table), default=0)
    out = ["  importance (Birnbaum), by I(e) descending:"]
    for e, r in table:
        if r is None:
            out.append(f"    {e:<{width}}  not decided (VacuousUnderSla: {e} absorbed by {', '.join(hidden[e])})")
            continue
        total, missing = share.get(e, [Fraction(0), []])
        share_txt = f"not decided (FailoverRateMissing: {'; '.join(missing)})" if missing else f"{exact_pct(total):>10}"
        out.append(f"    {e:<{width}}  I(e) {exact_pct(r[0]):>10}  gain {exact_pct(r[1]):>10}  switchover share {share_txt}")
    return out


def blast_lines(m):
    """Every basic event failing alone: the services down, degraded or not decided."""
    services = sorted(k for k, v in m.d.items() if v["kind"] == "service")
    hidden = {s: m.absorbed(s, True) for s in services}
    out = ["", "blast radius (one basic event down at a time):"]
    for e in sorted(m.basic):
        down, degraded, undecided = [], [], []
        for s in services:
            if e in hidden[s]:
                undecided.append(f"    {s}: not decided (VacuousUnderSla: {e} absorbed by {', '.join(hidden[s][e])})")
            elif not m.up(s, {e}):
                down.append(s)
            elif not m.up(s, {e}, with_soft=True):
                degraded.append(s)
        out.append(f"  {e}: down {', '.join(down) or '-'}; degraded {', '.join(degraded) or '-'}")
        out += undecided
    return out


def fmt_pct(x):
    return f"{float(x) * 100:.5f}%"


def main():
    path = sys.argv[1]
    max_cut = int(sys.argv[sys.argv.index("--max-cut") + 1]) if "--max-cut" in sys.argv else 3
    basis = sys.argv[sys.argv.index("--basis") + 1] if "--basis" in sys.argv else "estimate"
    m = Model(*parse(open(path, encoding="utf-8").read()), basis=basis)
    print(f"bounds: exact enumeration over each service's basic events; cut sets up to size {max_cut}; basis {basis}")
    for line in m.diagnostics():
        print(line)
    for s, v in m.d.items():
        if v["kind"] != "service":
            continue
        print(f"\nservice {s} \"{v['label']}\"")
        a, miss, nsup = m.availability(s)
        if a is None:
            print(f"  availability: not decided (no figure for {', '.join(miss)})")
            print(f"  importance: not decided (no figure for {', '.join(miss)})")
            continue
        full, _, _ = m.availability(s, with_soft=True)
        fo, fo_missing = m.failover_term(s)
        u = (1 - a) + fo
        print(f"  basic events:            {nsup}: {', '.join(sorted(m.support(s)))}")
        print(f"  availability (exact):    {fmt_pct(a)}")
        print(f"  naive edge product:      {fmt_pct(m.naive(s))}")
        print(f"  switchover term:         {float(fo) * 100:.5f}%" + (f"  (not decided: {fo_missing})" if fo_missing else ""))
        print(f"  avail. with switchover:  {fmt_pct(1 - u)}")
        print(f"  fully up:                {fmt_pct(full)}")
        if "slo" in v:
            budget = 1 - pct(v["slo"])
            win_min = hours(v.get("window", "30d")) * 60
            verdict = "not decided (FailoverRateMissing)" if fo_missing else ("met" if u <= budget else "unmet")
            print(f"  slo {v['slo']}% / {v.get('window', '30d')}: {verdict}  "
                  f"(expected downtime {float(u * win_min):.1f} min, budget {float(budget * win_min):.1f} min)")
        print("\n".join(outage_lines(m, s, v, a)))
        cuts = m.min_cuts(s, max_cut)
        print(f"  minimal cut sets (size <= {max_cut}): {len(cuts)}")
        for c in cuts:
            print("    {" + ", ".join(sorted(c)) + "}")
        print("\n".join(importance_lines(m, s)))
    print("\n".join(blast_lines(m)))
    print()
    for name, a, ch in m.asserts:
        if name == "survives":
            svc, sc = a
            failed = set(m.scen[sc])
            ok = m.up(svc, failed)
            full = m.up(svc, failed, with_soft=True)
            state = "up" if full else ("degraded" if ok else "down")
            fully = "fullyUp" in ch
            tag = ".fullyUp()" if fully else ""
            met = full if fully else ok
            print(f"survives({svc}, {sc}){tag}: {'met' if met else 'unmet'}  [{state}]")
        else:
            svc, n = a[0], int(a[1])
            over = ch.get("over", [None])[0]
            fully = "fullyUp" in ch
            cuts = [c for c in m.min_cuts(svc, n, over, fully) if len(c) <= n]
            tag = (f".over({over})" if over else "") + (".fullyUp()" if fully else "")
            if cuts:
                print(f"tolerates({svc}, {n}){tag}: unmet  counterexample {{{', '.join(sorted(cuts[0]))}}}")
            else:
                print(f"tolerates({svc}, {n}){tag}: met")


if __name__ == "__main__":
    main()
