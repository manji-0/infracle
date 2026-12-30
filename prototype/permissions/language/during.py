"""Random models for `can(...).during(S)` and `requires` of a permission set (docs/permission-questions.md,
Decision 5), asked of the binary.

Run: python3 prototype/permissions/language/during.py BINARY [count] [seed] [--jobs N] [--readings] [--keep DIR]
  --readings  counts, for each rejected reading of semantics.py on an outage, the checks it changes
  --keep      writes the models to DIR/during<seed>/model.infra, for ../perf/smt2_check.py

Each model has zones, networks with and without a figure, links, routes, relays, flows, roles of each mode, keys
over keys, secrets that unlock logins, denials, marks, declarations of the import with and without an `override`, and
scenarios that fail, destroy and corrupt. What must hold:

  asked      the binary's verdict is that of semantics.py by the two extremes, and by every way to settle what the
             outage leaves unknown
  chain      each set that the way of a `met` names is usable by semantics.py
  down       the way of an `unmet` that is laid on the outage works once what it names is up, and none of it can
             be left out
  survives   a service that needs a part survives the scenario exactly when a set that needs the part is usable
  worse      one more failure never raises a verdict
  apart      where no set needs anything and nothing is imported, a scenario that touches nothing changes nothing
"""
import argparse
import os
import random
import re
import shutil
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import load as L  # noqa: E402
import semantics as S  # noqa: E402

RANK = {"unmet": 0, "not decided": 1, "met": 2}
READINGS = list(S.MUTANTS)[list(S.MUTANTS).index("only-what-is-named"):list(S.MUTANTS).index("outage-lifts-denials") + 1]


class Model:
    """A random model as text. `plain`: every set needs nothing and nothing is imported."""

    def __init__(self, rng, plain=False):
        self.rng, self.plain = rng, plain
        self.lines, self.over, self.facts = [], [], {}
        self.zones = ["Z1", "Z2", "Z3"]
        self.say("Acc", "Account")
        self.say("R", "Region")
        for z in self.zones:
            self.say(z, "Zone", **{"in": "R"})
        self.parts, self.roles, self.needed = [], [], []
        self.networks()
        for i in range(rng.randint(1, 4)):
            self.role(f"Role{i}")
        self.stores()
        self.sets_()
        self.scenarios()

    def say(self, name, kind, **fields):
        f = {"label": f'"{name}"', **{k: v for k, v in fields.items() if v is not None}}
        self.facts[name] = (kind, {k: str(v) for k, v in f.items()}, set())
        self.lines.append(f"const {name}: {kind} = {{ " + ", ".join(f"{k}: {v}" for k, v in f.items()) + " }")

    def odds(self, p):
        return self.rng.random() < p

    def some(self, xs, most):
        return self.rng.sample(xs, self.rng.randint(1, min(most, len(xs)))) if xs else []

    def imported(self, name, p):
        """The fields of a declaration of the import, and at times an `override` of what it requires."""
        if self.plain or not self.odds(p):
            return {}
        if self.odds(0.4):
            self.over.append((name, self.needs(0.5)))
        return {"terraform": f'"aws_x.{name.lower()}"', "marked": "true"}

    def needs(self, empty):
        return "[]" if self.odds(empty) or not self.needed else f"[{', '.join(self.some(self.needed, 2))}]"

    # -- networks -----------------------------------------------------------------------------------------
    def networks(self):
        rng = self.rng
        self.roots = ["Corp", "Core", "Side", "Hub"][:rng.randint(2, 4)]
        self.nets, self.links, routes, relays = [], [], {r: {} for r in self.roots}, []
        for a in self.roots:
            for b in self.roots:
                if a == b or not self.odds(0.55):
                    continue
                if self.odds(0.2):
                    relays.append((f"Relay{len(relays)}", a, b))
                    routes[a][b] = relays[-1][0]
                    continue
                ours = [f"Link{len(self.links) + i}" for i in range(rng.randint(1, 2))]
                self.links += ours
                routes[a][b] = f"[{', '.join(ours)}]"
                for l in ours:
                    self.say(l, "Link", between=f"[{a}, {b}]", partOf=rng.choice([a, b]) if self.odds(0.15) else None, **{"in": rng.choice(self.zones) if self.odds(0.3) else None})
        for r in self.roots:
            if routes[r] and self.odds(0.4):  # further on by the way to one of them
                routes[r]["default"] = rng.choice(list(routes[r].values()))
            table = ", ".join(f"{k}: {v}" for k, v in routes[r].items())
            self.net(r, routes=f"{{ {table} }}" if table else None)
            if self.odds(0.4):
                self.net(r + "Room", partOf=r)
        self.relays = [x for x, _, _ in relays]
        for name, a, b in relays:
            self.component(name, "vm", attaches=f"[{a}, {b}]")
        map_ = object.__new__(S.O.Outage)
        map_.facts, map_.x = self.facts, None
        self.flows, ways = [], [(a, b) for a in self.nets for b in self.nets if a != b and map_.paths(a, b)]
        far = [(a, b) for a, b in ways if any(len(p) > 4 for p in map_.paths(a, b))]
        for i in range(rng.randint(0, 3)):
            if ways:
                self.flows.append((f"Flow{i}", *rng.choice(far if far and self.odds(0.5) else ways)))

    def net(self, name, **fields):
        figure = "99" if self.odds(0.6) else None
        self.nets.append(name)
        self.say(name, "Network", estimate=figure, **{"in": self.rng.choice(self.zones) if self.odds(0.3) else None}, **fields)

    # -- roles --------------------------------------------------------------------------------------------
    def dependency(self, start=True):
        """An entry of `requires` of a component or a role: on what stands above it, so that none is a cycle."""
        x = self.rng.choice(self.needed)
        return self.rng.choice([x, x, f"soft({x})", f"soft({x}, 1h)"] + ([f"start({x})"] if start else []))

    def depends(self, p, start=True):
        if not self.needed or not self.odds(p):
            return None
        all_ = {re.search(r"\w+(?=[,)]|$)", d.split("(")[-1]).group(): d for d in (self.dependency(start) for _ in range(self.rng.randint(1, 2)))}
        return f"[{', '.join(all_.values())}]"

    def component(self, name, kind, p=0.25, **fields):
        self.parts.append(name)
        gen = self.imported(name, 0.15)
        self.say(name, "Component", type=f'"{kind}"', account="Acc", **{"in": self.rng.choice(self.zones + ["R"])},
                 requires=self.depends(p),
                 maxRepair=self.rng.choice(["10m", "2h"]) if self.odds(0.3) else None, **gen, **fields)

    def role(self, name):
        rng = self.rng
        for f, a, b in self.flows:
            if f not in self.needed and self.odds(0.6):
                self.needed.append(f)
        mode = rng.choice(["k", "k", "k", "spare", "failover", "alone", "block", "shards", "replicas", "spread", "consensus", "one"])
        n = {"one": 1, "failover": 2, "alone": 2, "block": 2, "consensus": 3}.get(mode, rng.randint(2, 3))
        need = {"k": rng.randint(1, n), "spare": 1, "consensus": 2, "replicas": rng.randint(1, 2), "spread": rng.randint(1, 2)}.get(mode, 1)
        f = {"needs": need if mode != "shards" else None}
        f.update({"failover": {"mode": '"failover"', "switchover": "1m"},
                  "alone": {"mode": '"failover"', "switchover": "1m", "replication": '"none"'},
                  "block": {"mode": '"failover"', "switchover": "1m", "replication": '"sync"', "withoutStandby": '"block"'},
                  "shards": {"mode": '"shards"'}, "one": {"replication": '"none"'},
                  "spare": {"switchover": "1m"},
                  "consensus": {"mode": '"consensus"', "replication": '"sync"'},
                  "replicas": {"replicas": 2}, "spread": {"replicas": 2, "spreadOver": '"zone"'}}.get(mode, {}))
        self.say(name, "Role", requires=self.depends(0.3, mode in ("failover", "alone", "block", "spare")), **f)
        members = []
        for i in range(n):
            word = f"primary({name})" if mode in ("failover", "alone", "block", "spare") and i == 0 else name
            m = f"{name}M{i}"
            members.append(m)
            before = len(self.lines)
            self.component(m, "vm", fulfils=f"[{word}]")
            if mode == "spread":
                self.lines[before] = re.sub(r"in: \w+", f"in: {self.zones[i % 3]}", self.lines[before])
        self.roles.append((name, mode))
        self.needed.append(name)

    def mark(self, text, p):
        """`text` at times: a mark of what the import does not prove."""
        return text if not self.plain and self.odds(p) else ""

    def doubted(self, names, p=0.07):
        return ", ".join(f"uncertain({x})" if self.mark("x", p) else x for x in names)

    # -- the data and who acts on it --------------------------------------------------------------------------
    def stores(self):
        rng = self.rng
        self.keys, self.secrets, self.targets, self.logins, self.sql = [], [], [], [], {}
        for i in range(rng.randint(1, 3)):
            under = [rng.choice(["{}", "caller({})"]).format(k) for k in self.some(self.keys, 1)] if self.odds(0.4) else []
            self.component(f"Key{i}", "key", p=0.1, encryptedWith=f"[{', '.join(under)}]" if under else None)
            self.keys.append(f"Key{i}")
        self.walls = {}
        for i in range(2):
            allows = self.walls[f"Wall{i}"] = self.some(self.nets, 3)
            self.say(f"Wall{i}", "Firewall", **({"allowsAll": "true"} if self.odds(0.2) else {"allows": f"[{', '.join(allows)}]"}),
                     terraform=f'"aws_security_group.wall{i}"' if not self.plain and self.odds(0.1) else None)
        self.count = rng.randint(4, 7)
        self.sets = [f"Set{i}" for i in range(self.count)]
        for i in range(rng.randint(1, 3)):
            self.secrets.append(f"Secret{i}")
            opens = self.some(self.sets, 1)
            self.component(f"Secret{i}", "secret", p=0.1, encryptedWith=self.under(0.3), unlocks=f"[{self.doubted(opens)}]")
            self.logins.append((f"Secret{i}", opens[0]))
        for i in range(rng.randint(2, 4)):
            self.targets.append(f"Data{i}")
            sql = self.odds(0.6)
            wall = rng.choice(["Wall0", "Wall1"]) if sql and self.odds(0.9) else None
            if wall:
                self.sql[f"Data{i}"] = self.walls[wall]
            self.component(f"Data{i}", "rdbms" if sql else "s3", p=0.15, encryptedWith=self.under(0.4),
                           attaches=f"[{', '.join(self.some(self.nets, 2))}]" if sql else None,
                           guardedBy=f"[{wall}]" if wall else None)

    def under(self, p):
        if not self.odds(p):
            return None
        return "[" + ", ".join(self.rng.choice(["{}", "caller({})"]).format(k) for k in self.some(self.keys, 2)) + "]"

    def sets_(self):
        rng = self.rng
        # Who reads a password, and what the login does, so that there are logins to ask about.
        given, self.aims = {}, []
        for secret, login in self.logins:
            if self.sql and self.odds(0.8):
                who, data = rng.choice(self.sets), rng.choice(list(self.sql))
                given.setdefault(who, []).append(f"read({secret})")
                given.setdefault(login, []).append(f"any({data})")
                self.aims.append((who, data))
        for s in self.sets:
            allow = given.get(s, [])
            for _ in range(rng.randint(1, 4)):
                x = rng.choice(self.targets * 2 + self.secrets * 3 + self.keys)
                deed = "read" if x in self.secrets or x in self.keys else rng.choice(["read", "write", "delete", "any"])
                place = f".from({rng.choice(self.nets)})" if self.odds(0.08) else ""
                allow.append(f"{deed}({x}){place}{self.mark('.uncertain()', 0.07)}")
            requires = "[]" if self.plain else None if self.odds(0.12) else self.needs(0.45)
            gen = self.imported(s, 0.2)
            if gen:
                requires = None if self.odds(0.8) else requires
            self.say(s, "PermissionSet", account="Acc", allow=f"[{', '.join(dict.fromkeys(allow))}]",
                     trusts=f"[{self.doubted(self.some([t for t in self.sets if t != s], 2)) if self.odds(0.6) else ''}]",
                     requires=requires, **gen)
        if self.odds(0.25):
            self.say("Fence", "Guardrail", deny=f"[{rng.choice(['read', 'delete'])}({rng.choice(self.targets)})]",
                     bounds=f"[{', '.join(self.some(self.sets, 2))}]")
        self.runners = []
        for i in range(2):
            self.runners.append(f"Runner{i}")
            self.component(f"Runner{i}", "vm", p=0.2, runsAs=f"[{self.doubted(self.some(self.sets, 2))}]",
                           attaches=f"[{', '.join(self.some(self.nets, 2))}]" if self.odds(0.7) else None)

    # -- what fails -------------------------------------------------------------------------------------------
    def failure(self):
        rng = self.rng
        members = [p for p in self.parts if re.match(r"Role\dM", p)]
        x = rng.choice([rng.choice(self.links or self.nets), rng.choice(self.zones), rng.choice(self.nets), rng.choice(self.links or self.nets),
                        rng.choice(members), rng.choice(members), rng.choice(self.keys + self.secrets),
                        rng.choice(self.targets + self.runners + self.relays)])
        return x

    def scenarios(self):
        for f, a, b in self.flows:
            # What requires the flow requires its ends: a part, or the role that the part has with another.
            if self.odds(0.4):
                self.component("Start" + f, "vm", p=0, attaches=f"[{a}]", scope='"external"' if self.odds(0.4) else None)
                a = "Start" + f
            if self.odds(0.6):
                door, end = "Door" + f, "End" + f
                fulfils = f"[{door}]" if self.odds(0.4) else None
                if fulfils:
                    self.say(door, "Role", needs="1")
                    self.component("Twin" + f, "vm", p=0, fulfils=fulfils)
                self.component(end, "vm", p=0, attaches=f"[{b}]", fulfils=fulfils)
                b = end
            self.say(f, "Flow", **{"from": a, "to": b})
        # No end needs a flow back: prototype/flows/ends.py asks about cycles.
        self.over = [x for x in self.over if not x[0].startswith(("Start", "End", "Twin"))]
        self.component("Idle", "vm", p=0)
        self.pairs = []
        for i in range(3):
            fails = list(dict.fromkeys(self.failure() for _ in range(self.rng.randint(1, 3))))
            wiped = [x for x in fails if x in self.parts and self.odds(0.2)]
            held = [r for r, mode in self.roles if mode in ("alone", "block", "consensus", "one")]
            bad = self.some(held, 1) if held and self.odds(0.2) else []
            for name, more in ((f"Out{i}", []), (f"Worse{i}", [self.failure()])):
                now = [x for x in fails if x not in wiped]
                now += [x for x in more if x not in fails]
                now = [f"after({x}, 4m)" if x == now[0] and i == 2 else x for x in now]
                self.say(name, "Scenario", fails=f"[{', '.join(now)}]" if now else None,
                         destroys=f"[{', '.join(wiped)}]" if wiped else None,
                         corrupts=f"[{', '.join(bad)}]" if bad else None, maxDetection="1h" if bad else None)
            self.pairs.append((f"Out{i}", f"Worse{i}"))
        self.say("Apart", "Scenario", fails="[Idle]")

    def questions(self, n):
        rng, out = self.rng, []
        for who, data in self.aims:
            place = rng.choice(self.sql[data] * 3 + [None])
            out.append(f'can({who}, "{rng.choice(["read", "write", "delete"])}", {data})' + (f".from({place})" if place else ""))
        for _ in range(n):
            who = rng.choice(self.sets * 3 + self.runners * 2)
            if self.odds(0.15):
                what = ("hold", rng.choice([s for s in self.sets if s != who]))
            else:
                what = (rng.choice(["read", "write", "delete"]), rng.choice(self.targets * 4 + self.secrets + self.keys))
            place = f".from({rng.choice(self.nets)})" if self.odds(0.7) else ""
            out.append(f'can({who}, "{what[0]}", {what[1]}){place}')
        return list(dict.fromkeys(out))

    def text(self, checks):
        return "\n".join(self.lines + [f"override {x} {{ requires: {r} }}" for x, r in self.over] + checks) + "\n"


def usable_way(lang, c, lines):
    """The sets that the way of a `met` names, and are not usable."""
    out = lang.outage(c["during"], True)
    sets = [w for line in lines for w in re.findall(r"\bSet\d+\b", line)]
    return sorted({s for s in sets if not lang.usable(s, out, True)})


def one(args):
    binary, seed, readings, keep = args
    rng = random.Random(seed)
    plain = seed % 5 == 0
    m, count, bad = Model(rng, plain), Counter(), []
    plains = m.questions(8)
    checks = [f"{c}.during({s})" for c in plains for pair in m.pairs for s in pair]
    if plain:
        checks += plains + [f"{c}.during(Apart)" for c in plains]
    # The independent word on what is down: a service, and a set that needs the same.
    extra = []
    for x in m.needed:
        extra += [f'const Svc{x}: Service = {{ label: "s", requires: [{x}] }}',
                  f'const Needs{x}: PermissionSet = {{ label: "n", allow: [delete(Idle)], trusts: [], requires: [{x}] }}']
        checks += [f'can(Needs{x}, "delete", Idle).during({s})' for pair in m.pairs for s in pair]
    text = m.text(extra + checks + [f"survives(Svc{x}, {s})" for x in m.needed for pair in m.pairs for s in pair])
    with tempfile.TemporaryDirectory() as d:
        path = L.written(d, "\n".join(x for x in text.splitlines() if not x.startswith("survives")) + "\n")
        # The checks of the services stand in the file that the binary reads, and the other loader knows no Service.
        base = os.path.join(d, "base.infra")
        at = base if os.path.exists(base) else path
        with open(at) as f:
            whole = f.read()
        services = [x for x in whole.splitlines() if x.startswith("const Svc")]
        lang = None
        for keeps in (False, True):
            if keeps:
                with open(at, "w") as f:
                    f.write(whole)
                with open(path, "a") as f:
                    f.write("".join(x + "\n" for x in text.splitlines() if x.startswith("survives")))
            else:
                with open(at, "w") as f:
                    f.write("\n".join(x for x in whole.splitlines() if x not in services) + "\n")
                lang = S.Language(L.load(path))
        r = L.subprocess.run([binary, "verify", path], capture_output=True, text=True)
        if keep:
            shutil.copytree(d, os.path.join(keep, f"during{seed}"), dirs_exist_ok=True)
    errors = re.findall(r"error\[(\w+)\]: (.*)", r.stdout + r.stderr)
    if errors or r.returncode not in (0, 1, 2):
        count["refused"] += 1
        return count, [], [f"seed {seed}: {errors[:1] or r.stderr[:300]}"]
    seen = L.answers(r.stdout)
    survives = dict(re.findall(r"^(survives\(\w+, \w+\)): (met|unmet)", r.stdout, re.M))
    got = {}
    asked = lang.m.checks
    for c in asked:
        text_, during = c["text"], c.get("during")
        if L.printed(c) not in seen:
            bad.append(f"seed {seed}: {text_} is not answered")
            continue
        verdict, _, lines = seen[L.printed(c)]
        got[text_] = verdict
        want = lang.can(c)
        doubts = set(lang.doubts)
        count["asked"] += 1
        count[f"{'during' if during else 'plain'} {want}"] += 1
        if want != verdict:
            bad.append(f"seed {seed}: {text_}: want {want}, the binary gives {verdict}")
            continue
        if not during:
            continue
        for kind in {d[0] for d in doubts}:
            count[f"rests on {kind}, {want}"] += 1
        if rng.random() < 0.25:
            count["brute"] += 1
            # With few marks, every settling of these as well.
            few = len(lang.marks()) <= 3
            count["brute, with every settling of the marks"] += few and bool(lang.marks())
            if lang.can(c, brute=True if few else "outage") != want:
                bad.append(f"seed {seed}: {text_}: the extremes do not answer for every settling")
        if verdict == "met":
            wrong = usable_way(lang, c, lines)
            count["chain"] += 1
            if wrong:
                bad.append(f"seed {seed}: {text_}: the way names {wrong}, not usable")
        for line in lines:
            why = re.search(r" while (.*) (?:is|are) down$", line)
            if why:
                count["down"] += 1
                bad += laid_on(lang, c, why.group(1).split(", "), line, seed)
        if readings and rng.random() < 0.3:
            for x in READINGS:
                other = S.Language(lang.m, x)
                now = other.can(c)
                count[f"reading {x}"] += now != want
                count[f"reading {x}: {want} to {now}"] += now != want
    for x in m.needed:
        for pair in m.pairs:
            for s in pair:
                v, alive = got.get(f'can(Needs{x}, "delete", Idle).during({s})'), survives.get(f"survives(Svc{x}, {s})")
                if alive is None:
                    bad.append(f"seed {seed}: survives(Svc{x}, {s}) is not answered")
                elif v == "not decided":
                    count[f"survives {alive}, not decided"] += 1
                    # What the import does not show can only take away.
                    if alive == "unmet":
                        bad.append(f"seed {seed}: {x} does not survive {s}, and the check is not decided")
                else:
                    count[f"survives {alive}"] += 1
                    if v != alive:
                        bad.append(f"seed {seed}: survives(Svc{x}, {s}) is {alive}, and the set that needs it {v}")
    for c in plains:
        for s, worse in m.pairs:
            a, b = got.get(f"{c}.during({s})"), got.get(f"{c}.during({worse})")
            if a and b:
                count["worse"] += 1
                count["worse, lower"] += RANK[b] < RANK[a]
                if RANK[b] > RANK[a]:
                    bad.append(f"seed {seed}: {c}: {a} during {s}, {b} during {worse}")
        if plain:
            count["apart"] += 1
            if got.get(c) != got.get(f"{c}.during(Apart)"):
                bad.append(f"seed {seed}: {c}: {got.get(c)}, and {got.get(f'{c}.during(Apart)')} during Apart")
    return count, bad, []


def laid_on(lang, c, names, line, seed):
    """What is wrong with laying an `unmet` on `names` being down, from the places that the line names."""
    kind = type(lang.m)
    of = kind.positions
    here = re.search(r" from (.*) while ", line)
    places = None
    if here:
        places = []
        for x in here.group(1).split(", "):
            places += [S.ELSEWHERE] if x == "elsewhere" else [x[:-len(" itself")]] if x.endswith(" itself") else of(lang.m, x)

    class Without(S.O.Outage):
        up_again = ()

        def __init__(self, *args):
            super().__init__(*args)
            self.stopped -= set(self.up_again)

    def works(up):
        Without.up_again = up
        lang.outage = lambda s, strict: Without(lang.m.facts, s, lambda d: lang.known(d, strict), lang.x)
        if places:
            kind.positions = lambda self, origin: places
        try:
            return lang.can(c) != "unmet"
        finally:
            del lang.outage
            kind.positions = of
    if not works(names):
        return [f"seed {seed}: {c['text']}: with {names} up it does not work either"]
    less = [n for n in names if works([x for x in names if x != n])]
    return [f"seed {seed}: {c['text']}: {less} of {names} need not be up"] if less else []


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("count", type=int, nargs="?", default=300)
    p.add_argument("seed", type=int, nargs="?", default=1)
    p.add_argument("--jobs", type=int, default=6)
    p.add_argument("--readings", action="store_true")
    p.add_argument("--keep")
    a = p.parse_args()
    if a.keep:
        os.makedirs(a.keep, exist_ok=True)
    total, bad, refused = Counter(), [], []
    work = [(os.path.abspath(a.binary), s, a.readings, a.keep) for s in range(a.seed, a.seed + a.count)]
    with ProcessPoolExecutor(a.jobs) as ex:
        for count, wrong, no in ex.map(one, work, chunksize=4):
            total += count
            bad += wrong
            refused += no
    for k, v in sorted(total.items()):
        print(f"  {k}: {v}")
    for b in bad[:25]:
        print(f"  FAIL {b}")
    for b in refused[:5]:
        print(f"  refused: {b}")
    if a.readings:
        for x in READINGS:
            if not total[f"reading {x}"]:
                print(f"  no model catches the reading {x}")
    # A run that the binary mostly refuses checks nothing.
    few = total["refused"] * 5 > a.count
    print(f"during.py: {a.count} models from seed {a.seed}, {total['asked']} checks, {total['refused']} models refused, differences {len(bad)}")
    return 1 if bad or few else 0


if __name__ == "__main__":
    sys.exit(main())
