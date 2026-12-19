"""P44 oracle: permission sets and the damage of a stolen credential (docs/permissions.md).

Written before the implementation, from the design memo alone, and independent of it: no solver,
no shared code. It generates random small models (permission sets with allow and deny
statements over names, roles and patterns, conditions on source networks, `trusts`, components
that run as sets, compute a write takes over, escalation chains and cycles), computes by an
explicit fixpoint the damage of every set and the verdict of every `cannot`, and compares them
with `infracle compromise`. Each counterexample chain the CLI prints is replayed step by step
against the rules of the memo.

It also computes, for each model, the answers under eight broken readings of the rules (the
mutants of the memo's acceptance, and a granted set keeping its denies) and counts the models where each would differ: a mutant that
differs on no model could not be caught by this oracle.

Run: python3 prototype/permissions/oracle.py BINARY [count] [seed]
Exit 0 when every model agrees.
"""

import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter

DATA = ("read", "write", "delete")
ESC = ("assume", "pass", "grant")
ACTIONS = DATA + ESC + ("any",)
VERB = {"read": "reads", "write": "writes", "delete": "deletes",
        "assume": "assumes", "pass": "passes", "grant": "grants"}
ELSEWHERE = "elsewhere"

COMPONENT_NAMES = ["DbA", "DbB", "DbC", "AppA", "AppB", "FnA", "FnB", "LogA", "Bucket", "Jobs"]
SET_NAMES = ["Admin", "AdminRo", "App", "AppDeploy", "Ci", "CiRunner", "Deployer", "Ops",
             "Reader", "Writer"]
ROLE_NAMES = ["Orders", "Logs"]
NETWORK_NAMES = ["Internet", "Corp", "Vpc", "Private", "Office"]
PATTERNS = ["*", "Db*", "App*", "Fn?", "*A", "?dmin*", "App?", "*Ro", "Ci*", "Zz*", "D*B",
            "*e*", "Log?"]


def glob(pattern, value):
    """`*` any run (the empty one too), `?` one character, case-sensitive, the whole value."""
    rx = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(rx, value) is not None


# ---------------------------------------------------------------------------------------------
# The model

class Model:
    def __init__(self):
        self.networks = {}      # name -> parent name or None
        self.components = {}    # name -> dict(type, compromisable, runs_as, roles)
        self.roles = {}         # name -> [component names]
        self.sets = {}          # name -> dict(allow, deny, trusts)
        self.checks = []        # dict(subject, action, target, target_is_pattern, origin)

    def descendants(self, n):
        out = set()
        for m in self.networks:
            at, hops = m, 0
            while at is not None and hops <= len(self.networks):
                if at == n:
                    out.add(m)
                    break
                at, hops = self.networks[at], hops + 1
        return out

    def positions(self, origin):
        if origin is None:
            return sorted(self.networks) + [ELSEWHERE]
        return sorted(self.descendants(origin))

    def compute(self, c):
        comp = self.components[c]
        if comp["compromisable"] is not None:
            return comp["compromisable"]
        return comp["type"] in ("vm", "container", "function")


def applies(action):
    """The kinds an action's targets are matched against."""
    if action in DATA:
        return {"component"}
    if action in ESC:
        return {"set"}
    return {"component", "set"}


def kind(m, name):
    if name in m.components:
        return "component"
    if name in m.sets:
        return "set"
    if name in m.roles:
        return "role"
    raise KeyError(name)


class Semantics:
    """The rules of the memo, with switches that break them one at a time."""

    def __init__(self, m, mutant=None):
        self.m = m
        self.mutant = mutant

    def expand(self, targets, action):
        kinds = applies(action)
        out = set()
        for t, is_pattern in targets:
            if is_pattern and self.mutant != "literal":
                if "component" in kinds:
                    out |= {c for c in self.m.components if glob(t, c)}
                if "set" in kinds:
                    out |= {s for s in self.m.sets if glob(t, s)}
            elif is_pattern:
                # the mutant: the pattern is a name, and matches only a declaration so named
                if t in self.m.components or t in self.m.sets:
                    out.add(t)
            elif t in self.m.roles:
                out |= set(self.m.roles[t])
            else:
                out.add(t)
        return out

    def covers(self, stmt, action, x):
        if stmt["action"] != action and not (stmt["action"] == "any" and
                                            kind(self.m, x) in applies(action)):
            return False
        return x in self.expand(stmt["targets"], stmt["action"])

    def cond_true(self, stmt, p):
        if self.mutant == "conditions":
            return True
        for word, nets in stmt["conds"]:
            inside = p != ELSEWHERE and any(p in self.m.descendants(n) for n in nets)
            if word == "from" and not inside:
                return False
            if word == "notFrom" and inside:
                return False
        return True

    def perm_at(self, s, action, x, p, granted):
        st = self.m.sets[s]
        allowed = any(self.covers(a, action, x) and self.cond_true(a, p) for a in st["allow"])
        # A granted set may do anything, and its own denies no longer hold: whoever may attach a
        # policy may detach one too (docs/permissions.md, Decision 4 as the user took it).
        if s in granted and self.mutant != "grant":
            if self.mutant != "grant-keeps-deny":
                return True
            allowed = True
        if not allowed:
            return False
        if self.mutant == "deny":
            return True
        return not any(self.covers(d, action, x) and self.cond_true(d, p) for d in st["deny"])

    def permits(self, s, action, x, positions, granted):
        return any(self.perm_at(s, action, x, p, granted) for p in positions)

    def closure(self, start, positions):
        """Held sets and granted sets at the fixpoint, and the number of rounds it took."""
        held, granted = set(start), set()
        rounds = 0
        while True:
            new_held, new_granted = set(held), set(granted)
            for s in held:
                for t in self.m.sets:
                    trusts = self.m.sets[t]["trusts"]
                    trusted = trusts is None or s in trusts or self.mutant == "trust"
                    if trusted and self.permits(s, "assume", t, positions, granted):
                        new_held.add(t)
                    if self.permits(s, "pass", t, positions, granted):
                        new_held.add(t)
                    if self.permits(s, "grant", t, positions, granted):
                        new_granted.add(t)
                for c, comp in self.m.components.items():
                    if (self.mutant != "takeover" and comp["runs_as"] and self.m.compute(c)
                            and self.permits(s, "write", c, positions, granted)):
                        new_held |= set(comp["runs_as"])
            if new_held == held and new_granted == granted:
                return held, granted, rounds
            held, granted = new_held, new_granted
            rounds += 1
            if self.mutant == "one-round" and rounds == 1:
                return held, granted, rounds

    def damage(self, start, positions):
        held, granted, rounds = self.closure(start, positions)
        dmg = {a: sorted(c for c in self.m.components
                         if any(self.permits(s, a, c, positions, granted) for s in held))
               for a in DATA}
        return sorted(held), dmg, rounds

    def start(self, subject):
        if subject in self.m.sets:
            return {subject}
        return set(self.m.components[subject]["runs_as"])

    def goal_targets(self, check):
        t, pattern = check["target"], check["target_is_pattern"]
        if check["action"] == "hold":
            if pattern:
                return {s for s in self.m.sets if glob(t, s)}
            return {t}
        if pattern:
            return {c for c in self.m.components if glob(t, c)}
        if t in self.m.roles:
            return set(self.m.roles[t])
        return {t}

    def verdict(self, check):
        positions = self.m.positions(check["origin"])
        held, dmg, _ = self.damage(self.start(check["subject"]), positions)
        targets = self.goal_targets(check)
        if check["action"] == "hold":
            reached = bool(targets & set(held))
        else:
            acts = DATA if check["action"] == "any" else (check["action"],)
            reached = any(c in dmg[a] for a in acts for c in targets)
        return "unmet" if reached else "met"


# ---------------------------------------------------------------------------------------------
# Random models

def random_model(rng):
    m = Model()
    for name in rng.sample(NETWORK_NAMES, rng.randint(1, 4)):
        parent = rng.choice([None] + list(m.networks)) if m.networks and rng.random() < 0.6 else None
        m.networks[name] = parent
    for name in rng.sample(COMPONENT_NAMES, rng.randint(2, 6)):
        m.components[name] = {
            "type": rng.choice(["vm", "function", "container", "rdbms", "s3", "queue", None]),
            "compromisable": rng.choice([None, None, None, True, False]),
            "runs_as": [], "roles": []}
    for name in rng.sample(ROLE_NAMES, rng.randint(0, 2)):
        members = rng.sample(sorted(m.components), rng.randint(1, min(3, len(m.components))))
        m.roles[name] = members
        for c in members:
            m.components[c]["roles"].append(name)
    set_names = rng.sample(SET_NAMES, rng.randint(2, 6))
    for name in set_names:
        m.sets[name] = {"allow": [], "deny": [], "trusts": None}
    nets = sorted(m.networks)

    def statement(deny):
        action = rng.choice(ACTIONS if not deny else ACTIONS + ("any", "delete"))
        kinds = applies(action)
        pool = []
        if "component" in kinds:
            pool += [(c, False) for c in m.components] + [(r, False) for r in m.roles]
        if "set" in kinds:
            pool += [(s, False) for s in m.sets]
        targets = []
        for _ in range(rng.choice([1, 1, 1, 2])):
            t = (rng.choice(PATTERNS), True) if rng.random() < 0.35 else rng.choice(pool)
            if t not in targets:
                targets.append(t)
        conds = []
        for _ in range(rng.choice([0, 0, 0, 1, 1, 2])):
            word = rng.choice(["from", "notFrom"])
            conds.append((word, rng.sample(nets, rng.randint(1, min(2, len(nets))))))
        return {"action": action, "targets": targets, "conds": conds}

    for name in set_names:
        st = m.sets[name]
        st["allow"] = [statement(False) for _ in range(rng.randint(0, 4))]
        st["deny"] = [statement(True) for _ in range(rng.choice([0, 0, 1, 1, 2]))]
        r = rng.random()
        if r < 0.15:
            st["trusts"] = []
        elif r < 0.55:
            st["trusts"] = rng.sample(set_names, rng.randint(1, min(3, len(set_names))))
    for c, comp in m.components.items():
        if rng.random() < 0.6:
            comp["runs_as"] = rng.sample(set_names, rng.randint(1, min(2, len(set_names))))
    for _ in range(rng.randint(1, 4)):
        subject = rng.choice(set_names + sorted(m.components))
        action = rng.choice(["read", "write", "delete", "any", "hold", "hold"])
        if action == "hold":
            if rng.random() < 0.3:
                target, pattern = rng.choice(PATTERNS), True
            else:
                target, pattern = rng.choice(set_names), False
        elif rng.random() < 0.3:
            target, pattern = rng.choice(PATTERNS), True
        else:
            target, pattern = rng.choice(sorted(m.components) + sorted(m.roles)), False
        origin = rng.choice(nets) if rng.random() < 0.4 else None
        m.checks.append({"subject": subject, "action": action, "target": target,
                         "target_is_pattern": pattern, "origin": origin})
    return m


def text(m):
    lines = []
    for n, parent in m.networks.items():
        part = f", partOf: {parent}" if parent else ""
        lines.append(f'const {n}: Network = {{ label: "{n.lower()}"{part} }}')
    for r in m.roles:
        lines.append(f'const {r}: Role = {{ label: "{r.lower()}" }}')

    def stmt(s):
        args = ", ".join(f'"{t}"' if p else t for t, p in s["targets"])
        conds = "".join(f".{w}({', '.join(ns)})" for w, ns in s["conds"])
        return f"{s['action']}({args}){conds}"

    for name, st in m.sets.items():
        fields = [f'label: "{name.lower()}"']
        if st["allow"]:
            fields.append(f"allow: [{', '.join(stmt(s) for s in st['allow'])}]")
        if st["deny"]:
            fields.append(f"deny: [{', '.join(stmt(s) for s in st['deny'])}]")
        if st["trusts"] is not None:
            fields.append(f"trusts: [{', '.join(st['trusts'])}]")
        lines.append(f"const {name}: PermissionSet = {{ {', '.join(fields)} }}")
    for c, comp in m.components.items():
        fields = [f'label: "{c.lower()}"', 'scope: "global"']
        if comp["type"]:
            fields.append(f'type: "{comp["type"]}"')
        if comp["compromisable"] is not None:
            fields.append(f"compromisable: {str(comp['compromisable']).lower()}")
        if comp["runs_as"]:
            fields.append(f"runsAs: [{', '.join(comp['runs_as'])}]")
        if comp["roles"]:
            fields.append(f"fulfils: [{', '.join(comp['roles'])}]")
        lines.append(f"const {c}: Component = {{ {', '.join(fields)} }}")
    for ch in m.checks:
        lines.append(check_text(ch))
    return "\n".join(lines) + "\n"


def check_text(ch):
    target = f'"{ch["target"]}"' if ch["target_is_pattern"] else ch["target"]
    origin = f".from({ch['origin']})" if ch["origin"] else ""
    return f'cannot({ch["subject"]}, "{ch["action"]}", {target}){origin}'


def check_line(ch):
    target = f'"{ch["target"]}"' if ch["target_is_pattern"] else ch["target"]
    origin = f" from {ch['origin']}" if ch["origin"] else ""
    return f'cannot({ch["subject"]}, "{ch["action"]}", {target}){origin}'


# ---------------------------------------------------------------------------------------------
# The CLI output

def parse(out):
    """The set blocks and the `cannot` blocks of `infracle compromise`."""
    sets, checks = {}, []
    lines = out.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        mset = re.match(r'^permission set (\w+) "', line)
        if mset:
            block = {}
            i += 1
            while i < len(lines) and lines[i].startswith("  "):
                key, _, rest = lines[i].strip().partition(": ")
                block[key] = [] if rest == "none" else rest.split(", ")
                i += 1
            sets[mset.group(1)] = block
            continue
        mcheck = re.match(r"^(cannot\(.*\)(?: from \w+)?): (met|unmet)$", line)
        if mcheck:
            chain = []
            i += 1
            while i < len(lines) and lines[i].startswith("  "):
                chain.append(lines[i].strip())
                i += 1
            checks.append((mcheck.group(1), mcheck.group(2), chain))
            continue
        i += 1
    return sets, checks


def replay(m, sem, ch, chain):
    """Replay one counterexample against the rules; the reason it is wrong, or None."""
    positions = m.positions(ch["origin"])
    subject = ch["subject"]
    held = {subject} if subject in m.sets else set()
    granted = set()
    targets = sem.goal_targets(ch)
    steps = list(chain)
    reached = False

    def request_ok(s, action, x, at):
        if s not in held:
            return f"{s} is not held"
        conditional = any(sem.covers(st, action, x) and st["conds"]
                          for st in m.sets[s]["allow"] + m.sets[s]["deny"])
        if at is None:
            if conditional:
                return f"{s} {action} {x}: a condition covers it, and no `from` is printed"
            if not sem.permits(s, action, x, positions, granted):
                return f"{s} may not {action} {x}"
            return None
        if at not in positions:
            return f"{at} is no position of the attacker"
        if not sem.perm_at(s, action, x, at, granted):
            return f"{s} may not {action} {x} from {at}"
        return None

    def done():
        if ch["action"] == "hold":
            return bool(targets & held)
        return reached

    if ch["action"] == "hold" and subject in m.sets and subject in targets:
        return None if not steps else "a hold of the subject prints no step"
    k = 0
    while k < len(steps):
        line = steps[k]
        mr = re.match(r"^(\w+) runs as (.+)$", line)
        if mr:
            c, names = mr.group(1), mr.group(2).split(", ")
            if c != subject or k != 0:
                return f"`{line}` is not the start of a component subject"
            if names != sorted(names) or not set(names) <= set(m.components[c]["runs_as"]):
                return f"`{line}`: not the sets {c} runs as"
            held |= set(names)
            k += 1
            continue
        ms = re.match(r"^(\w+) (assumes|passes|grants|reads|writes|deletes) (\w+)"
                      r"(?: from (\w+))?$", line)
        if not ms:
            return f"cannot read step `{line}`"
        s, verb, x, at = ms.groups()
        action = {v: a for a, v in VERB.items()}[verb]
        why = request_ok(s, action, x, at)
        if why:
            return why
        if action == "assume":
            trusts = m.sets[x]["trusts"]
            if trusts is not None and s not in trusts:
                return f"{x} does not trust {s}"
            held.add(x)
        elif action == "pass":
            held.add(x)
        elif action == "grant":
            granted.add(x)
        elif action == "write" and k + 1 < len(steps) and steps[k + 1].startswith(f"{x} runs as "):
            names = steps[k + 1][len(f"{x} runs as "):].split(", ")
            if not m.compute(x):
                return f"{x} cannot be taken over"
            if names != sorted(set(m.components[x]["runs_as"])):
                return f"`{steps[k + 1]}`: not every set {x} runs as"
            held |= set(names)
            k += 1
        if action in DATA and x in targets and (ch["action"] in (action, "any")):
            reached = True
        k += 1
    if not done():
        return "the chain does not reach the goal"
    return None


# ---------------------------------------------------------------------------------------------

MUTANTS = ["deny", "literal", "one-round", "conditions", "trust", "grant", "grant-keeps-deny", "takeover"]


def expected(m, mutant=None):
    sem = Semantics(m, mutant)
    blocks = {}
    for s in m.sets:
        held, dmg, _ = sem.damage({s}, m.positions(None))
        blocks[s] = {"holds": held, **dmg}
    verdicts = [(check_line(ch), sem.verdict(ch)) for ch in m.checks]
    return blocks, verdicts


def coverage(m, counts):
    sem = Semantics(m)
    rounds = max(sem.damage({s}, m.positions(None))[2] for s in m.sets)
    if rounds >= 3:
        counts["fixpoint needs 3 or more rounds"] += 1
    # a cycle of assume or pass among sets that no start reaches is fine; count any cycle
    edges = {s: set() for s in m.sets}
    for s in m.sets:
        for t in m.sets:
            if any(sem.covers(a, act, t) for a in m.sets[s]["allow"] for act in ("assume", "pass")):
                edges[s].add(t)
    for s in m.sets:
        seen, todo = set(), list(edges[s])
        while todo:
            t = todo.pop()
            if t == s:
                counts["escalation graph has a cycle"] += 1
                break
            if t not in seen:
                seen.add(t)
                todo.extend(edges[t])
        else:
            continue
        break
    if any(len(Semantics(m).expand([(p, True)], st["action"])) > 1
           for x in m.sets.values() for st in x["allow"] + x["deny"]
           for p, is_p in st["targets"] if is_p):
        counts["a pattern matches two names or more"] += 1


def run(binary, count, seed):
    rng = random.Random(seed)
    diffs = 0
    counts = Counter()
    decides = Counter()
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(count):
            m = random_model(rng)
            path = os.path.join(tmp, f"m{i}.infra")
            with open(path, "w") as f:
                f.write(text(m))
            r = subprocess.run([binary, "compromise", path], capture_output=True, text=True)
            want_blocks, want_verdicts = expected(m)
            got_blocks, got_checks = parse(r.stdout)
            problems = []
            if got_blocks != want_blocks:
                for s in sorted(set(want_blocks) | set(got_blocks)):
                    if want_blocks.get(s) != got_blocks.get(s):
                        problems.append(f"set {s}: want {want_blocks.get(s)}, got {got_blocks.get(s)}")
            got_verdicts = [(line, v) for line, v, _ in got_checks]
            if got_verdicts != want_verdicts:
                problems.append(f"verdicts: want {want_verdicts}, got {got_verdicts}")
            else:
                sem = Semantics(m)
                for ch, (_, v, chain) in zip(m.checks, got_checks):
                    if v == "met" and chain:
                        problems.append(f"{check_line(ch)}: met with a chain")
                    if v == "unmet":
                        why = replay(m, sem, ch, chain)
                        if why:
                            problems.append(f"{check_line(ch)}: chain {chain}: {why}")
                        else:
                            counts["chains replayed"] += 1
                            if len(chain) >= 3:
                                counts["chains of 3 steps or more"] += 1
            want_code = 1 if any(v == "unmet" for _, v in want_verdicts) else 0
            if r.returncode != want_code:
                problems.append(f"exit {r.returncode}, want {want_code}")
            if problems:
                diffs += 1
                if diffs <= 5:
                    print(f"--- model {i} (seed {seed})\n{text(m)}{r.stdout}{r.stderr}")
                    for p in problems:
                        print("  " + p)
            coverage(m, counts)
            base = (want_blocks, want_verdicts)
            for mutant in MUTANTS:
                if expected(m, mutant) != base:
                    decides[mutant] += 1
    print(f"models {count}, seed {seed}: diffs {diffs}")
    for k, v in sorted(counts.items()):
        print(f"  coverage: {k}: {v}")
    for k in MUTANTS:
        print(f"  a mutant ({k}) would change the answer of {decides[k]} models")
    return diffs


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    sys.exit(1 if run(binary, count, seed) else 0)


if __name__ == "__main__":
    main()
