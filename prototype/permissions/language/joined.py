"""The checks that join the permissions with the network (docs/permission-questions.md, Implemented (P52e)): the binary
on random models against semantics.py, which tries every set of holes.

Run: python3 prototype/permissions/language/joined.py BINARY [count] [seed] [--jobs N] [--one SEED] [--keep DIR] [--readings | --reading NAME...]

Each model is a random P51 model (../compute/oracle.py) with networks, route tables, NATs, links of every type, firewalls,
relays that keep the source or pass it through, and channels. What must hold:

  verdict    `cannot(...).withFootholds(n)`, `resistsCompromise(...).withPermissions()` and `resistsCompromise(...)` get the
             verdict of semantics.py, which asks each set of at most n holes. One model in four asks all compute, the
             others what the attacker comes near of
  subjects   a pattern lists who semantics.py says reaches the target
  sets       the minimal compromise sets are those of semantics.py
  chain      the holes that are printed are as few as can be, and each line of the chain is one that the rules allow with
             these holes, once the lines before it are; the last one is the target; the components named as run without a
             hole are those the chain takes over so
  doubt      a `not decided` names components that no network has; with what it names alone open the check is unmet, and
             with one channel or function fewer it is not
  more       a target that n holes reach is reached with n + 1
  plain      a `resistsCompromise` that is unmet is unmet with permissions
  zero       a `cannot` that is unmet, with `.from` or without, is unmet with footholds 0
  bare       without a set the minimal sets with and without permissions are the same
  grown      one statement that allows, one `runsAs` or one network more never makes an unmet check met
  toward     one more channel, sender, relay, `sendersUnread` or mark of an import, or one claim fewer, never moves a
             verdict toward `met`, but for the two cases that `EXEMPT` counts (docs/callers.md, Implemented (P54a))

Most models have what docs/callers.md adds: functions of an import on a network or on none, APIs, relays that a message gets
to, relays that call, senders that are not read, and claims. In some a relay calls a function, and only from the function
does one get any further.

`--readings` counts for each rejected reading of the join, or `--reading NAME` for one, the models in which it changes a verdict.
"""
import argparse
import copy
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import load as L  # noqa: E402
import semantics as S  # noqa: E402

# Another directory has an `oracle.py` too.
R = S.module("p52_oracle", "oracle.py")
C = S.C
JOIN = list(S.MUTANTS)[list(S.MUTANTS).index("position-not-gained"):]
VERB = {"reads": "read", "writes": "write", "deletes": "delete", "assumes": "assume", "passes": "pass", "grants": "grant", "revokes": "revoke"}


def model(rng):
    """A model, and the routes and links that `R.text` does not know."""
    m = R.base(rng)
    R.network(rng, m)
    comps = sorted(m.components)
    for c in comps:
        comp = m.components[c]
        comp.pop("terraform", None)
        if comp.get("forwards_to"):
            comp[rng.choice(["keeps_source", "passthrough", "plain"])] = True
        if comp["type"] in ("s3", "secret") and rng.random() < 0.6:
            comp["attaches"] = []
    more = {n: "" for n in m.networks}
    links, extra = {}, []
    if rng.random() < 0.7:
        for n in ("Den", "Porch", "Yard"):
            m.networks[n] = "Vpc" if n != "Yard" and "Vpc" in m.networks and rng.random() < 0.4 else None
            more[n] = ""
        for c in rng.sample(comps, len(comps) // 2):
            if m.components[c].get("attaches"):
                m.components[c]["attaches"] = [rng.choice(["Den", "Den", "Porch", "Yard"])]
        m.components["Nat"] = blank("nat", ["Den", "Porch"])
        m.components["Igw"] = blank("igw", ["Porch", "Internet"])
        for f in m.firewalls:
            all_, allows = m.firewalls[f]
            if not all_ and rng.random() < 0.4:
                allows.append(rng.choice(["Nat", "Den", "Porch"]))
        for i in range(rng.randint(1, 2)):
            a, b = rng.sample(["Den", "Porch", "Yard", "Internet"], 2)
            links[f"Link{i}"] = (rng.choice(["peering", "vpn", "directconnect", None]), a, b)
        for n in ("Den", "Porch", "Yard", "Internet"):
            hops = [x for x, (_, a, b) in links.items() if n in (a, b)]
            hops += [c for c in ("Nat", "Igw") if n in m.components[c]["attaches"] and (n, c) != ("Porch", "Nat")]
            routes = {}
            if hops and rng.random() < 0.85:
                routes["default"] = rng.choice(hops)
            for to in ("Den", "Yard"):
                if hops and to != n and rng.random() < 0.4 and to not in ancestors(m, n):
                    routes[to] = rng.choice(hops)
            if routes:
                more[n] = ", routes: { " + ", ".join(f"{k}: {v}" for k, v in routes.items()) + " }"
    compute = [c for c in comps if m.compute(c) and not m.components[c].get("delivers_to")]
    if len(compute) > 1 and rng.random() < 0.5:  # one behind the other
        line = rng.sample(compute, min(3, len(compute)))
        for before, c in zip([None, *line], line):
            m.firewalls[f"Fw{c}"] = (before is None, [before] if before else [])
            m.components[c].update(guarded_by=[f"Fw{c}"], attaches=["Internet"], shareable=False, code_from=[])
        # What only the last of them may touch, and somebody who may do nothing.
        plain = {"account": None, "anyone": False, "created_by": [], "policies": [], "deny": [], "trust_accounts": []}
        shape = m.sets[sorted(m.sets)[0]]
        m.sets["Nobody"] = {**copy.deepcopy(shape), **{k: v for k, v in plain.items() if k in shape}, "allow": [], "trusts": []}
        where = [("from", [rng.choice(["Internet", "Office"])])] if rng.random() < 0.3 and "Office" in m.networks else []
        m.sets["Keeper"] = {**copy.deepcopy(m.sets["Nobody"]), "allow": [{"action": "delete", "targets": [("Vault", False)], "conds": where}]}
        m.components["Vault"] = blank("s3", [])
        m.components[line[-1]]["runs_as"] = ["Keeper"]
        if len(line) > 2 and rng.random() < 0.6:  # the last one behind a relay that keeps the source, on a network of its own
            m.networks["Cell"] = None
            more["Cell"] = ""
            m.roles["Pool"] = [line[-1]]
            m.components[line[-1]].update(attaches=["Cell"], roles=[*m.components[line[-1]]["roles"], "Pool"])
            m.components["Lb"] = {**blank("alb", ["Internet", "Cell"]), "forwards_to": ["Pool"], rng.choice(["keeps_source", "keeps_source", "passthrough", "plain"]): True}
    for x, (kind, a, b) in links.items():
        extra.append(f'const {x}: Link = {{ label: "l"' + (f', type: "{kind}"' if kind else "") + f", between: [{a}, {b}] }}")
    if rng.random() < 0.75:
        calls(rng, m)
    return m, more, extra


def written(comp, fields):
    """`comp` with `fields` as text, which `R.text` does not know."""
    comp.setdefault("says", {}).update(fields)
    return comp


def calls(rng, m):
    """Functions, and what calls them."""
    nets, before = sorted(m.networks), sorted(m.components)
    account = lambda: rng.choice([None, *sorted(m.accounts)])
    guard = lambda: rng.choice([["Shut"], ["Shut"], ["FwA"], ["FwB"], []])
    m.firewalls["Shut"] = (False, [])
    fns = [f"Lam{i}" for i in range(rng.choice([1, 1, 2]))]
    m.roles["Lams"] = list(fns)
    for f in fns:
        on = rng.random() < 0.55
        kind = rng.choice(["function", "function", "function", "container", "vm"])
        comp = m.components[f] = {**blank(kind, [rng.choice(nets)] if on else []), "account": account()}
        comp["guarded_by"] = guard() if on or rng.random() < 0.15 else []
        if m.sets and rng.random() < 0.7:
            comp["runs_as"] = [rng.choice(sorted(m.sets))]
        made = {"function": "aws_lambda_function", "container": rng.choice(["google_cloud_run_v2_service", "aws_ecs_service", "google_cloud_run_v2_job"]),
                "vm": rng.choice(["aws_lambda_function", "aws_instance"])}[kind]
        how = rng.choice(["marked", "address", "both", "both", "hand"])
        if how in ("marked", "both"):
            written(comp, {"marked": "true"})
        if how in ("address", "both"):
            written(comp, {"terraform": f'"{made}.{f.lower()}"'})
        if how != "hand" and rng.random() < 0.35:
            written(comp, {"noUnseenCallers": rng.choice(["true", "true", "false"])})
    m.calls_seen = {a for a in m.accounts if rng.random() < 0.35}

    def senders(comp):
        comp["senders"] = rng.choice([None, [], [], rng.sample(before + fns, 1), rng.sample([*before, "Lams"], 2)])
        if comp["senders"] is not None and rng.random() < 0.35:
            written(comp, {"sendersUnread": "true"})
        return comp
    relay = lambda to, nets: {**blank("alb", nets), "forwards_to": to, "guarded_by": guard(), rng.choice(["keeps_source", "passthrough", "plain", "plain"]): True}
    olds = sorted(set(m.roles) - {"Lams"})
    if rng.random() < 0.6:  # what is behind a relay on a network
        behind = ["Lams"] if rng.random() < 0.3 or not olds else [rng.choice(olds)]
        m.roles["Taps"] = ["Tap"]
        m.components["Tap"] = relay(behind, [rng.choice(nets)] if rng.random() < 0.75 else [])
    ways = ["Lams"] + [r for r in ("Taps",) if r in m.roles]
    for q in ["Api"] + ["Hook"] * (rng.random() < 0.4):
        if rng.random() < 0.8:
            m.components[q] = senders({**blank("gateway", []), "delivers_to": rng.sample(ways + olds[:1], 1)})
    if rng.random() < 0.6:  # a balancer with a channel behind it
        m.components["Call"] = senders({**blank("call", []), "delivers_to": [rng.choice(ways)]})
        if rng.random() < 0.6:
            m.components["Call"]["senders"] = []
        m.roles["Tg"] = ["Call"] + rng.sample(before, 1) * (rng.random() < 0.3)
        m.components["Bal"] = relay(["Tg"], [rng.choice(nets)] if rng.random() < 0.85 else [])
        m.components["Bal"]["guarded_by"] = rng.choice([["FwB"], ["FwA"], []])
        if rng.random() < 0.3:
            m.components["Call"]["senders"] = ["Bal"]
        if rng.random() < 0.4:  # a machine that passes on, which code can run on
            m.components["Bal"].update(type="vm", guarded_by=rng.choice([["FwB"], []]))
    if m.sets and rng.random() < 0.25:  # two functions, each with the right to what the other may not touch
        shape = m.sets[sorted(m.sets)[0]]
        plain = {"account": None, "anyone": False, "created_by": [], "policies": [], "deny": [], "trust_accounts": [], "allow": [], "trusts": []}
        blankset = lambda **k: {**copy.deepcopy(shape), **{x: v for x, v in plain.items() if x in shape}, **k}
        m.sets.setdefault("Nobody", blankset())
        for i in "PQ":
            m.components[f"Box{i}"] = blank("s3", [])
            m.sets[f"Runs{i}"] = blankset(allow=[{"action": "delete", "targets": [(f"Box{i}", False)], "conds": []}])
            m.roles[f"Two{i}"] = [f"Lam{i}"]
            fn = m.components[f"Lam{i}"] = {**blank("function", [rng.choice(nets)] if rng.random() < 0.7 else []), "guarded_by": ["Shut"],
                                            "runs_as": [f"Runs{i}"], "account": account()}
            if rng.random() < 0.6:
                written(fn, {"marked": "true"})
            else:
                m.components[f"Api{i}"] = written({**blank("gateway", []), "delivers_to": [f"Two{i}"], "senders": []}, {"sendersUnread": "true"})
    if rng.random() < 0.1:  # a function that sends on, as an `override` may say
        senders(m.components[fns[0]])["delivers_to"] = [rng.choice(olds or ways)]
    if rng.random() < 0.3:  # what lets in only the function that a relay calls
        own = [rng.choice(nets)] if rng.random() < 0.8 else []
        fn = m.components["Clerk"] = {**blank("function", own), "guarded_by": rng.choice([["Shut"], ["Shut"], []]) if own else [], "account": account()}
        if rng.random() < 0.85:
            written(fn, {"marked": "true"})
            if rng.random() < 0.8:
                written(fn, {"noUnseenCallers": "true"})
        if rng.random() < 0.15:
            fn["compromisable"] = False
        m.roles["Clerks"] = ["Clerk"]
        m.components["Door"] = {**relay(["Clerks"], [rng.choice(["Internet", rng.choice(nets)])]), "guarded_by": rng.choice([[], ["FwA"], ["FwB"]])}
        m.firewalls["FwTill"] = (False, ["Clerk"])
        m.components["Till"] = {**blank("rdbms", own or [rng.choice(nets)]), "guarded_by": ["FwTill"]}
    for r, cs in m.roles.items():
        for c in cs:
            comp = m.components[c]
            comp["roles"] = [*comp["roles"], r] if r not in comp["roles"] else comp["roles"]


def ancestors(m, n):
    out = []
    while n is not None:
        out.append(n)
        n = m.networks[n]
    return out


def blank(kind, nets):
    return {"type": kind, "compromisable": None, "roles": [], "account": None, "runs_as": [], "attaches": nets}


def text(m, more, extra, checks):
    out = []
    for line in R.text(m, []).splitlines():
        a = re.match(r"const (\w+): Account = ", line)
        if a and a.group(1) in getattr(m, "calls_seen", ()):
            line = line[:-2] + ", noUnseenCallers: true }"
        n = re.match(r"const (\w+): Network = ", line)
        c = re.match(r"const (\w+): Component = ", line)
        if n:
            line = line[:-2] + more.get(n.group(1), "") + " }"
        if c:
            comp = m.components[c.group(1)]
            line = line[:-2] + "".join(f", {k}: {v}" for k, v in comp.get("says", {}).items()) + " }"
            for key, field in (("keeps_source", "keepsSource"), ("passthrough", "passthrough")):
                if comp.get(key):
                    line = line[:-2] + f", {field}: true }}"
        out.append(line)
    return "\n".join(out + extra + checks) + "\n"


def says(c):
    t = L.printed(c)
    if c["kind"] == "resistsCompromise":
        return t.replace(") from ", ").from(").replace(" with permissions", "") + ")" + ".withPermissions()" * bool(c.get("permissions"))
    return L.sentence(c)


def verify(binary, body, keep=None):
    """{printed check: (verdict, why, by, sets, the lines of the chain)}, or the first error."""
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write(body)
    r = subprocess.run([binary, "verify", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    if keep:
        with open(keep, "w") as f:
            f.write(body)
    errors = [x for x in (r.stdout + r.stderr).splitlines() if "error[" in x or "panicked" in x]
    if errors:
        return errors[0]
    out, at = {}, None
    for line in r.stdout.splitlines():
        m = re.match(r"^((?:cannot|resistsCompromise)\(.*): (met|unmet|not decided)(?: \((.*)\))?$", line)
        if m:
            at = out[m.group(1)] = dict(v=m.group(2), why=m.group(3), by=[], sets=[], chain=[])
        elif at and re.match(r"^    \{.*\}$", line):
            at["sets"].append(tuple(x for x in line.strip(" {}").split(", ") if x))
        elif at and line.startswith("  reached by "):
            at["by"] = line[len("  reached by "):].split(", ")
        elif at and line.startswith("  minimal"):
            pass
        elif at and line.startswith("  "):
            at["chain"].append(line.strip())
        else:
            at = None
    return out


class Replay:
    """The attacker that takes one step after another, each checked by semantics.py."""

    def __init__(self, lang, w, check, who, holes, count):
        self.l, self.w, self.sem, self.holes, self.count = lang, w, C.Semantics(w), set(holes), count
        self.on = sorted(w.networks) if check["origin"] is None else w.positions(check["origin"])
        self.places = set(w.positions(check["origin"])) | {x for n in self.on for x in lang.out(n)}
        self.held = {s for s, st in w.sets.items() if st["anyone"]} | ({who} & set(w.sets))
        self.start = lang.start(w, who) if who else set()
        self.owned, self.by_hole, self.free = set(), set(), set()
        self.near, self.channels, self.relays, self.done = set(), set(), {}, set()
        self.granted, self.revoked, self.opened, self.started = {}, set(), set(), False
        if who in w.components:
            self.own(who)

    def own(self, c):
        self.owned.add(c)
        self.places |= {x for n in self.l.nets(c) for x in self.l.out(n)} or set(self.w.positions(None))
        if self.w.components[c].get("delivers_to"):
            self.channels.add(c)

    def meet(self, c, kept, exploited):
        comp = self.w.components[c]
        self.near.add(c)
        if comp.get("forwards_to") and not comp.get("delivers_to"):
            keeps = comp.get("keeps_source") or comp.get("passthrough")
            self.relays.setdefault(c, []).append(frozenset(kept) if keeps else frozenset())
        return not exploited or self.exploit(c)

    def exploit(self, c):
        if c not in self.holes or not self.w.compute(c):
            return False
        self.by_hole.add(c)
        self.own(c)
        return True

    def wrote(self, c):
        self.done.add(("write", c))
        if self.w.components[c].get("delivers_to"):
            self.channels.add(c)
        if self.w.compute(c) and c not in self.owned:
            self.free.add(c)
            self.own(c)

    def member(self, roles, c):
        return any(c in self.w.roles[r] for r in roles or ())

    def place(self, name, by):
        if name is None:
            return sorted(self.places)
        p = S.ELSEWHERE if name == "elsewhere" else name
        if by == "compute that is started":
            return [p] if self.started else []
        if by and (by not in self.owned or self.l.nets(by) and p not in {x for n in self.l.nets(by) for x in self.l.out(n)}):
            return []
        self.count["chain: a place that was gained"] += bool(by)
        return [p] if p in self.places else []

    def step(self, line):
        l, w = self.l, self.w
        line, exploited = re.subn(r", which is exploited$", "", line)
        m = re.match(r"^(.+) connects to (\w+)$", line)
        if m:
            a, c = m.groups()
            started = re.match(r"^compute started on (\w+)$", a)
            if started:
                if not self.started:
                    return False
                a = started.group(1)
            elif a == "compute that is started":
                self.count["chain: compute that is started connects"] += 1
                return self.started and l.started_reaches(c) and self.meet(c, (), exploited)
            elif a not in self.on and a not in self.owned:
                return False
            return l.reached_from(a, None, c) and self.meet(c, {a}, exploited)
        m = re.match(r"^(\w+) forwards to (\w+)$", line)
        if m:
            r, c = m.groups()
            if w.components[c].get("delivers_to"):
                self.channels.add(c)
                self.count["chain: a relay calls"] += 1
                return (r in self.relays or r in self.owned) and c in l.forwarded(w, r)
            if l.called(c) and c in l.forwarded(w, r) and r in self.relays:
                self.count["chain: a relay calls a function"] += 1
                self.near.add(c)
                if w.components[c].get("forwards_to"):
                    keeps = w.components[c].get("keeps_source") or w.components[c].get("passthrough")
                    self.relays.setdefault(c, []).append(frozenset({S.UNSAID} if keeps else ()))
                return not exploited or self.exploit(c)
            for kept in self.relays.get(r, ()):
                if self.member(w.components[r]["forwards_to"], c) and l.reached_from(r, kept, c):
                    self.count["chain: through a relay by a source it kept"] += not l.reached_from(r, frozenset(), c)
                    self.count["chain: by a source that a message does not say"] += S.UNSAID in kept and not l.reached_from(r, frozenset(kept) - {S.UNSAID}, c)
                    return self.meet(c, {*kept, r}, exploited)
            return False
        m = re.match(r"^(\w+) puts a message in (\w+)$", line)
        if m:
            x, q = m.groups()
            named = w.components[q]["senders"]
            self.count["chain: code on a relay calls"] += named is not None and q in l.forwarded(w, x) and not any(x in w.roles.get(s, [s]) for s in named)
            self.channels.add(q)
            return bool(w.components[q].get("delivers_to")) and (
                named is None and (x in self.on or x in self.owned) or x in self.owned and q in l.forwarded(w, x) or x in self.owned and any(x in w.roles.get(s, [s]) for s in named or ()))
        m = re.match(r"^(\w+) calls (\w+)$", line)
        if m:
            r, c = m.groups()
            self.count["chain: code on a relay calls a function"] += 1
            self.near.add(c)
            if w.components[c].get("forwards_to"):
                keeps = w.components[c].get("keeps_source") or w.components[c].get("passthrough")
                self.relays.setdefault(c, []).append(frozenset({S.UNSAID} if keeps else ()))
            return r in self.owned and l.called(c) and c in l.forwarded(w, r) and (not exploited or self.exploit(c))
        m = re.match(r"^the message gets to (\w+)$", line)
        if m:
            self.count["chain: a message runs a function that sends on"] += 1
            return m.group(1) in self.channels and w.compute(m.group(1)) and self.exploit(m.group(1))
        m = re.match(r"^(\w+) delivers to (\w+)$", line)
        if m:
            q, c = m.groups()
            if q not in self.channels or not self.member(w.components[q]["delivers_to"], c):
                return False
            comp = w.components[c]
            self.near.add(c)
            if comp.get("delivers_to"):
                self.channels.add(c)
            elif comp.get("forwards_to"):
                self.count["chain: a message for a relay"] += 1
                self.relays.setdefault(c, []).append(frozenset({S.UNSAID} if comp.get("keeps_source") or comp.get("passthrough") else ()))
            self.count["chain: a message"] += 1
            return not exploited or self.exploit(c)
        m = re.match(r"^(\w+) runs as (.*)$", line)
        if m:
            self.held |= set(w.components[m.group(1)]["runs_as"])
            return m.group(1) in self.owned and set(m.group(2).split(", ")) == set(w.components[m.group(1)]["runs_as"])
        m = re.match(r"^(\w+) unlocks (.*)$", line)
        if m:
            self.held |= set(m.group(2).split(", "))
            return (("read", m.group(1)) in self.done or m.group(1) in self.owned) and \
                set(m.group(2).split(", ")) == set(w.components[m.group(1)]["unlocks"])
        m = re.match(r"^(\w+) takes its code from (\w+)$", line)
        if m:
            c, x = m.groups()
            self.wrote(c)
            return (("write", x) in self.done or x in self.owned) and x in w.components[c]["code_from"]
        m = re.match(r"^(\w+) is encrypted with (\w+), so its data is lost$", line)
        if m:
            c, k = m.groups()
            self.done.add(("delete", c))
            return (("delete", k) in self.done or k in self.owned) and k in [x for x, _ in w.components[c]["encrypted_with"]]
        m = re.match(r"^the code on (\w+) (\w+) it$", line)
        if m:
            self.done.add((VERB[m.group(2)], m.group(1)))
            self.count["chain: the code on a component does the deed to it"] += 1
            return m.group(1) in self.owned
        m = re.match(r"^(\w+) creates (\w+)$", line)
        if m:
            return m.group(1) in w.sets[m.group(2)]["created_by"]
        m = re.match(r"^(\w+) admits (\w+)$", line)
        if m:
            return any(m.group(2) == t for st in w.components[m.group(1)]["admits"] for t, _ in st["targets"])
        place = r"(?: from (\w+)(?: \(([^)]*)\))?)?"
        m = re.match(rf"^(a principal outside|\w+) ({'|'.join(VERB)}) (\w+){place}(?:, decrypting with (\w+){place})?$", line)
        return bool(m) and self.deed(*m.groups())

    def deed(self, who, verb, x, at, by, key, key_at, key_by):
        w, sem, state = self.w, self.sem, (self.granted, self.revoked, self.opened)
        act, places = VERB[verb], self.place(at, by)
        outside = who == "a principal outside"
        if not outside and who not in self.held or not places:
            return False
        who = C.D.OUTSIDER if outside else who
        if x in w.components:
            if not sem.does(who, act, x, places, state):
                return False
            keys = w.components[x].get("encrypted_with") or []
            if act == "read" and keys and all(caller for _, caller in keys):
                if key not in [k for k, _ in keys]:
                    return False
                if key not in self.owned and not sem.does(who, "read", key, self.place(key_at, key_by), state):
                    return False
                self.count["chain: a key on an owned component"] += key in self.owned
            if act == "grant":
                self.opened.add(x)
            elif act == "write":
                self.wrote(x)
            else:
                self.done.add((act, x))
            return True
        if act == "assume":
            self.held.add(x)
            return sem.assumes(who, x, places, state)
        if not sem.permits(who, act, x, places, state):
            return False
        if act == "pass":
            self.held.add(x)
            self.started = True
            self.places |= set(w.positions(None))
        elif act == "grant" and x in w.sets:
            self.granted.setdefault(x, set()).add(("set", w.sets[x]["account"]))
        elif act == "grant":
            self.granted.setdefault(who, set()).add(("account", x))
        else:
            self.revoked.add(x)
        return True

    def ends(self, c):
        """Whether the target of the check is reached."""
        if c["kind"] == "resistsCompromise":
            ts = self.l.targets(c)
            return bool(ts & (self.near | self.channels)) or any((a, t) in self.done or t in self.owned for a in S.DATA for t in ts)
        for d in self.l.deeds(c):
            ts = self.l.targets(d)
            if d["action"] == "hold":
                out = self.start | {t for t, _ in c.get("besides", ())} if d["target_is_pattern"] else set()
                if not (ts - out) & self.held:
                    return False
            elif not any((a, t) in self.done or t in self.owned for a in (S.DATA if d["action"] == "any" else (d["action"],)) for t in ts):
                return False
        return True


def replays(lang, w, c, who, got, count):
    chain = got["chain"]
    if not chain or not chain[0].startswith("exploited: "):
        return "no holes"
    holes = [x for x in chain[0][len("exploited: "):].split(", ") if x != "none"]
    rest, named = chain[1:], []
    if rest and rest[0].startswith("runs the attacker's code without a hole: "):
        named = rest[0].split(": ")[1].split(", ")
        rest = rest[1:]
    r = Replay(lang, w, c, who, holes, count)
    for line in rest:
        if not r.step(line):
            return f"the step `{line}`"
    if r.by_hole != set(holes):
        return "a hole that is not used"
    if r.free != set(named):
        return f"named {named}, taken over {sorted(r.free)}"
    count["chain: a takeover without a hole"] += bool(named)
    count["chain: several holes"] += len(holes) > 1
    return None if r.ends(c) else "the end"


def questions(rng, m):
    sets, comps, nets = sorted(m.sets), sorted(m.components), sorted(m.networks)
    where = lambda: rng.choice([None, "Internet"] + nets)
    out = []
    for i in range(5):
        c = {"kind": "cannot", "origin": where(), "footholds": rng.choice([0, 1, 1, 2])}
        if i == 4 and sets:
            c.update(subject=rng.choice(["*", "*", "A*", "*er"]), subject_is_pattern=True)
            if rng.random() < 0.5:
                c["except"] = [(s, False) for s in rng.sample(sets, 1)]
        else:
            c.update(subject=rng.choice(sets + comps), subject_is_pattern=False)
        if rng.random() < 0.2:
            c["both"] = [R.deed(rng, m), R.deed(rng, m)]
        elif rng.random() < 0.15:
            c.update(action="hold", target="*", target_is_pattern=True)
            if rng.random() < 0.5:
                c["besides"] = [(s, False) for s in rng.sample(sets, 1)]
        else:
            c.update(R.deed(rng, m))
            if c["action"] in S.DATA and rng.random() < 0.15:
                c["action"] = "any"
        out.append(c)
    if "Vault" in m.components:
        out[0] = {"kind": "cannot", "origin": rng.choice([None, "Internet"]), "footholds": rng.choice([1, 2, 3]), "subject": "Nobody",
                  "subject_is_pattern": False, "action": "delete", "target": "Vault", "target_is_pattern": False}
    relay = m.components.get("Bal", {})
    if relay.get("type") == "vm" and rng.random() < 0.6:  # the code on a machine that passes on
        out[2] = {"kind": "cannot", "origin": rng.choice([None, "Internet"]), "footholds": rng.choice([1, 2]), "subject": "Bal",
                  "subject_is_pattern": False, "action": "delete", "target": "Lams", "target_is_pattern": False}
    if "BoxP" in m.components:
        deeds = [{"action": "delete", "target": f"Box{i}", "target_is_pattern": False} for i in "PQ"]
        out[1] = {"kind": "cannot", "origin": rng.choice([None, "Internet"]), "footholds": rng.choice([1, 2, 2, 3]), "subject": "Nobody",
                  "subject_is_pattern": False, "both": deeds}
    for i in range(3):
        t = "Vault" if i == 0 and "Vault" in m.components else "Till" if i == 1 and "Till" in m.components else rng.choice(comps + sorted(m.roles))
        at = m.components["Door"]["attaches"][0] if t == "Till" and rng.random() < 0.6 else rng.choice(["Internet"] + nets)
        out.append({"kind": "resistsCompromise", "action": "any", "target": t, "target_is_pattern": False, "n": rng.choice([0, 1, 1, 2]),
                    "origin": at, "permissions": True})
    return out


def relatives(checks):
    """Each check beside the ones it is compared with."""
    out = []
    for c in checks:
        if c["kind"] == "cannot":
            plain = {k: v for k, v in c.items() if k != "footholds"}
            out.append((c, [dict(c, footholds=c["footholds"] + 1), dict(plain, footholds=0), plain]))
        else:
            out.append((c, [dict(c, n=c["n"] + 1), dict(c, permissions=False)]))
    return out


def grown(rng, m):
    """A copy with one thing more, which gives the attacker something or nothing: a statement that allows, a set that a
    component runs as, or a network it is on when it is on one; then the kind, and the component. Not a network more on
    a NAT or a gateway: a NAT on two private networks and one it leaves by is another route table, and no right."""
    g = copy.deepcopy(m)
    kind = rng.choice(["allow", "runs_as", "attaches"])
    comps, x = [c for c in sorted(g.components) if c not in ("Nat", "Igw")], None
    if kind == "allow":
        s = g.sets[rng.choice(sorted(g.sets))]
        t = rng.choice(comps)
        s["allow"] = s["allow"] + [{"action": rng.choice(S.DATA), "targets": [(t, False)], "conds": []}]
    elif kind == "runs_as":
        x = rng.choice(comps)
        g.components[x]["runs_as"] = sorted({*g.components[x]["runs_as"], rng.choice(sorted(g.sets))})
    else:
        on = [c for c in comps if g.components[c].get("attaches")]
        if not on:
            return None, kind, x
        x = rng.choice(on)
        g.components[x]["attaches"] = sorted({*g.components[x]["attaches"], rng.choice(sorted(g.networks))})
    return g, kind, x


def called_more(rng, m):
    """A copy with one way more to call or to send, or one claim fewer: (the copy, what)."""
    g = copy.deepcopy(m)
    g.calls_seen = set(getattr(m, "calls_seen", ()))
    comps = sorted(g.components)
    channels = [c for c in comps if g.components[c].get("delivers_to")]
    says = lambda k, v: [c for c in comps if g.components[c].get("says", {}).get(k) == v]
    ways = ["channel"] * bool(g.roles) + ["sender", "unread", "relay calls"] * bool(channels) + ["relay"] * bool(g.roles)
    ways += ["claim gone"] * bool(says("noUnseenCallers", "true")) + ["claim of an account gone"] * 3 * bool(g.calls_seen)
    fns = [c for c in comps if g.components[c]["type"] == "function" and not g.components[c].get("says", {}).get("marked")]
    ways += ["marked"] * bool(fns)
    if not ways:
        return g, None
    kind = rng.choice(ways)
    if kind == "channel":
        g.components["Zc"] = {**blank("gateway", []), "delivers_to": [rng.choice(sorted(g.roles))], "senders": rng.choice([None, [], [rng.choice(comps)]])}
    elif kind == "sender":
        d = g.components[rng.choice(channels)]
        if d["senders"] is not None:
            d["senders"] = None if rng.random() < 0.3 else sorted({*d["senders"], rng.choice(comps)})
            if d["senders"] is None:
                d.get("says", {}).pop("sendersUnread", None)
    elif kind == "unread":
        d = g.components[rng.choice(channels)]
        if d["senders"] is not None:
            written(d, {"sendersUnread": "true"})
    elif kind == "relay calls":  # one relay more in front of a channel
        g.roles["Zr"] = [rng.choice(channels)]
        g.components[g.roles["Zr"][0]]["roles"] = [*g.components[g.roles["Zr"][0]]["roles"], "Zr"]
        g.components["Zl"] = {**blank("alb", [rng.choice(sorted(g.networks))]), "forwards_to": ["Zr"]}
    elif kind == "relay":  # one more on a network, which connects
        g.components["Zl"] = {**blank("alb", [rng.choice(sorted(g.networks))]), "forwards_to": [rng.choice(sorted(g.roles))]}
    elif kind == "claim gone":
        del g.components[rng.choice(says("noUnseenCallers", "true"))]["says"]["noUnseenCallers"]
    elif kind == "claim of an account gone":
        g.calls_seen.discard(rng.choice(sorted(g.calls_seen)))
    else:
        written(g.components[rng.choice(fns)], {"marked": "true"})
    return g, kind


EXEMPT = ("what somebody wrote has its first caller, who says how it is entered", "a relay or a caller says that no route is missing")


def exempt(before, after, m, kind):
    """Which of the two cases may move a verdict from `not decided` to `met`: both are about a reason that said that something
    was not written, and it now is."""
    why = before["why"] or ""
    if before["v"] != "not decided" or after["v"] != "met":
        return None
    if "to no network" in why and kind == "channel":
        named = why.split("; ")[-1].split(" attach")[0].split(", ")
        fed = {c for d in m.components.values() for r in d.get("delivers_to") or [] for c in m.roles[r]}
        # Not of what an import wrote.
        if why.startswith("the target") or any(x not in fed and not m.components[x].get("says") for x in named if x in m.components):
            return EXEMPT[0]
    if "origin" in why and kind in ("relay", "relay calls", "channel", "sender"):
        return EXEMPT[1]
    return None


def reason(why):
    """The channels, the called parts and the parts on no network that a reason names."""
    out = {"unread": [], "called": [], "loose": []}
    for part in why.split("; "):
        for key, words in (("unread", r"^the senders of (.*) are not all read$"), ("called", r"^(.*) may have callers that the model does not name$"),
                           ("loose", r"^(.*) attach(?:es)? to no network$")):
            m = re.match(words, part)
            if m:
                out[key] = m.group(1).split(", ")
                break
        else:
            return None
    return out


def aside(c, x, before, after):
    """Whether one set more on the component `x` takes away what the check asks: a pattern asks of a component only when
    it matches every set of it, and a "hold" with a pattern leaves out what the subject holds from the start."""
    if c["kind"] != "cannot":
        return False
    if c.get("subject_is_pattern") and not set(before.subjects(c)) <= set(after.subjects(c)):
        return True
    asked = after.subjects(c) if c.get("subject_is_pattern") else [c["subject"]]
    return x in asked and any(d["action"] == "hold" and d["target_is_pattern"] for d in before.deeds(c))


def one(args):
    binary, seed, keep, readings = args
    rng = random.Random(seed)
    m, more, extra = model(rng)
    count, wrong = Counter(), []
    checks = questions(rng, m)
    pairs = relatives(checks)
    asked = {says(x): x for c, rel in pairs for x in (c, *rel)}
    body = text(m, more, extra, list(asked))
    got = verify(binary, body, keep and os.path.join(keep, f"joined-{seed}.infra"))
    if isinstance(got, str):
        if "panicked" in got:
            return count, [("panic", seed, got)]
        count["a model that is refused"] += 1
        return count, wrong
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write(body)
    loaded = L.load(f.name)
    os.unlink(f.name)
    lang = S.Language(loaded)
    lang.near_alone = seed % 4 != 0
    w = lang.wide()

    def hold(name, ok, *why):
        count[name] += 1
        if not ok:
            wrong.append((name, seed, why))
    binary_says = lambda c: got[L.printed(c)]
    for c, rel in pairs:
        b = binary_says(c)
        v = lang.verdict(c)
        kind = c["kind"] if c["kind"] == "cannot" else "resistsCompromise"
        why = "" if b["v"] != "not decided" else ", no way from the origin" if "origin" in b["why"] else ", a component on no network" \
            if "to no network" in b["why"] else ", a call"
        count[f"{kind} {b['v']}{why}"] += 1
        settled(lang, c, b, hold, count)
        hold("verdict", b["v"] == v, says(c), b["v"], v)
        if b["v"] != v:
            continue
        who = c.get("subject")
        if kind == "cannot" and c["subject_is_pattern"]:
            hold("subjects", b["by"] == lang.reached_by(c), says(c), b["by"])
            who = b["by"][0] if b["by"] else None
        if kind == "resistsCompromise":
            hold("sets", sorted(b["sets"]) == sorted(lang.minimal_sets(c)), says(c), b["sets"], lang.minimal_sets(c))
        if b["v"] == "unmet":
            bad = replays(lang, w, c, who, b, count)
            hold("chain", bad is None, says(c), bad, b["chain"])
            used = b["chain"][0].count(",") + ("none" not in b["chain"][0])
            fewer = dict(c, footholds=used - 1) if kind == "cannot" else dict(c, n=used - 1)
            if used:
                hold("chain", lang.reached_by(dict(fewer, subject=who, subject_is_pattern=False)) == [] if kind == "cannot" else not any(
                    len(s) < used for s in b["sets"]), says(c), "fewer holes are enough")
        # The relations.
        reached = b["v"] == "unmet"
        hold("more", not reached or binary_says(rel[0])["v"] == "unmet", says(c))
        if kind == "cannot":
            hold("zero", binary_says(rel[2])["v"] != "unmet" or binary_says(rel[1])["v"] == "unmet", says(rel[1]))
            count["zero: unmet with footholds 0 alone"] += binary_says(rel[2])["v"] == "met" and binary_says(rel[1])["v"] == "unmet"
        else:
            p = binary_says(rel[1])
            hold("verdict", p["v"] == lang.verdict(rel[1]), says(rel[1]), p["v"], lang.verdict(rel[1]))
            hold("plain", p["v"] != "unmet" or reached, says(c))
            count["plain: unmet with permissions alone"] += p["v"] == "met" and reached
            settled(lang, rel[1], p, hold, count)
            if c["target"] == "Till":  # that the relay calls the function, and does not connect to it, decides the check
                other = S.Language(loaded, "relay-connects-to-a-function")
                other.near_alone = lang.near_alone
                count["joined: past a function that a relay calls"] += reached and other.verdict(c) != b["v"]
                count["plain: past a function that a relay calls"] += p["v"] == "unmet" and other.verdict(rel[1]) != p["v"]
            count["plain: a call"] += p["v"] == "not decided" and ("callers" in p["why"] or "senders" in p["why"])
            if p["sets"] or p["v"] != "not decided":
                hold("sets", sorted(p["sets"]) == sorted(lang.minimal_sets(rel[1])), says(rel[1]), p["sets"], lang.minimal_sets(rel[1]))
    g, kind, x = grown(rng, m)
    if g:
        after = verify(binary, text(g, more, extra, list(asked)))
        if isinstance(after, str):
            count["a grown model that is refused"] += 1
        else:
            count[f"grown: {kind}"] += 1
            for c in checks:
                if kind == "runs_as" and aside(c, x, S.Language(m), S.Language(g)):
                    count["grown: left aside"] += 1
                    continue
                hold("grown", binary_says(c)["v"] != "unmet" or after[L.printed(c)]["v"] == "unmet", kind, says(c))
    g, kind = called_more(rng, m)
    everything = list(asked)
    after = verify(binary, text(g, more, extra, everything)) if kind else "nothing to add to"
    if isinstance(after, str):
        count["a model with one call more that is refused"] += 1
    else:
        count[f"toward: {kind}"] += 1
        order = ("unmet", "not decided", "met")
        for c in asked.values():
            if c["kind"] == "cannot" and "footholds" not in c:
                continue
            old, new = got[L.printed(c)], after[L.printed(c)]
            why = exempt(old, new, m, kind)
            if why:
                count[f"exempt: {why}"] += 1
                continue
            hold("toward", order.index(new["v"]) <= order.index(old["v"]), kind, says(c), old["v"], old["why"], new["v"])
            count[f"toward: {kind} changed a verdict"] += new["v"] != old["v"]
    bare = copy.deepcopy(m)
    bare.sets, bare.policies, bare.guardrails = {}, {}, {}
    for x in bare.components.values():
        x.update(runs_as=[], unlocks=[], code_from=[], encrypted_with=[], shareable=False, admits=None)
    rs = [c for c in checks if c["kind"] == "resistsCompromise"]
    both = [says(dict(c, permissions=p)) for c in rs for p in (True, False)]
    answer = verify(binary, text(bare, more, extra, list(dict.fromkeys(both))))
    if isinstance(answer, str):
        count["a bare model that is refused"] += 1
    else:
        for c in rs:
            a, b = (answer[L.printed(dict(c, permissions=p))] for p in (True, False))
            # A plain check that is not decided searched nothing.
            hold("bare", b["v"] == "not decided" or a["sets"] == b["sets"], says(c), a["sets"], b["sets"])
            count["bare: some set"] += bool(a["sets"])
    if readings:
        for x in readings:
            other = S.Language(loaded, x)
            other.near_alone = True
            count[f"reading {x}"] += any(other.verdict(c) != binary_says(c)["v"] for c in checks)
    return count, wrong


def settled(lang, c, b, hold, count):
    """Whether a reason is true, and names no channel and no called part too many."""
    if b["v"] != "not decided" or b["why"] in ("the origin reaches no component", "the target attaches to no network"):
        return
    named = reason(b["why"])
    hold("doubt", named is not None, says(c), b["why"])
    if named is None:
        return
    opened, loose, w = {*named["unread"], *named["called"]}, set(named["loose"]), lang.wide()
    hold("doubt", not opened & loose and all(not w.components[x].get("attaches") for x in loose), says(c), b["why"])
    hold("doubt", all(w.components[x].get("unread") for x in named["unread"]) and all(map(lang.called, named["called"])), says(c), b["why"])
    whos = lang.subjects(c) if c["kind"] == "cannot" else [None]
    flips = [who for who in whos if lang.needs(c, who, opened, loose)]
    hold("doubt", bool(flips), says(c), b["why"], "and that does not change it")
    if opened:
        # A joined check looks for a way with one fewer among all that is on no network, a plain one among those it names.
        rest = None if c["kind"] == "cannot" or c.get("permissions") else loose
        hold("doubt", any(not any(lang.needs(c, who, opened - {x}, rest) for x in opened) for who in flips), says(c), b["why"], "and one of them is not needed")
        count["doubt: a channel"] += bool(named["unread"])
        count["doubt: a called part"] += bool(named["called"])
        count["doubt: several"] += len(opened) > 1
        count["doubt: with one on no network"] += bool(loose)


NEEDED = ("cannot unmet", "cannot met", "cannot not decided, no way from the origin", "cannot not decided, a component on no network",
          "resistsCompromise unmet", "resistsCompromise met", "resistsCompromise not decided, no way from the origin",
          "resistsCompromise not decided, a component on no network", "subjects", "sets", "chain", "doubt", "more", "plain", "zero", "bare",
          "grown", "chain: a takeover without a hole", "chain: several holes", "chain: a place that was gained", "chain: a message",
          "chain: compute that is started connects", "chain: through a relay by a source it kept", "chain: a key on an owned component",
          "chain: the code on a component does the deed to it", "zero: unmet with footholds 0 alone", "plain: unmet with permissions alone",
          "cannot not decided, a call", "resistsCompromise not decided, a call", "plain: a call", "joined: past a function that a relay calls",
          "plain: past a function that a relay calls", "doubt: a channel", "doubt: a called part",
          "doubt: several", "doubt: with one on no network", "chain: a relay calls", "chain: code on a relay calls", "chain: a relay calls a function", "chain: a message runs a function that sends on", "chain: a message for a relay",
          "chain: by a source that a message does not say", "toward", "toward: channel changed a verdict", "toward: sender changed a verdict",
          "toward: unread changed a verdict", "toward: relay changed a verdict", "toward: relay calls changed a verdict",
          "toward: claim gone changed a verdict", "toward: claim of an account gone changed a verdict", "toward: marked changed a verdict",
          "grown: allow", "grown: runs_as", "grown: attaches", "bare: some set")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("count", type=int, nargs="?", default=300)
    ap.add_argument("seed", type=int, nargs="?", default=5252)
    ap.add_argument("--jobs", type=int, default=10)
    ap.add_argument("--one", type=int)
    ap.add_argument("--keep")
    ap.add_argument("--readings", action="store_true")
    ap.add_argument("--reading", action="append", choices=JOIN, default=[])
    a = ap.parse_args()
    binary = os.path.abspath(a.binary)
    if a.keep:
        os.makedirs(a.keep, exist_ok=True)
    readings = JOIN if a.readings else a.reading
    seeds = [a.one] if a.one is not None else [a.seed * 100003 + i for i in range(a.count)]
    count, wrong = Counter(), []
    with ProcessPoolExecutor(a.jobs) as pool:
        for c, w in pool.map(one, [(binary, s, a.keep, readings) for s in seeds], chunksize=2):
            count += c
            wrong += w
    for k in sorted(count):
        print(f"  {k}: {count[k]}")
    for name, s, why in wrong[:6]:
        print(f"  FAIL {name} (--one {s}): {why}")
    idle = [k for k in NEEDED if not count[k]] + [f"reading {x}" for x in readings if not count[f"reading {x}"]]
    print(f"joined.py: {len(seeds)} models (seed {a.seed}), differences {len(wrong)}, never tried {idle or 'none'}: "
          f"{'ok' if not wrong and not idle else 'FAIL'}")
    sys.exit(1 if wrong or idle and a.one is None else 0)


if __name__ == "__main__":
    main()
