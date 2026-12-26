"""Random models for the questions of docs/permission-questions.md (P52), against the binary where it
can answer and against every world where it cannot.

Run: python3 prototype/permissions/language/oracle.py BINARY [count] [seed] [--forms] [--jobs N] [--keep DIR]
  --forms   only the forms of P52a, asked of the binary: about ten times as many models a minute
  --keep    writes the models of the forms to DIR, for ../perf/smt2_check.py

Each model is a random P51 model (../compute/oracle.py) with networks, firewalls, relays and channels on
its components, marks on some statements, and some `requires`. What must hold:

  today      every `cannot` and `resistsCompromise` of today, with its minimal sets, is the binary's
             answer for the model as `cannot` reads the marks: the new rules change no old sentence
  worlds     `can` by the two extreme worlds is `can` by every world, a component of unknown account in
             each account included
  sound      `can` met implies that the binary says `unmet` to the same `cannot`
  forms      each form of P52a asked of the binary: a pattern with `.except`, `both`, `.besides`, with
             `.from`, roles and patterns. The verdict and the list of who reaches the target are those of
             semantics.py, and the chain is the one that the check of the first of them alone prints
  who        `compromise --who X` lists who semantics.py says reaches X
  pattern    a pattern is `unmet` exactly when the binary says `unmet` to one of its subjects
  both       `both` is `unmet` exactly when the binary says `unmet` to each of its deeds
  besides    `.besides` is `unmet` exactly when the binary says `unmet` to one of the sets left
  join       the permission half of the join, asked of the binary as one component that runs as
             everything the attacker holds and sends from one network that is all of its places
  wider      a joined check is never `met` where the plain one is `unmet`; with nothing to gain, equal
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

C, P = S.C, S.P
MARKS = 5


def base(rng):
    while True:
        m = P.random_model(rng, legacy=False)
        C.D.decorate(rng, m)
        C.D.plant_unlocks(rng, m)
        C.decorate(rng, m)
        if C.acyclic_keys(m):
            return m


def network(rng, m):
    m.networks.setdefault("Internet", None)
    nets, comps = sorted(m.networks), sorted(m.components)
    m.firewalls, m.needs, m.scenarios = {}, {}, {"Lose": rng.sample(comps, rng.randint(1, 2))}
    for f in ("FwA", "FwB"):
        m.firewalls[f] = (rng.random() < 0.2, rng.sample(nets + comps + ["FwA", "FwB"], rng.randint(0, 3)))
        if m.firewalls[f][0]:
            m.firewalls[f] = (True, [])
    roles = sorted(m.roles)
    for c in comps:
        comp = m.components[c]
        if rng.random() < 0.8:
            comp["attaches"] = rng.sample(nets, 1)
        if comp["type"] == "queue" and roles and rng.random() < 0.8:
            comp["delivers_to"] = [rng.choice(roles)]
            comp["senders"] = None if rng.random() < 0.15 else rng.sample(comps, rng.randint(0, 2))
            comp["compromisable"] = None
            continue
        if rng.random() < 0.8:
            comp["guarded_by"] = rng.sample(["FwA", "FwB"], 1)
        if roles and rng.random() < 0.15:
            comp["forwards_to"] = [rng.choice(roles)]
    lost = [c for c in comps if m.components[c]["account"] is None]
    if lost and m.accounts and rng.random() < 0.4:
        m.components[rng.choice(lost)]["terraform"] = True
    for s in m.sets.values():
        if m.roles and rng.random() < 0.3:
            s["requires"] = [rng.choice(roles)]


def mark(rng, m):
    spots = [(d[f], i) for d in m.sets.values() for f in ("allow", "deny") for i in range(len(d[f]))]
    spots += [(d[f], i) for t in (m.policies, m.guardrails) for d in t.values() for f in ("allow", "deny", "ceiling")
              if d.get(f) for i in range(len(d[f]))]
    few = any(d.get("terraform") for d in m.components.values())  # each account is one more world
    for xs, i in rng.sample(spots, min(len(spots), rng.randint(0, 1 if few else MARKS - 2))):
        xs[i]["uncertain"] = True
    left = 1 if few else 2
    for table, f in ((m.sets, "trusts"), (m.components, "unlocks"), (m.components, "runs_as")):
        for d in table.values():
            if left and d.get(f) and rng.random() < 0.15:
                d[f + "?"] = {rng.choice(d[f])}
                left -= 1
    for d in m.components.values():
        keys = [k for k, _ in d.get("encrypted_with") or []]
        if left and keys and rng.random() < 0.3:
            d["encrypted_with"] = [(k, True) for k, _ in d["encrypted_with"]]
            d["caller?"] = {keys[0]}
            left -= 1


def text(w, checks):
    lines = []
    w.checks = []
    for line in C.text(w).splitlines():
        mm = re.match(r"^const (\w+): Component = ", line)
        if mm:
            comp, extra = w.components[mm.group(1)], []
            for key, field in (("attaches", "attaches"), ("guarded_by", "guardedBy"), ("forwards_to", "forwardsTo"),
                               ("delivers_to", "deliversTo")):
                if comp.get(key):
                    extra.append(f"{field}: [{', '.join(comp[key])}]")
            if comp.get("delivers_to") and comp["senders"] is not None:
                extra.append(f"senders: [{', '.join(comp['senders'])}]")
            line = line[:-2] + "".join(", " + x for x in extra) + " }"
        lines.append(line)
    for f, (all_, allows) in w.firewalls.items():
        lines.append(f'const {f}: Firewall = {{ label: "{f.lower()}", ' +
                     ("allowsAll: true" if all_ else f"allows: [{', '.join(allows)}]") + " }")
    return "\n".join(lines + checks) + "\n"


def say(subject, d, origin=None):
    t = f'"{d["target"]}"' if d["target_is_pattern"] else d["target"]
    return f'cannot({subject}, "{d["action"]}", {t})' + (f".from({origin})" if origin else "")


def ask(binary, w, checks):
    """The binary's verdict on each sentence, and the minimal sets of each `resistsCompromise`."""
    checks = list(dict.fromkeys(checks))
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write(text(w, checks))
    r = subprocess.run([binary, "compromise", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    errors = [x for x in (r.stdout + r.stderr).splitlines() if "error[" in x]
    if errors:
        raise AssertionError(f"rejected: {errors[0]}\n{text(w, checks)}")
    got, sets, at = {}, {}, None
    for line in r.stdout.splitlines():
        mm = re.match(r"^((?:cannot|resistsCompromise)\(.*\)(?: from \w+)?): (met|unmet|not decided)", line)
        if mm:
            at = mm.group(1)
            got[at] = mm.group(2)
            sets[at] = []
        elif at and re.match(r"^    \{.*\}$", line):
            sets[at].append(tuple(x for x in line.strip(" {}").split(", ") if x))
        elif not line.startswith(" "):
            at = None
    key = {c: re.sub(r"\.from\((\w+)\)", r" from \1", c) for c in checks}
    return {c: got[key[c]] for c in checks}, {c: sets[key[c]] for c in checks}


def deed(rng, m, hold=True):
    if hold and rng.random() < 0.3:
        return {"action": "hold", "target": rng.choice(sorted(m.sets)), "target_is_pattern": False}
    pattern = rng.random() < 0.2
    return {"action": rng.choice(S.DATA), "target_is_pattern": pattern,
            "target": rng.choice(["*", "Db*", "*A", "Zz*"]) if pattern else rng.choice(sorted(m.components) + sorted(m.roles))}


def together(rng, m):
    """Components that run as several sets, a created or an `anyone` one among them, and at times a wall
    that two sets pass only together. Returns what is behind it."""
    sets, comps = sorted(m.sets), sorted(m.components)
    for c in rng.sample(comps, min(len(comps), rng.randint(0, 2))):
        m.components[c]["runs_as"] = rng.sample(sets, min(len(sets), rng.randint(2, 3)))
    if rng.random() < 0.3:
        plain = [s for s in sets if not m.sets[s]["created_by"] and not m.sets[s]["anyone"]]
        if len(plain) < 2:
            return
        (lift, hold), safe = rng.sample(plain, 2), rng.choice(comps)
        m.guardrails["Wall"] = {"deny": [{"action": "delete", "targets": [(safe, False)], "conds": []}], "ceiling": None,
                                "bounds": [("*", True)], "over": None, "account": None}
        # Nothing else of theirs is in the way, or the wall would rarely decide.
        for s in (lift, hold):
            m.sets[s].update(allow=[], deny=[], policies=[], trusts=[], account=None)
        m.components[safe]["admits"] = None
        C.allow(m, lift, "revoke", "Wall")
        C.allow(m, hold, "delete", safe)
        m.components[rng.choice(comps)]["runs_as"] = [lift, hold]
        return safe


def aim(rng, m, hold):
    """A deed, or with `hold` a `"hold"`, of a name or a pattern."""
    d = deed(rng, m, hold=False)
    if hold:
        d["action"] = "hold"
        d["target_is_pattern"] = rng.random() < 0.6
        d["target"] = rng.choice(PATTERNS) if d["target_is_pattern"] else rng.choice(sorted(m.sets))
    elif rng.random() < 0.15:
        d["action"] = "any"
    return d


PATTERNS = ["*", "*", "*", "Ci*", "A*", "*er", "*e*", "Zz*"]


def form(rng, m):
    """One check in a form of P52a."""
    sets, comps = sorted(m.sets), sorted(m.components)
    c = {"kind": "cannot", "origin": rng.choice([None, None, None] + sorted(m.networks)), "subject_is_pattern": rng.random() < 0.8}
    c["subject"] = rng.choice(PATTERNS) if c["subject_is_pattern"] else rng.choice(sets + comps)
    if c["subject_is_pattern"] and rng.random() < 0.6:
        c["except"] = [(rng.choice(PATTERNS[3:]), True) if rng.random() < 0.3 else (rng.choice(sets), False)
                       for _ in range(rng.randint(1, 3))]
    if not c["subject_is_pattern"] or rng.random() < 0.4:
        c["both"] = [aim(rng, m, rng.random() < 0.3) for _ in range(rng.choice([2, 2, 2, 3]))]
    else:
        c.update(aim(rng, m, rng.random() < 0.4))
    deeds = c.get("both") or [c]
    if any(d["action"] == "hold" and d["target_is_pattern"] for d in deeds) and rng.random() < 0.6:
        c["besides"] = [(s, False) for s in rng.sample(sets, rng.randint(1, min(3, len(sets))))]
    return c


def run(binary, path, *more):
    r = subprocess.run([binary, "compromise", path, *more], capture_output=True, text=True)
    errors = [x for x in (r.stdout + r.stderr).splitlines() if "error" in x]
    if errors or r.returncode not in (0, 1):
        raise AssertionError(f"rejected: {errors[:1]}\n{open(path).read()}")
    return r.stdout


def forms(binary, seed, rng, m, lang, w, count, hold, keep, safe=None):
    checks = [form(rng, m) for _ in range(8)]
    if safe:
        behind = {"action": "delete", "target": safe, "target_is_pattern": False}
        checks[0] = {"kind": "cannot", "subject": "*", "subject_is_pattern": True, "origin": None, **behind}
    want = [lang.reached_by(c) for c in checks]
    alone = [dict(c, subject=by[0], subject_is_pattern=False, **{"except": None}) for c, by in zip(checks, want) if by]
    lines = list(dict.fromkeys(L.sentence(c) for c in checks + alone))
    x = rng.choice(sorted(m.components) + sorted(m.roles) + sorted(m.sets))
    who = {"kind": "cannot", "subject": "*", "subject_is_pattern": True, "origin": None, "target": x, "target_is_pattern": False}
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(keep or d, f"m{seed}.infra")
        with open(path, "w") as f:
            f.write(text(w, lines))
        got = L.answers(run(binary, path))
        listed = dict(re.findall(r"^  (read|write|delete|hold): (.*)$", run(binary, path, "--who", x), re.M))
    for word in ["hold"] if x in m.sets else S.DATA:
        by = lang.reached_by(dict(who, action=word))
        hold("who", listed.get(word) == (", ".join(by) or "none"), x, word, by, listed)
    for c, by in zip(checks, want):
        nothing = ("no such line", None, [])
        v, reached, chain = got.get(L.printed(c), nothing)
        hold("forms", v == ("unmet" if by else "met"), L.sentence(c), v, by)
        subjects = lang.subjects(c)
        if c["subject_is_pattern"]:
            hold("forms", (reached or []) == by, L.sentence(c), reached, by)
        else:
            hold("forms", reached is None, L.sentence(c), reached)
        if by:
            single = dict(c, subject=by[0], subject_is_pattern=False, **{"except": None})
            hold("forms", got.get(L.printed(single), nothing)[2] == chain, L.sentence(c), "another chain than", L.sentence(single))
        tried(count, c, by, subjects, lang, w)


def tried(count, c, by, subjects, lang, w):
    """What the drawn check tries, so that a rule nobody tried fails the run."""
    m, deeds = lang.m, lang.deeds(c)
    out = lambda s: any(S.glob(t, s) if pat else t == s for t, pat in c.get("except") or ())
    parts = ["both" if c.get("both") else "one deed", "pattern" if c["subject_is_pattern"] else "one subject"]
    count[f"form: {', '.join(parts)}: {'unmet' if by else 'met'}"] += 1
    count["form: .besides"] += bool(c.get("besides"))
    count["form: .besides in both"] += bool(c.get("besides") and c.get("both"))
    if c.get("besides"):
        count["form: .besides decides"] += by != lang.reached_by(dict(c, besides=()))
    count["form: a role as the target"] += any(d["target"] in m.roles for d in deeds)
    count["form: from one place"] += c["origin"] is not None
    if not c["subject_is_pattern"]:
        return
    count["form: no subject"] += not subjects
    sets = [s for s in m.sets if S.glob(c["subject"], s)]
    count["form: a created set matches"] += any(m.sets[s]["created_by"] for s in sets)
    count["form: an anyone set is a subject"] += any(m.sets[s]["anyone"] for s in subjects if s in m.sets)
    count["form: a component is a subject"] += any(s in m.components for s in subjects)
    count["form: a component reaches it and no set of its own does"] += any(
        s in m.components and not set(m.components[s]["runs_as"]) & set(by) for s in by)
    count["form: a component on a created set decides"] += any(
        s in m.components and any(m.sets[r]["created_by"] for r in m.components[s]["runs_as"]) for s in by)
    left = lang.reached_by(dict(c, **{"except": ()}))
    count["form: an excepted set reaches it"] += any(out(s) for s in left if s in m.sets)
    count["form: a subject reaches it through an excepted set"] += S.Language(m, "except-cuts-paths").reached_by(c) != by
    count["form: some subjects reach it and some do not"] += 0 < len(by) < len(subjects)
    count["form: with a guardrail"] += bool(w.guardrails)
    count["form: with accounts"] += bool(w.accounts)


def one(args):
    binary, seed, only_forms, keep = args
    rng = random.Random(seed)
    m = base(rng)
    safe = together(rng, m)
    if only_forms:
        m.firewalls, m.needs, m.scenarios = {}, {}, {}
        lang, count, wrong = S.Language(m), Counter(), []

        def hold(name, ok, *why):
            count[name] += 1
            if not ok:
                wrong.append((name, seed, why))
        forms(binary, seed, rng, m, lang, lang.wide(), count, hold, keep, safe)
        return count, wrong
    network(rng, m)
    mark(rng, m)
    lang, count, wrong = S.Language(m), Counter(), []
    w = lang.wide()
    sets, comps, nets = sorted(m.sets), sorted(m.components), sorted(m.networks)
    where = lambda: rng.choice([None, None] + nets)

    def check(kind, d=None, **kw):
        return {"kind": kind, "origin": None, **(d or {}), **kw}
    cans = [check("can", deed(rng, m), subject=rng.choice(sets + comps), origin=where(),
                  during=rng.choice([None, None, "Lose"])) for _ in range(4)]
    who = rng.choice(["*", "*", "Ci*", "A*", "*er"])
    out = [(s, False) for s in rng.sample(sets, rng.randint(0, 2))]
    pattern = check("cannot", deed(rng, m), subject=who, subject_is_pattern=True, origin=where(), **{"except": out})
    both = check("cannot", both=[deed(rng, m), deed(rng, m)], subject=rng.choice(sets + comps), origin=where())
    besides = check("cannot", {"action": "hold", "target": "*", "target_is_pattern": True},
                    subject=rng.choice(sets), besides=out, origin=where())
    plain = check("cannot", deed(rng, m), subject=rng.choice(sets + comps), origin=where())
    joined = dict(plain, footholds=0)
    tight = rng.choice(comps + sorted(m.roles))
    r_plain = check("resistsCompromise", {"action": "any", "target": tight, "target_is_pattern": False},
                    n=rng.randint(0, 2), origin=rng.choice(nets), permissions=False)
    resists = [r_plain, dict(r_plain, permissions=True)]
    r_text = f"resistsCompromise({tight}, {resists[0]['n']}).from({resists[0]['origin']})"
    subjects = lang.subjects(pattern)
    left = [s for s in sets if s not in lang.start(w, besides["subject"]) and (s, False) not in out]
    sentences = ([say(c["subject"], c, c["origin"]) for c in cans + [plain]] +
                 [say(s, pattern, pattern["origin"]) for s in subjects] +
                 [say(both["subject"], d, both["origin"]) for d in both["both"]] +
                 [say(besides["subject"], {"action": "hold", "target": s, "target_is_pattern": False}, besides["origin"])
                  for s in left] + [r_text])
    got, found = ask(binary, w, sentences)

    def hold(name, ok, *why):
        count[name] += 1
        if not ok:
            wrong.append((name, seed, why))
    # today
    hold("today", got[say(plain["subject"], plain, plain["origin"])] == lang.cannot(plain), plain, lang.cannot(plain))
    v = lang.resists(resists[0])
    hold("today", got[r_text] == v and (v == "not decided" or sorted(found[r_text]) == sorted(lang.minimal_sets(resists[0]))),
         r_text, got[r_text], v, found[r_text], lang.minimal_sets(resists[0]))
    count["today: resistsCompromise " + v] += 1
    # worlds and sound
    for c in cans:
        v = lang.can(c)
        count["can " + v] += 1
        hold("worlds", v == lang.can(c, brute=True), c, v)
        if v == "met":
            hold("sound", got[say(c["subject"], c, c["origin"])] == "unmet", c)
        if v == "not decided" and lang.targets(c):
            rests = lang.rests_on(c)
            count["rests on a route" if rests is None else "rests on an account" if isinstance(rests, str)
                  else "rests on marks"] += 1
    # pattern, both, besides
    hit = [s for s in subjects if got[say(s, pattern, pattern["origin"])] == "unmet"]
    count["pattern subjects that are components"] += sum(s in m.components for s in subjects)
    hold("pattern", lang.reached_by(pattern) == hit, pattern, hit)
    v = "unmet" if all(got[say(both["subject"], d, both["origin"])] == "unmet" for d in both["both"]) else "met"
    count["both " + v] += 1
    hold("both", lang.cannot(both) == v, both, v)
    v = "unmet" if any(got[say(besides["subject"], {"action": "hold", "target": s, "target_is_pattern": False},
                               besides["origin"])] == "unmet" for s in left) else "met"
    count["besides " + v] += 1
    hold("besides", lang.cannot(besides) == v, besides, v)
    forms(binary, seed, rng, m, lang, w, count, hold, keep, safe)
    # the join
    a, b = lang.cannot(plain), lang.cannot(joined)
    hold("wider", not (a == "unmet" and b == "met"), plain)
    count["cannot met, joined unmet"] += (a, b) == ("met", "unmet")
    if plain["origin"] is None and plain["subject"] in m.sets:
        count["join: a foothold gains more than every place"] += a != b
    a, b = (lang.resists(r) for r in resists)
    hold("wider", not (a == "unmet" and b == "met"), resists)
    count["resistsCompromise met, joined unmet"] += (a, b) == ("met", "unmet")
    exploited = set(rng.sample(lang.compute(w), min(1, len(lang.compute(w)))))
    origin = rng.choice(nets)
    r = lang.spread(w, origin, {s for s, st in w.sets.items() if st["anyone"]}, exploited)
    if S.ELSEWHERE not in r["positions"] and all(p is None for p in w.networks.values()):
        t = copy.deepcopy(w)
        # One place is that network. Several become the parts of `Site`, which is one place more, since a
        # condition `.notFrom` may hold on it alone: the binary may then reach more, and never less.
        alone = len(r["positions"]) == 1
        site = r["positions"][0] if alone else "Site"
        if not alone:
            t.networks["Site"] = None
            for p in r["positions"]:
                t.networks[p] = "Site"
        t.components["Thief"] = {"type": "saas", "compromisable": False, "roles": [], "account": None,
                                 "runs_as": sorted({s for c in r["owned"] for s in w.components[c]["runs_as"]})}
        sent, want = [], []
        for s in sets:
            sent.append(say("Thief", {"action": "hold", "target": s, "target_is_pattern": False}, site))
            want.append("unmet" if s in r["held"] else "met")
        for act in S.DATA:
            for c in comps:
                sent.append(say("Thief", {"action": act, "target": c, "target_is_pattern": False}, site))
                want.append("unmet" if r["sem"].can(r["held"], act, c, r["positions"], r["state"]) else "met")
        verdicts, _ = ask(binary, t, sent)
        same = [verdicts[x] == y or (not alone and y == "met") for x, y in zip(sent, want)]
        count["join: from one place" if alone else "join: from several"] += 1
        hold("join", all(same), exploited, origin)
        taken = {c for c in w.components if w.compute(c) and verdicts[say("Thief", {
            "action": "write", "target": c, "target_is_pattern": False}, site)] == "unmet"}
        if alone:
            hold("join", taken <= r["owned"], taken, r["owned"])
        count["join: a takeover by permission"] += bool(taken - exploited)
    return count, wrong


FORMS = ("forms", "who", "form: both, one subject: unmet", "form: both, one subject: met", "form: one deed, pattern: unmet",
         "form: one deed, pattern: met", "form: both, pattern: unmet", "form: both, pattern: met", "form: .besides decides",
         "form: .besides in both", "form: a role as the target", "form: from one place", "form: no subject",
         "form: a created set matches", "form: an anyone set is a subject", "form: a component is a subject",
         "form: a component on a created set decides", "form: a component reaches it and no set of its own does", "form: an excepted set reaches it",
         "form: a subject reaches it through an excepted set", "form: some subjects reach it and some do not",
         "form: with a guardrail", "form: with accounts")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("count", type=int, nargs="?", default=400)
    ap.add_argument("seed", type=int, nargs="?", default=4242)
    ap.add_argument("--forms", action="store_true")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--keep")
    a = ap.parse_args()
    binary, n, seed = os.path.abspath(a.binary), a.count, a.seed
    if a.keep:
        os.makedirs(a.keep, exist_ok=True)
    count, wrong = Counter(), []
    with ProcessPoolExecutor(a.jobs) as pool:
        for c, w in pool.map(one, [(binary, seed * 100003 + i, a.forms, a.keep) for i in range(n)], chunksize=5):
            count += c
            wrong += w
    print(f"oracle.py: {n} models (seed {seed})")
    for k in sorted(count):
        print(f"  {k}: {count[k]}")
    for name, s, why in wrong[:5]:
        print(f"  FAIL {name} (model seed {s}): {why}")
    needed = ("today", "worlds", "sound", "pattern", "both", "besides", "join", "wider", "can met", "can not decided",
              "both unmet", "besides met", "rests on marks", "rests on a route", "rests on an account", "pattern subjects that are components",
              "cannot met, joined unmet", "resistsCompromise met, joined unmet", "join: a takeover by permission",
              "join: from several")
    needed = FORMS if a.forms else needed + FORMS
    idle = [k for k in needed if not count[k]]
    print(f"oracle.py: differences {len(wrong)}, rules never tried {idle or 'none'}: {'ok' if not wrong and not idle else 'FAIL'}")
    sys.exit(1 if wrong or idle else 0)


if __name__ == "__main__":
    main()
