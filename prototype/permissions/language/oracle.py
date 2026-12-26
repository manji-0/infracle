"""Random models for the questions of docs/permission-questions.md (P52), against today's binary where it
can answer and against every world where it cannot.

Run: python3 prototype/permissions/language/oracle.py BINARY [count] [seed]

Each model is a random P51 model (../compute/oracle.py) with networks, firewalls, relays and channels on
its components, marks on some statements, and some `requires`. What must hold:

  today      every `cannot` and `resistsCompromise` of today, with its minimal sets, is the binary's
             answer for the model as `cannot` reads the marks: the new rules change no old sentence
  worlds     `can` by the two extreme worlds is `can` by every world, a component of unknown account in
             each account included
  sound      `can` met implies that the binary says `unmet` to the same `cannot`
  pattern    a pattern is `unmet` exactly when the binary says `unmet` to one of its subjects
  both       `both` is `unmet` exactly when the binary says `unmet` to each of its deeds
  besides    `.besides` is `unmet` exactly when the binary says `unmet` to one of the sets left
  join       the permission half of the join, asked of the binary as one component that runs as
             everything the attacker holds and sends from one network that is all of its places
  wider      a joined check is never `met` where the plain one is `unmet`; with nothing to gain, equal
"""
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


def one(args):
    binary, seed = args
    rng = random.Random(seed)
    m = base(rng)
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


def main():
    binary = os.path.abspath(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 400
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 4242
    count, wrong = Counter(), []
    with ProcessPoolExecutor(4) as pool:
        for c, w in pool.map(one, [(binary, seed * 100003 + i) for i in range(n)], chunksize=5):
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
    idle = [k for k in needed if not count[k]]
    print(f"oracle.py: differences {len(wrong)}, rules never tried {idle or 'none'}: {'ok' if not wrong and not idle else 'FAIL'}")
    sys.exit(1 if wrong or idle else 0)


if __name__ == "__main__":
    main()
