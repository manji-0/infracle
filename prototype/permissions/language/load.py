"""Reads the subset of .infra that the permission questions need, with the syntax of
docs/permission-questions.md, on the P51 loader (../compute/load.py).

Run: python3 prototype/permissions/language/load.py FILE.infra          every verdict of the file
     python3 prototype/permissions/language/load.py --core [BINARY]     core.infra, join.infra and
         calls.infra against the verdicts beside their checks; each mutant of semantics.py must change a verdict; with BINARY, every sentence it reads
         must get the same verdict from it, and the same list of who reaches the target. `--asked`
         leaves the rejected readings out, which take two minutes
     python3 prototype/permissions/language/load.py --today BINARY      each form that is no check, alone,
         which the binary must refuse with the diagnostic below, and the sentences that miss a way in
"""
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import semantics as S  # noqa: E402

HERE = S.HERE
P51 = S.module("p51_load_for_p52", "..", "compute", "load.py")
L = P51.P50.L
CHECK = re.compile(r"^(can|cannot|resistsCompromise)\((.*)$")


def calls(text):
    """`f(a, b).g(c)` as [("f", ["a", "b"]), ("g", ["c"])]."""
    out, i = [], 0
    while i < len(text):
        name = re.match(r"\.?(\w+)\(", text[i:])
        assert name, f"not a call: {text[i:]}"
        i += name.end()
        depth, j, q = 1, i, False
        while depth:
            if text[j] == '"':
                q = not q
            elif not q:
                depth += {"(": 1, ")": -1}.get(text[j], 0)
            j += 1
        out.append((name.group(1), L.split(text[i:j - 1])))
        i = j
    return out


def deed(action, arg):
    t, pat = L.target(arg)
    return {"action": action, "target": t, "target_is_pattern": pat}


def check(line):
    (name, args), *chain = calls(line)
    c = {"kind": name, "text": line, "origin": None}
    if name == "resistsCompromise":
        c.update(target=args[0], target_is_pattern=False, action="any", n=int(args[1]), origin="Internet")
    else:
        c["subject"], c["subject_is_pattern"] = L.target(args[0])
        if args[1].startswith("both("):
            c["both"] = [deed(*(lambda f: (f[0], f[1][0]))(calls(a)[0])) for a in calls(args[1])[0][1]]
        else:
            c.update(deed(args[1].strip('"'), args[2]))
    for method, given in chain:
        if method == "from":
            c["origin"] = given[0]
        elif method == "during":
            c["during"] = given[0]
        elif method in ("except", "besides"):
            c[method] = [L.target(x) for x in given]
        elif method == "withFootholds":
            c["footholds"] = int(given[0])
        elif method == "withPermissions":
            c["permissions"] = True
        else:
            raise ValueError(f"no method .{method}")
    return c


def unmark(m):
    """Moves `.uncertain()` and `uncertain(...)` from the parsed text into marks."""
    def statements(xs):
        for s in xs or ():
            if ("uncertain", [""]) in s["conds"]:
                s["conds"].remove(("uncertain", [""]))
                s["uncertain"] = True
    for table, fields in ((m.sets, ("allow", "deny")), (m.policies, ("allow", "deny")),
                          (m.guardrails, ("ceiling", "deny")), (m.components, ("admits",))):
        for d in table.values():
            for f in fields:
                statements(d.get(f))


NAMES = re.compile(r"uncertain\((\w+)\)")


def copies(path, made):
    """The path of a copy of the file at `path`, and of what it extends, with the names in `uncertain(...)` plain, and of one
    with them as they are, both without the checks; and the checks."""
    kept, lines = [], []
    for line in open(path).read().splitlines():
        (lines if CHECK.match(line) else kept).append(line.split(" //")[0] if CHECK.match(line) else line)
    here, texts = os.path.dirname(os.path.abspath(path)), ["\n".join(kept)] * 2
    base = re.search(r'^extends\s+"([^"]+)"', texts[0], flags=re.M)
    if base:
        bases = copies(os.path.join(here, base.group(1)), made)
        texts = [t.replace(base.group(0), f'extends "{b}"', 1) for t, b in zip(texts, bases)]
        lines = bases[2] + lines
    texts[0] = NAMES.sub(r"\1", re.sub(r"uncertain\(caller\((\w+)\)\)", r"\1", texts[0]))
    texts[0] = re.sub(r"\b(?:primary\((\w+)\)|share\((\w+), [\d.]+\))", r"\1\2", texts[0])
    out = []
    for t in texts:
        with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
            f.write(t)
        out.append(f.name)
    made += out
    return (*out, lines)


def load(path):
    made = []
    plain, text, lines = copies(path, made)
    try:
        m = P51.load(plain)
        items, marked = L.decls(plain), L.decls(text)
    finally:
        for f in made:
            os.unlink(f)
    m.firewalls = {}
    # What each declaration writes, with the fields of its `override`, for outage.py.
    m.facts = {}
    for it in marked:
        if it[0] == "const":
            m.facts[it[1]] = (it[2], dict(it[3]), set())
        elif it[0] == "override":
            m.facts[it[1]][1].update(it[2])
            m.facts[it[1]][2].update(it[2])
    # The networks and the firewalls that the import wrote.
    m.imported = {it[1] for it in items if it[0] == "const" and "terraform" in it[-1]} - set(m.components) - set(m.sets)
    for it in items:
        if it[0] != "const":
            continue
        _, name, kind, f = it
        if kind in ("Firewall", "SecurityGroup"):
            m.firewalls[name] = (f.get("allowsAll") == "true", L.lst(f.get("allows", "[]")))
        elif kind in ("Scenario", "Flow", "Link", "Domain"):
            m.components.pop(name, None)
        elif kind == "PermissionSet" and "requires" in m.facts[name][1]:
            m.sets[name]["requires"] = L.lst(m.facts[name][1]["requires"])
    for it in items:
        if it[0] in ("const", "override") and it[1] in m.components:
            if "terraform" in it[-1]:
                m.components[it[1]]["terraform"] = True
            if "marked" in it[-1]:
                m.components[it[1]]["marked"] = it[-1]["marked"]
            if it[0] == "override" and "account" in it[-1]:
                m.components[it[1]]["placed"] = S.generated(m.components[it[1]])
            comp, f = m.components[it[1]], it[-1]
            for field, key in (("attaches", "attaches"), ("guardedBy", "guarded_by"), ("forwardsTo", "forwards_to"),
                               ("deliversTo", "delivers_to")):
                if field in f:
                    comp[key] = L.lst(f[field])
            for field, key in (("keepsSource", "keeps_source"), ("passthrough", "passthrough")):
                if field in f:
                    comp[key] = f[field] == "true"
            if "noUnseenCallers" in f:
                comp["no_unseen_callers"] = f["noUnseenCallers"] == "true"
            says = [x for x in ("senders", "sendersAll", "sendersUnread") if x in f]
            if it[0] == "const" or says:
                if f.get("sendersAll") == "true" or not says:
                    comp["senders"] = None
                elif "senders" in f:
                    comp["senders"] = L.lst(f["senders"])
                elif it[0] == "const" or "sendersAll" in f:
                    comp["senders"] = []
                # Who may send, written by an `override`, is the later word.
                comp["unread"] = f.get("sendersUnread") == "true"
    for it in items:
        for table in (m.sets, m.policies, m.guardrails):
            if it[0] in ("const", "override") and it[1] in table:
                for field in ("terraform", "marked"):
                    if field in it[-1]:
                        table[it[1]][field] = it[-1][field]
    for it in marked:
        if it[0] not in ("const", "override"):
            continue
        name, f = it[1], it[-1]
        for table, field, key in ((m.sets, "trusts", "trusts?"), (m.components, "runsAs", "runs_as?"),
                                  (m.components, "unlocks", "unlocks?")):
            if name in table and field in f:
                may = set(NAMES.findall(f[field]))
                if may:
                    table[name][key] = may
        if name in m.components and "encryptedWith" in f:
            may = set(re.findall(r"uncertain\(caller\((\w+)\)\)", f["encryptedWith"]))
            if may:
                m.components[name]["caller?"] = may
    unmark(m)
    m.calls_seen = {it[1] for it in items if it[0] in ("const", "override") and it[1] in m.accounts and it[-1].get("noUnseenCallers") == "true"}
    settle_unseen(m, items)
    m.checks = [check(x.strip()) for x in lines]
    return m


def settle_unseen(m, items):
    """Decision 12: what an account says is not there. `unseenIn` names where the denials of a guardrail would lie,
    and a `deny` that an `override` writes is the later word."""
    field = lambda kind, name, key: next((it[-1][key] for it in reversed(items) if it[0] in kind and it[1] == name and key in it[-1]), None)
    both = ("const", "override")
    claimed = {a for a in m.accounts if field(both, a, "noUnseenDenials") == "true"}

    def says(a):
        while a is not None and a not in claimed:
            a = m.accounts[a]
        return a is not None
    for g, d in m.guardrails.items():
        where = L.lst(field(both, g, "unseenIn") or "[]")
        if where and all(map(says, where)) and field(("override",), g, "deny") is None:
            d["deny"] = []


def mark_text(m, mark):
    owner, field, i = mark
    word = {"ceiling": "allow", "runs_as": "runsAs", "encrypted_with": "encryptedWith"}.get(field, field)
    if field in ("trusts", "runs_as", "unlocks"):
        return f"{owner}.{word}: {i}"
    if field == "encrypted_with":
        return f"{owner}.{word}: caller({i})"
    table = next(t for t in (m.sets, m.policies, m.guardrails, m.components) if owner in t)
    return f"{owner}.{word}: {S.P.stmt_text({k: v for k, v in table[owner][field][i].items() if k != 'uncertain'})}"


def evaluate(path, mutant=None, detail=False, took=None):
    m = load(path)
    lang = S.Language(m, mutant)
    lang.near_alone = True
    out = []
    for c in m.checks:
        start = time.monotonic()
        v = lang.verdict(c)
        if took is not None:
            took.append(time.monotonic() - start)
        out.append((c["text"], v))
        if not detail:
            continue
        if v == "not decided" and c["kind"] == "can":
            rests = lang.rests_on(c) if lang.targets(c) else None
            out.append(("  rests on", "an import without marks" if lang.unmarked() else
                        rests if isinstance(rests, str) else
                        ", ".join(sorted(mark_text(m, x) for x in rests)) if rests
                        else "no target" if not lang.targets(c) else "the route from there, which the model does not prove"))
        if v == "unmet" and c.get("subject_is_pattern"):
            out.append(("  reached by", ", ".join(map(str, lang.reached_by(c)))))
        if c["kind"] == "resistsCompromise":
            out.append(("  minimal compromise sets", "; ".join("{" + ", ".join(s) + "}" for s in lang.minimal_sets(c)) or "none"))
    return out


def expectations(path):
    """Each check line carries its verdict: `can(...) // met`."""
    out = []
    for line in open(path):
        if CHECK.match(line):
            text, _, want = line.strip().partition(" // ")
            out.append((text.strip(), want.split(":")[0].strip()))
            assert out[-1][1] in ("met", "unmet", "not decided"), line
    return out


def readable(text):
    """A sentence that the binary reads. P52e is the last stage, so it is each of them; a binary of an earlier one is
    asked with `--without-join`."""
    return "--without-join" not in sys.argv or not re.search(r"\.(withFootholds|withPermissions)\(", text)


VERDICT = re.compile(r"^((?:cannot|can|resistsCompromise)\(.*): (met|unmet|not decided)(?: \(|$)")


def answers(stdout):
    """What the binary prints: {sentence: (verdict, who reaches it or None, the lines of the chain)}."""
    out, at = {}, None
    for line in stdout.splitlines():
        m = VERDICT.match(line)
        if m:
            at = m.group(1)
            out[at] = (m.group(2), None, [])
        elif at and line.startswith("  reached by ") and out[at][1] is None and not out[at][2]:
            out[at] = (out[at][0], line[len("  reached by "):].split(", "), [])
        elif at and line.startswith("  "):
            out[at][2].append(line)
        else:
            at = None
    return out


def written(folder, text):
    """`text` as the binary reads it: an `override` stands in a file of its own, which extends the rest."""
    lines = text.splitlines()
    apart = [x for x in lines if x.startswith("override ")]
    if apart:
        checks = [x for x in lines if CHECK.match(x)]
        with open(os.path.join(folder, "base.infra"), "w") as f:
            f.write("\n".join(x for x in lines if x not in apart and not CHECK.match(x)) + "\n")
        text = "\n".join(['extends "./base.infra"', *apart, *checks]) + "\n"
    path = os.path.join(folder, "model.infra")
    with open(path, "w") as f:
        f.write(text)
    return path


def binary_answers(binary, text):
    with tempfile.TemporaryDirectory() as d:
        r = subprocess.run([os.path.abspath(binary), "verify", written(d, text)], capture_output=True, text=True)
    return answers(r.stdout), re.findall(r"error\[(\w+)\]: (.*)", r.stdout + r.stderr), r.returncode


def filled(text):
    """A model with a member for each role that lacks one: the binary refuses it otherwise, a state may have one, and
    no `can` asks about it."""
    short = re.findall(r'^const (\w+): Role = .*needs: (\d+)', text, re.M)
    few = [(r, int(n) - len(re.findall(rf"fulfils: \[[^\]]*\b{r}\b", text))) for r, n in short]
    return text + "".join(f'const Filler{r}{i}: Component = {{ label: "f", scope: "global", fulfils: [{r}] }}\n'
                          for r, n in few for i in range(n))


def binary_can(binary, path):
    """Of each `can` of the file at `path`, in order, what the binary says: (verdict, the lines under it)."""
    text = open(path).read()
    with tempfile.TemporaryDirectory() as d:
        if not text.startswith("extends "):
            text = filled(text)
            path = written(d, text)
        r = subprocess.run([os.path.abspath(binary), "verify", path], capture_output=True, text=True)
    errors = [x for x in (r.stdout + r.stderr).splitlines() if "error" in x]
    if errors:
        raise AssertionError(f"{path}: {errors[0]}")
    out = []
    for line in r.stdout.splitlines():
        m = VERDICT.match(line)
        if m:
            out.append((m.group(1), m.group(2), []))
        elif out and line.startswith("  "):
            out[-1][2].append(line.strip())
    return [(v, why) for text, v, why in out if text.startswith("can(")]


def named(t, pattern):
    return f'"{t}"' if pattern else t


def arguments(c):
    """The arguments of a `cannot` after its subject."""
    if c.get("both"):
        return "both(" + ", ".join(f'{d["action"]}({named(d["target"], d["target_is_pattern"])})' for d in c["both"]) + ")"
    return f'"{c["action"]}", {named(c["target"], c["target_is_pattern"])}'


def methods(c):
    out = [(m, [named(*x) for x in c[m]]) for m in ("except", "besides") if c.get(m)]
    out += [("from", [c["origin"]])] if c["origin"] else []
    out += [("during", [c["during"]])] if c.get("during") else []
    return out + ([("withFootholds", [str(c["footholds"])])] if "footholds" in c else [])


def sentence(c):
    """A `cannot` or a `can` as a model writes it."""
    return f'{c["kind"]}({named(c["subject"], c.get("subject_is_pattern"))}, {arguments(c)})' + "".join(
        f".{m}({', '.join(names)})" for m, names in methods(c))


def printed(c):
    """A check as its verdict line writes it."""
    if c["kind"] == "resistsCompromise":
        return f'resistsCompromise({c["target"]}, {c["n"]}) from {c["origin"]}' + " with permissions" * bool(c.get("permissions"))
    return f'{c["kind"]}({named(c["subject"], c.get("subject_is_pattern"))}, {arguments(c)})' + "".join(
        f" {'with footholds' if m == 'withFootholds' else m} {', '.join(names)}" for m, names in methods(c))


def today_text(path):
    """The file at `path` with the sentences that the binary reads."""
    out = []
    for line in open(path):
        line = line.rstrip("\n")
        if CHECK.match(line):
            text = line.split(" // ")[0].strip()
            if readable(text):
                out.append(text)
            continue
        out.append(line)
    return "\n".join(out) + "\n"


# The readings of a file from before the marks. One such declaration decides for the whole file.
AGED = ("old-imports-trusted", "unmarked-component-trusted")


def extremes_answer(i):
    """Whether the extreme worlds give the verdict of check `i` of core.infra that every world gives."""
    lang = S.Language(load(os.path.join(HERE, "core.infra")))
    c = lang.m.checks[i]
    return lang.can(c) == lang.can(c, brute="outage" if c.get("during") else True)


def flips(files, mutant):
    """The first check whose verdict `mutant` changes, of `files`: (path, verdicts, slow). Those of `slow` are asked
    last."""
    langs = [(S.Language(load(path), mutant), got, slow) for path, got, slow in files]
    for lang, *_ in langs:
        lang.near_alone = True
    for part in (False, True):
        for lang, got, slow in langs:
            for i, c in enumerate(lang.m.checks):
                if (i in slow) == part and lang.verdict(c) != got[i][1]:
                    return c["text"]
    return None


def joins(name, binary):
    """The file `name` by semantics.py and by the binary: (what `flips` reads of it, how many it asked the binary, failures)."""
    path, took = os.path.join(HERE, name), []
    want = expectations(path)
    got = want if "--asked" in sys.argv else evaluate(path, took=took)
    bad = [f"{t}: want {v}, semantics.py gives {g}" for (t, v), (_, g) in zip(want, got) if v != g]
    asked = 0
    if binary:
        seen, errors, _ = binary_answers(binary, today_text(path))
        bad += [f"the binary on {name}: {e}" for e in errors]
        for (t, v), c in zip(want, load(path).checks):
            if readable(t):
                asked += 1
                if seen.get(printed(c), (None,))[0] != v:
                    bad.append(f"{t}: want {v}, the binary gives {seen.get(printed(c))}")
    return (path, got, {i for i, s in enumerate(took) if s > 1}), asked, bad


def core(binary=None):
    path = os.path.join(HERE, "core.infra")
    want = expectations(path)
    asked_only, took = "--asked" in sys.argv, []
    got = want if asked_only else evaluate(path, took=took)
    slow = {i for i, s in enumerate(took) if s > 1}
    bad = [f"{t}: want {v}, semantics.py gives {g}" for (t, v), (_, g) in zip(want, got) if v != g]
    parts = [joins(name, binary) for name in ("join.infra", "calls.infra")]
    join, of_join = [x for x, _, _ in parts], sum(n for _, n, _ in parts)
    bad += [x for _, _, failed in parts for x in failed]
    m = load(path)
    lang = S.Language(m)
    cans = [] if asked_only else [i for i, c in enumerate(m.checks) if c["kind"] == "can"]
    with ProcessPoolExecutor(10) as ex:
        same = list(ex.map(extremes_answer, cans))
    bad += [f"{m.checks[i]['text']}: the two extreme worlds do not answer for all of them" for i, ok in zip(cans, same) if not ok]
    mutants = [] if asked_only else [x for x in S.MUTANTS if x not in AGED]
    with ProcessPoolExecutor(10) as ex:
        n = len(mutants)
        answers = list(ex.map(flips, [[(path, got, slow), *join]] * n, mutants))
    for mutant, changed in zip(mutants, answers):
        if not changed:
            bad.append(f"no check catches the reading {mutant}")
        elif "-v" in sys.argv:
            print(f"  {mutant}: changes {changed}")
    # One declaration of a file from before the marks, a component too, and no `can` is `met`.
    old = "\nconst Old: Component = { label: \"a bucket without marks\", type: \"s3\", in: R, terraform: \"aws_s3_bucket.old\" }\n"
    with tempfile.TemporaryDirectory() as d:
        aged = os.path.join(d, "old.infra")
        with open(aged, "w") as f:
            f.write(open(path).read() + old)
        by = {x: dict(evaluate(aged, x)) for x in ([] if asked_only else (None, *AGED))}
    now = {t: "not decided" if t.startswith("can(") and v == "met" else v for t, v in want}
    bad += [f"{t} beside an old declaration: want {v}, semantics.py gives {by[None][t]}" for t, v in now.items() if by and by[None][t] != v]
    bad += [f"no check catches the reading {x}" for x in by if x and by[x] == now]
    asked = lists = 0
    if binary:
        seen, errors, _ = binary_answers(binary, today_text(path))
        bad += [f"the binary: {e}" for e in errors]
        aged, errors, _ = binary_answers(binary, today_text(path) + old)
        bad += [f"the binary beside an old declaration: {e}" for e in errors]
        for (t, v), c in zip(want, m.checks):
            if readable(t) and aged.get(printed(c), (None,))[0] != now[t]:
                bad.append(f"{t} beside an old declaration: want {now[t]}, the binary gives {aged.get(printed(c))}")
            if not readable(t):
                continue
            asked += 1
            got_v, by, _ = seen.get(printed(c), (None, None, None))
            if got_v != v:
                bad.append(f"{t}: want {v}, the binary gives {got_v}")
            if c.get("subject_is_pattern"):
                lists += 1
                if (by or []) != lang.reached_by(c):
                    bad.append(f"{t}: reached by {lang.reached_by(c)}, the binary gives {by}")
    for b in bad:
        print(f"  FAIL {b}")
    print(f"load.py --core: {len(want) + sum(len(got) for _, got, _ in join)} checks, {0 if asked_only else len(S.MUTANTS)} rejected readings, {asked + of_join} asked of the binary, {lists} of them with who reaches it, failures {len(bad)}")
    return 1 if bad else 0


# What the binary says to each form, alone in a model that is otherwise fine.
REFUSED = [
    ('can(Glass, "delete", Db).during(Db)', "WrongKind", "expected a scenario"),
    ('cannot(Glass, "delete", Db).during(Down)\nconst Down: Scenario = { label: "d", fails: [Db] }', "UnknownMethod", "no method `.during`"),
    ('can(Glass, "any", Db)', "InvalidClause", "asks about one deed"),
    ('can("G*", "delete", Db)', "InvalidClause", "has one subject"),
    ('can(Glass, both(read(Db), delete(Db)))', "InvalidClause", "one check for each"),
    ('can(Glass, "delete", Db).except("X*")', "UnknownMethod", "has one subject"),
    ('can(Glass, "delete", Db).withFootholds(1)', "UnknownMethod", "no method `.withFootholds`"),
    ('can(Glass, "delete", Db).from(Internet).from(Internet)', "InvalidClause", "given twice"),
    ('cannot(Glass, "delete", Db).withFootholds(0.5)', "WrongKind", "takes a whole number"),
    ('cannot(Glass, "delete", Db).withFootholds(1).withFootholds(1)', "InvalidClause", "given twice"),
    ('cannot(Glass, "delete", Db).withPermissions()', "UnknownMethod", "reads the permissions already"),
    ("resistsCompromise(Db, 1).withPermissions().withPermissions()", "InvalidClause", "given twice"),
    ("resistsCompromise(Db, 1).withFootholds(1)", "UnknownMethod", "is the number of components"),
    ("const M: PermissionSet = { label: \"m\", requires: [soft(Idp)] }\nconst Idp: Role = { label: \"i\", needs: 1 }", "InvalidClause", "has to be up"),
]
PLAIN = """const R: Region = { label: "r" }
const Internet: Network = { label: "internet" }
const Db: Component = { label: "db", type: "rdbms", in: R, attaches: [Internet] }
const Admin: PermissionSet = { label: "admin", allow: [any("*")], trusts: [] }
const Glass: PermissionSet = { label: "glass", allow: [delete(Db)], trusts: [] }
"""


def today(binary):
    bad = 0
    for text, code, words in REFUSED:
        _, errors, status = binary_answers(binary, PLAIN + text + "\n")
        ok = status != 0 and errors and (code is None or any(c == code and words in t for c, t in errors))
        bad += not ok
        print(f"  {'refused' if ok else 'FAIL'} [{status}] {text.splitlines()[0]}: {errors[0] if errors else 'no error'}")
    # Decision 8: the fifth question of the audit has had an answer since P47.
    got, _, _ = binary_answers(binary, PLAIN + 'const Lone: PermissionSet = { label: "l", allow: [], trusts: [] }\n'
                                'cannot(Lone, "hold", "*")\ncannot(Admin, "hold", "*")\n')
    got = {t: v for t, (v, *_) in got.items()}
    ok = got == {'cannot(Lone, "hold", "*")': "met", 'cannot(Admin, "hold", "*")': "unmet"}
    print(f"  {'ok' if ok else 'FAIL'} cannot(X, \"hold\", \"*\") leaves out what X holds from the start: {got}")
    bad += not ok
    print(f"load.py --today: {len(REFUSED)} forms the binary has no reading for, failures {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if "--core" in sys.argv:
        sys.exit(core(*args))
    if "--today" in sys.argv:
        sys.exit(today(*args))
    for t, v in evaluate(args[0], detail=True):
        print(f"{t}: {v}")
