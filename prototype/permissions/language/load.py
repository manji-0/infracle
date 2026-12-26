"""Reads the subset of .infra that the permission questions need, with the syntax of
docs/permission-questions.md, on the P51 loader (../compute/load.py).

Run: python3 prototype/permissions/language/load.py FILE.infra          every verdict of the file
     python3 prototype/permissions/language/load.py --core [BINARY]     core.infra against its first
         line; each mutant of semantics.py must change a verdict; with BINARY, the sentences that exist
         today must get the same verdict from it
     python3 prototype/permissions/language/load.py --today BINARY      each new form alone, which the
         binary must refuse with the diagnostic below, and the sentences of today that miss a way in
"""
import os
import re
import subprocess
import sys
import tempfile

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


def load(path):
    src = open(path).read()
    kept, lines = [], []
    for line in src.splitlines():
        (lines if CHECK.match(line) else kept).append(line.split(" //")[0] if CHECK.match(line) else line)
    here = os.path.dirname(os.path.abspath(path))
    text = re.sub(r'^extends\s+"([^"]+)"', lambda x: f'extends "{os.path.join(here, x.group(1))}"', "\n".join(kept), flags=re.M)
    # names wrapped in `uncertain(...)`: read as plain names, and remembered
    plain = NAMES.sub(r"\1", re.sub(r"uncertain\(caller\((\w+)\)\)", r"\1", text))
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write(plain)
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as g:
        g.write(text)
    try:
        m = P51.load(f.name)
        items, marked = L.decls(f.name), L.decls(g.name)
    finally:
        os.unlink(f.name)
        os.unlink(g.name)
    m.firewalls, m.scenarios, m.needs = {}, {}, {}
    for it in items:
        if it[0] != "const":
            continue
        _, name, kind, f = it
        if kind in ("Firewall", "SecurityGroup"):
            m.firewalls[name] = (f.get("allowsAll") == "true", L.lst(f.get("allows", "[]")))
        elif kind == "Scenario":
            m.scenarios[name] = L.lst(f.get("fails", "[]"))
            m.components.pop(name, None)
        elif kind == "Role" and "needs" in f:
            m.needs[name] = int(f["needs"])
        elif kind == "PermissionSet" and "requires" in f:
            m.sets[name]["requires"] = L.lst(f["requires"])
    for it in items:
        if it[0] in ("const", "override") and it[1] in m.components:
            if "terraform" in it[-1]:
                m.components[it[1]]["terraform"] = True
            comp, f = m.components[it[1]], it[-1]
            for field, key in (("attaches", "attaches"), ("guardedBy", "guarded_by"), ("forwardsTo", "forwards_to"),
                               ("deliversTo", "delivers_to")):
                if field in f:
                    comp[key] = L.lst(f[field])
            if comp.get("delivers_to"):
                comp["senders"] = L.lst(f["senders"]) if "senders" in f else None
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
    m.checks = [check(x.strip()) for x in lines]
    return m


def mark_text(m, mark):
    owner, field, i = mark
    word = {"ceiling": "allow", "runs_as": "runsAs", "encrypted_with": "encryptedWith"}.get(field, field)
    if field in ("trusts", "runs_as", "unlocks"):
        return f"{owner}.{word}: {i}"
    if field == "encrypted_with":
        return f"{owner}.{word}: caller({i})"
    table = next(t for t in (m.sets, m.policies, m.guardrails, m.components) if owner in t)
    return f"{owner}.{word}: {S.P.stmt_text({**table[owner][field][i]})}"


def evaluate(path, mutant=None, detail=False):
    m = load(path)
    lang = S.Language(m, mutant)
    out = []
    for c in m.checks:
        v = lang.verdict(c)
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


def old(text):
    """A sentence of today's language."""
    return not re.search(r'^can\(|^cannot\("|both\(|\.(except|besides|withFootholds|withPermissions)\(', text)


def binary_verdicts(binary, text):
    with tempfile.NamedTemporaryFile("w", suffix=".infra", delete=False) as f:
        f.write(text)
    r = subprocess.run([os.path.abspath(binary), "verify", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    got = dict(re.findall(r"^((?:cannot|resistsCompromise)\(.*\)(?: from \w+)?): (met|unmet|not decided)", r.stdout, re.M))
    return got, re.findall(r"error\[(\w+)\]: (.*)", r.stdout + r.stderr), r.returncode


def printed(text):
    out = re.sub(r"\.from\((\w+)\)", r" from \1", text)
    return out + " from Internet" if text.startswith("resists") and ".from(" not in text else out


def today_text(path):
    """core.infra as today's binary can read it: the marks read as `cannot` reads them, no new field,
    and only today's sentences. A marked deny is left out, a marked allow is kept."""
    out = []
    for line in open(path):
        line = line.rstrip("\n")
        if CHECK.match(line):
            text = line.split(" // ")[0].strip()
            if old(text):
                out.append(text)
            continue
        line = re.sub(r"uncertain\((?:caller\((\w+)\)|(\w+))\)", lambda x: x.group(1) or x.group(2), line)
        line = re.sub(r"(deny: \[)([^\]]*)\]", lambda x: x.group(1) + ", ".join(
            s for s in L.split(x.group(2)) if ".uncertain()" not in s) + "]", line)
        line = line.replace(".uncertain()", "")
        if ": PermissionSet" in line:
            line = re.sub(r", requires: \[[^\]]*\]", "", line)
        out.append(line)
    return "\n".join(out) + "\n"


def core(binary=None):
    path = os.path.join(HERE, "core.infra")
    want = expectations(path)
    got = evaluate(path)
    bad = [f"{t}: want {v}, semantics.py gives {g}" for (t, v), (_, g) in zip(want, got) if v != g]
    m = load(path)
    lang = S.Language(m)
    for c in m.checks:
        if c["kind"] == "can" and lang.can(c, brute=False) != lang.can(c, brute=True):
            bad.append(f"{c['text']}: the two extreme worlds do not answer for all of them")
    for mutant in S.MUTANTS:
        if mutant == "old-imports-trusted":
            continue  # imports.py: one such declaration makes every `can` of a file not decided
        flips = [t for (t, v), (_, g) in zip(got, evaluate(path, mutant)) if v != g]
        if not flips:
            bad.append(f"no check catches the reading {mutant}")
        elif "-v" in sys.argv:
            print(f"  {mutant}: changes {len(flips)}, first {flips[0]}")
    asked = 0
    if binary:
        seen, errors, _ = binary_verdicts(binary, today_text(path))
        bad += [f"the binary: {e}" for e in errors]
        for t, v in want:
            if old(t):
                asked += 1
                if seen.get(printed(t)) != v:
                    bad.append(f"{t}: want {v}, the binary gives {seen.get(printed(t))}")
    for b in bad:
        print(f"  FAIL {b}")
    print(f"load.py --core: {len(want)} checks, {len(S.MUTANTS) - 1} rejected readings, {asked} asked of the binary, failures {len(bad)}")
    return 1 if bad else 0


# What the binary says to each form, alone in a model that is otherwise fine.
REFUSED = [
    ('can(Glass, "delete", Db)', "UnknownPredicate", "unknown check `can`"),
    ('cannot("*", "delete", Db)', "WrongKind", "expected a name"),
    ('cannot(Glass, "delete", Db).except(Admin)', "UnknownMethod", "no method `.except`"),
    ("cannot(Glass, both(delete(Db), read(Db)))", "Syntax", "expected `)` or `,`"),
    ('cannot(Glass, "hold", "*").besides(Admin)', "UnknownMethod", "no method `.besides`"),
    ('cannot(Glass, "delete", Db).withFootholds(0)', "UnknownMethod", "no method `.withFootholds`"),
    ("resistsCompromise(Db, 1).withPermissions()", "UnknownMethod", "no method `.withPermissions`"),
]
MARKED = [
    ("const M: PermissionSet = { label: \"m\", allow: [read(Db).uncertain()] }", "InvalidClause", "`.uncertain` is no condition"),
    ("const M: PermissionSet = { label: \"m\", trusts: [uncertain(Admin)] }", None, None),
    ("const M: PermissionSet = { label: \"m\", requires: [Idp] }\nconst Idp: Role = { label: \"i\", needs: 1 }", None, None),
]
PLAIN = """const R: Region = { label: "r" }
const Internet: Network = { label: "internet" }
const Db: Component = { label: "db", type: "rdbms", in: R, attaches: [Internet] }
const Admin: PermissionSet = { label: "admin", allow: [any("*")], trusts: [] }
const Glass: PermissionSet = { label: "glass", allow: [delete(Db)], trusts: [] }
"""


def today(binary):
    bad = 0
    for text, code, words in REFUSED + MARKED:
        _, errors, status = binary_verdicts(binary, PLAIN + text + "\n")
        ok = status != 0 and errors and (code is None or any(c == code and words in t for c, t in errors))
        bad += not ok
        print(f"  {'refused' if ok else 'FAIL'} [{status}] {text.splitlines()[0]}: {errors[0] if errors else 'no error'}")
    # Decision 8: the fifth question of the audit has had an answer since P47.
    got, _, _ = binary_verdicts(binary, PLAIN + 'const Lone: PermissionSet = { label: "l", allow: [], trusts: [] }\n'
                                'cannot(Lone, "hold", "*")\ncannot(Admin, "hold", "*")\n')
    ok = got == {'cannot(Lone, "hold", "*")': "met", 'cannot(Admin, "hold", "*")': "unmet"}
    print(f"  {'ok' if ok else 'FAIL'} cannot(X, \"hold\", \"*\") leaves out what X holds from the start: {got}")
    bad += not ok
    print(f"load.py --today: {len(REFUSED) + len(MARKED)} forms the binary has no reading for, failures {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if "--core" in sys.argv:
        sys.exit(core(*args))
    if "--today" in sys.argv:
        sys.exit(today(*args))
    for t, v in evaluate(args[0], detail=True):
        print(f"{t}: {v}")
