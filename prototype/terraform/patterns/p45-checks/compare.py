"""Compares the permission sets and the runsAs of two .infra files, ignoring order.

usage: python3 -I compare.py EXPECTED.infra GENERATED.infra

A set is compared by name: label, terraform, allow, deny, trusts, and since P47 account, policies
and createdBy; a `Policy` by name: label, terraform, allow, deny, account (docs/grant-scope.md). allow and deny are compared as
sets of statements, a statement with several targets being one statement per target, each with
the statement's conditions; a missing allow or deny is []; a missing trusts is "left out", which
differs from []. runsAs is read from `override X { runsAs: [...] }` (EXPECTED) or from the
`runsAs` of a declaration (GENERATED), and compared as a set. Prints `ok: ...` or every difference,
and exits 1 on a difference.
"""
import re
import sys


def split_top(text, sep=","):
    """Splits at `sep` outside brackets, parentheses, braces and quotes."""
    out, depth, cur, quoted = [], 0, "", False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch in "([{":
            depth += 1
        elif not quoted and ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0 and not quoted:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def body_of(line):
    """The text between the first `{` and its closing `}`."""
    start = line.index("{")
    depth = 0
    for i in range(start, len(line)):
        depth += {"{": 1, "}": -1}.get(line[i], 0)
        if depth == 0:
            return line[start + 1:i]
    raise ValueError(line)


def fields(body):
    out = {}
    for part in split_top(body):
        key, _, value = part.partition(":")
        out[key.strip()] = value.strip()
    return out


def statements(value):
    """`[read(A, B).from(N), ...]` -> {"read(A).from(N)", "read(B).from(N)", ...}."""
    out = set()
    for st in split_top(value.strip()[1:-1]):
        m = re.match(r"(\w+)\((.*?)\)((?:\.\w+\([^)]*\))*)$", st.replace(" ", ""))
        if not m:
            out.add(st.replace(" ", ""))
            continue
        action, targets, conds = m.groups()
        conds = "".join(sorted(re.findall(r"\.\w+\([^)]*\)", conds)))
        for t in split_top(targets):
            out.add(f"{action}({t}){conds}")
    return out


def names(value):
    return frozenset(n.strip() for n in value.strip()[1:-1].split(",") if n.strip())


def read(path):
    sets, runs = {}, {}
    for line in open(path):
        line = line.strip()
        m = re.match(r"const (\w+): (PermissionSet|Policy) = ", line)
        if m:
            f = fields(body_of(line))
            sets[m.group(1)] = {
                "label": f.get("label"),
                "terraform": f.get("terraform"),
                "allow": frozenset(statements(f.get("allow", "[]"))),
                "deny": frozenset(statements(f.get("deny", "[]"))),
                "account": f.get("account"),
            }
            if m.group(2) == "PermissionSet":
                sets[m.group(1)].update({
                    "trusts": names(f["trusts"]) if "trusts" in f else "left out",
                    "policies": names(f.get("policies", "[]")),
                    "createdBy": names(f.get("createdBy", "[]")),
                })
            continue
        m = re.match(r"(?:const|override) (\w+)\b", line)
        if m and "runsAs" in line:
            f = fields(body_of(line))
            runs[m.group(1)] = names(f["runsAs"])
    return sets, runs


def show(v):
    return sorted(v) if isinstance(v, frozenset) else v


exp_sets, exp_runs = read(sys.argv[1])
got_sets, got_runs = read(sys.argv[2])
diffs = []
for name in sorted(set(exp_sets) | set(got_sets)):
    if name not in got_sets:
        diffs.append(f"missing set {name}")
    elif name not in exp_sets:
        diffs.append(f"unexpected set {name}")
    else:
        for key in exp_sets[name]:
            e, g = exp_sets[name][key], got_sets[name][key]
            if e != g:
                diffs.append(f"{name}.{key}: expected {show(e)}, got {show(g)}")
for name in sorted(set(exp_runs) | set(got_runs)):
    e, g = exp_runs.get(name, frozenset()), got_runs.get(name, frozenset())
    if e != g:
        diffs.append(f"{name}.runsAs: expected {sorted(e)}, got {sorted(g)}")
if diffs:
    print("\n".join(diffs))
    sys.exit(1)
print(f"ok: the permission sets and runsAs equal {sys.argv[1]}")
