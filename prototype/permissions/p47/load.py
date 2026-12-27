"""A loader for hand-written and generated .infra files, the subset the permission checks read, so the
P47 oracle can compute the answers of existing models under P47's rules (or P44's).

Run: python3 prototype/permissions/p47/load.py FILE.infra [--p44]
Prints the `holds:` line of every set and every `cannot` verdict, in the format of
prototype/terraform/patterns/p45-checks/*.expected.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle import Model, Semantics, check_line  # noqa: E402

NETWORK_KINDS = {"Network", "Vpc", "Subnet", "VpcNetwork", "Subnetwork"}
SKIP_KINDS = {"Region", "Zone", "Firewall", "SecurityGroup", "Service", "Slo"}
COMPUTE_KINDS = {"Ec2Instance", "Lambda", "CloudRun", "CloudFunctions", "GceInstance"}


def strip_comments(src):
    out = []
    for line in src.splitlines():
        q, cut = False, None
        for i, ch in enumerate(line):
            if ch == '"':
                q = not q
            elif not q and line.startswith("//", i):
                cut = i
                break
        out.append(line if cut is None else line[:cut])
    return "\n".join(out)


def split(body):
    """Split at top-level commas."""
    parts, depth, q, cur = [], 0, False, ""
    for ch in body:
        if ch == '"':
            q = not q
        if not q and ch in "([{":
            depth += 1
        if not q and ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0 and not q:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def fields(body):
    out = {}
    for part in split(body):
        k, _, v = part.partition(":")
        out[k.strip()] = v.strip()
    return out


def lst(v):
    v = v.strip()
    if not (v.startswith("[") and v.endswith("]")):
        raise ValueError(v)
    return split(v[1:-1])


def target(t):
    t = t.strip()
    return (t[1:-1], True) if t.startswith('"') else (t, False)


def statement(text):
    mm = re.match(r"^(\w+)\((.*?)\)((?:\.\w+\([^)]*\))*)$", text.strip())
    if not mm:
        raise ValueError(text)
    action, args, chain = mm.groups()
    conds = [(w, [n.strip() for n in ns.split(",")])
             for w, ns in re.findall(r"\.(\w+)\(([^)]*)\)", chain)]
    return {"action": action, "targets": [target(a) for a in split(args)], "conds": conds}


DECL = re.compile(r"const\s+(\w+)\s*:\s*(\w+)\s*=\s*\{|override\s+(\w+)\s*\{|cannot\(")


def decls(path, seen=None):
    seen = seen if seen is not None else set()
    path = os.path.abspath(path)
    if path in seen:
        return []
    seen.add(path)
    src = strip_comments(open(path).read())
    items = []
    for mm in re.finditer(r'^extends\s+"([^"]+)"', src, re.M):
        items += decls(os.path.join(os.path.dirname(path), mm.group(1)), seen)
    i = 0
    while True:
        mc = DECL.search(src, i)
        if not mc:
            break
        start = mc.end()
        if mc.group(0).startswith("cannot"):
            depth, j = 1, start
            while depth:
                depth += {"(": 1, ")": -1}.get(src[j], 0)
                j += 1
            rest = re.match(r"\.from\((\w+)\)", src[j:])
            items.append(("cannot", split(src[start:j - 1]), rest.group(1) if rest else None))
            i = j + (rest.end() if rest else 0)
            continue
        depth, j, q = 1, start, False
        while depth:
            ch = src[j]
            if ch == '"':
                q = not q
            elif not q:
                depth += {"{": 1, "}": -1}.get(ch, 0)
            j += 1
        body = src[start:j - 1]
        if mc.group(3):
            items.append(("override", mc.group(3), fields(body)))
        else:
            items.append(("const", mc.group(1), mc.group(2), fields(body)))
        i = j
    return items


def stmts(f, key):
    return [statement(x) for x in lst(f.get(key, "[]"))]


def load(path):
    m = Model()
    items = decls(path)
    overrides = [it for it in items if it[0] == "override"]
    for it in items:
        if it[0] == "override":
            continue
        if it[0] == "cannot":
            t, pat = target(it[1][2])
            m.checks.append({"subject": it[1][0], "action": it[1][1].strip('"'), "target": t,
                             "target_is_pattern": pat, "origin": it[2]})
            continue
        _, name, kind, f = it
        if kind in ("PermissionSet", "Policy", "Guardrail"):
            f = {k: v for d in [f, *(o[2] for o in overrides if o[1] == name)] for k, v in d.items()}
        if kind in NETWORK_KINDS:
            m.networks[name] = f.get("partOf")
        elif kind == "Account":
            m.accounts[name] = f.get("partOf")
        elif kind == "Role":
            m.roles[name] = []
        elif kind == "PermissionSet":
            m.sets[name] = {"allow": stmts(f, "allow"), "deny": stmts(f, "deny"),
                            "trusts": lst(f["trusts"]) if "trusts" in f else None,
                            "account": f.get("account"), "policies": lst(f.get("policies", "[]")),
                            "anyone": f.get("anyone") == "true",
                            "created_by": lst(f.get("createdBy", "[]"))}
        elif kind == "Policy":
            m.policies[name] = {"allow": stmts(f, "allow"), "deny": stmts(f, "deny"),
                                "account": f.get("account")}
        elif kind == "Guardrail":
            m.guardrails[name] = {"deny": stmts(f, "deny"),
                                  "ceiling": stmts(f, "allow") if "allow" in f else None,
                                  "bounds": [target(x) for x in lst(f.get("bounds", "[]"))],
                                  "over": lst(f["over"]) if "over" in f else None,
                                  "account": f.get("account"),
                                  "managed_from": lst(f["managedFrom"]) if "managedFrom" in f else None}
        elif kind in SKIP_KINDS:
            pass
        else:
            ty = f.get("type", "").strip('"') or None
            if kind in COMPUTE_KINDS and ty is None:
                ty = "vm"
            comp = f.get("compromisable")
            m.components[name] = {"type": ty,
                                  "compromisable": None if comp is None else comp == "true",
                                  "runs_as": lst(f.get("runsAs", "[]")),
                                  "roles": lst(f.get("fulfils", "[]")), "account": f.get("account")}
    for _, name, f in overrides:
        if name not in m.components:
            continue
        if "runsAs" in f:
            m.components[name]["runs_as"] = lst(f["runsAs"])
        if "account" in f:
            m.components[name]["account"] = f["account"]
    for c, comp in m.components.items():
        for r in comp["roles"]:
            m.roles.setdefault(r, [])
            if c not in m.roles[r]:
                m.roles[r].append(c)
    return m


def evaluate(path, legacy=False):
    m = load(path)
    sem = Semantics(m, legacy=legacy)
    lines = []
    for s in m.sets:
        held, _, _ = sem.damage(sem.start(s) | {s}, m.positions(None))
        lines.append(f"{s} holds: {', '.join(held)}")
    out = ["## holds"] + sorted(lines) + ["## verdicts"]
    out += [f"{check_line(ch)}: {sem.verdict(ch)}" for ch in m.checks]
    return "\n".join(out)


if __name__ == "__main__":
    print(evaluate(sys.argv[1], legacy="--p44" in sys.argv))
