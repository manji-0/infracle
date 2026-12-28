"""Whether P52b changes nothing but the marks (docs/permission-questions.md, Decision 2).

`models R B`: every tracked model as it was before the marks, and the random models of ../perf/corpus.py, on the reference binary R
and on B: the output, the errors, the exit code and every `--smt2` file must be byte-equal, but for the
list of the fields a declaration takes, which names `marked`.

`states R B [STATE ...]`: the import of every tracked Terraform state, and of the states given (a
directory stands for the `*.json` in it). The import of B with its marks taken out must be the import of
R, and `verify` and `compromise` must answer the same on both, with a `cannot` for each component added.

What "taken out" means is written here and not read from the binary: `marked: true`, the guardrails of
what no state shows, each marked deny and each mark go, and then a statement that another one of its field covers
goes too, since a proven `read(Db)` stands beside an assumed `read("*")`. Everything else of a line, and
every line without a field that takes a mark, is compared byte for byte.

Since P52c the reference may be a binary that writes marks itself, as that of `0607131`: `--before COMMIT` names the
commit whose files it reads, and its imports have to be equal to those of B but for `unseenIn` (Decision 12).

Run from the repository root: python3 prototype/permissions/language/marks.py models|states R B [--before COMMIT] [...]
"""
import concurrent.futures as cf
import fnmatch
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "perf"))
JOBS = 14
# The commit before the import wrote marks.
BEFORE = "dd6a053"
STATEMENTS = ("allow", "deny", "admits")
NAMES = ("trusts", "runsAs", "unlocks", "codeFrom", "encryptedWith")
FIELD = re.compile(r", (%s): " % "|".join(STATEMENTS + NAMES))
DATA = {"read", "write", "delete"}
DEEDS = DATA | {"assume", "pass", "grant", "revoke"}


def split(text):
    """`text` at its commas outside brackets and strings."""
    out, depth, q, at = [], 0, False, 0
    for i, c in enumerate(text):
        if c == '"' and text[i - 1:i] != "\\":
            q = not q
        elif not q:
            depth += (c in "([{") - (c in ")]}")
            if c == "," and depth == 0:
                out.append(text[at:i].strip())
                at = i + 1
    tail = text[at:].strip()
    return out + ([tail] if tail else [])


def value_end(line, i, until=","):
    """The end of the value that begins at `i`: the comma after it, or the bracket around it."""
    depth, q = 0, False
    while True:
        c = line[i]
        if c == '"' and line[i - 1] != "\\":
            q = not q
        elif not q:
            depth += (c in "([{") - (c in ")]}")
            if depth < 0 or (c == until and depth == 0):
                return i
        i += 1


def statements(text, deny):
    """The statements of a field as `{(deed, target, conditions)}`, widest."""
    out = set()
    for s in split(text[1:-1]):
        deed, rest = s.split("(", 1)
        end = value_end(rest, 0, ")")
        chain = rest[end + 1:]
        if chain.endswith(".uncertain()"):
            if deny:
                continue
            chain = chain[:-len(".uncertain()")]
        out |= {(deed, t, chain) for t in split(rest[:end])}
    return least(out)


def covers(a, b):
    """Whether `a` says what `b` does and more."""
    pattern = a[1].startswith('"') and not b[1].startswith('"') and fnmatch.fnmatchcase(b[1], a[1].strip('"'))
    return a != b and (a[0] == b[0] or a[0] == "any") and (a[1] == b[1] or pattern) and a[2] in ("", b[2])


def least(found):
    """Without what another one covers: how the field reads with its marks gone."""
    whole = {c for c in {x[2] for x in found} if DEEDS <= {d for d, t, k in found if t == '"*"' and k == c}}
    found = found | {("any", '"*"', c) for c in whole}
    return {b for b in found if not any(covers(a, b) for a in found)}


def names(text):
    items = split(text[1:-1]) if text.startswith("[") else [text]
    plain = [re.sub(r"^uncertain\((?:caller\((\w+)\)|(\w+))\)$", lambda m: m[1] or m[2], x) for x in items]
    return [x for x in plain if x]


def stripped(line, new):
    """A declaration as its text without the fields that take a mark, and those as sets."""
    if new:
        line = line.replace(", marked: true", "")
    fields, at = {}, 0
    while m := FIELD.search(line, at):
        end = value_end(line, m.end())
        text = line[m.end():end].strip()
        name = m[1]
        got = statements(text, name == "deny") if name in STATEMENTS else names(text)
        # A field that holds nothing but marked denies was not there.
        if not (new and name == "deny" and not got and text != "[]"):
            fields[name] = got
        line = line[:m.start()] + line[end:]
        at = m.start()
    return line, fields


def compare(old, new):
    """What differs between an import of R and one of B, beyond the marks."""
    a = old.splitlines()
    b = [x for x in new.splitlines() if not re.match(r"const Unread\w*: Guardrail = ", x)]
    if len(a) != len(b):
        gone = [x for x in a if x.split(" = ")[0] not in {y.split(" = ")[0] for y in b}]
        more = [x for x in b if x.split(" = ")[0] not in {y.split(" = ")[0] for y in a}]
        return [f"{len(a)} lines, now {len(b)}; gone {gone[:3]}; more {more[:3]}"]
    out = []
    for x, y in zip(a, b):
        if x != y and stripped(x, False) != stripped(y, True):
            out.append(f"- {x}\n+ {y}")
    return out


def run(*args):
    return subprocess.run(args, capture_output=True)


def outputs(binary, path):
    out = {}
    for args in (["check"], ["verify"], ["compromise"], ["diagram"], ["diagram", "--view", "network"],
                 ["diagram", "--view", "placement"], ["cost"]):
        r = run(binary, args[0], path, *args[1:])
        # The list of fields of an `UnknownClause` names the new one.
        told = [re.sub(rb", (marked|noUnseenDenials|unseenIn)(?=, )", b"", x).replace(b", cannot, can", b", cannot") for x in (r.stdout, r.stderr)]
        out[" ".join(args)] = (*told, r.returncode)
    d = tempfile.mkdtemp(prefix="p52b")
    try:
        r = run(binary, "compromise", path, "--smt2", d)
        out["--smt2"] = {n: open(os.path.join(d, n), "rb").read() for n in sorted(os.listdir(d))}
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return out


def models(ref, binary):
    import corpus
    # The files as they were before the marks: R does not read a generated file of today.
    before = tempfile.mkdtemp(prefix="p52b")
    archive = subprocess.run(["git", "archive", BEFORE], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", before], input=archive, check=True)
    # `core.infra` has the marks, and a sample may have a check that R does not read.
    paths = [p for p in corpus.tracked() if not p.endswith(("language/core.infra", "language/join.infra"))]
    paths = [p for p in paths if os.path.isdir(p) or not re.search(r"^can\(|^[^/\n]*\.with(Footholds|Permissions)\(", open(p, errors="replace").read(), re.M)]
    paths += corpus.composed() + corpus.oracle(1, 150) + corpus.perf(sizes=(10, 25), seeds=(1,))

    def one(path):
        old = os.path.join(before, path)
        file = old if os.path.exists(old) else path
        a, b = outputs(ref, file), outputs(binary, file)
        return path, [k for k in a if a[k] != b[k]], len(a["--smt2"])
    with cf.ThreadPoolExecutor(JOBS) as ex:
        got = list(ex.map(one, paths))
    shutil.rmtree(before, ignore_errors=True)
    bad = [(p, d) for p, d, _ in got if d]
    for p, d in bad[:20]:
        print(f"  {p}: {', '.join(d)}")
    print(f"marks.py models: {len(got)} models, {sum(n for *_, n in got)} files of --smt2, differing {len(bad)}")
    return bad


def states(ref, binary, given):
    tracked = [f for f in run("git", "ls-files", "prototype").stdout.decode().split("\n")
               if f.endswith(".json") and ("state" in os.path.basename(f))]
    paths = tracked + [x for g in given for x in (sorted(glob.glob(os.path.join(g, "*.json"))) if os.path.isdir(g) else [g])]
    tmp = tempfile.mkdtemp(prefix="p52b")

    def one(job):
        i, path = job
        texts, answers = [], []
        for name, b in (("old", ref), ("new", binary)):
            r = run(b, "import", "terraform", path)
            if r.returncode:
                texts.append((r.returncode, r.stderr))
                continue
            text = r.stdout.decode()
            texts.append(text)
            stores = re.findall(r"^const (\w+): (?!PermissionSet|Policy|Guardrail|Account|Network|Link|Firewall|SecurityGroup|Role)\w+ = ",
                                text, re.M)
            asks = [f'cannot("*", "{d}", {c})' for c in stores[:12] for d in sorted(DATA)]
            asks += ['cannot("*", "hold", "*")'] if "PermissionSet" in text else []
            p = os.path.join(tmp, f"{i}-{name}.infra")
            with open(p, "w") as f:
                f.write("\n".join([text, *asks, ""]))
            got = [run(b, c, p) for c in ("verify", "compromise")]
            answers.append([re.sub(rb"[^ ]*-(old|new)\.infra:\d+:\d+", b"", g.stdout + g.stderr) for g in got])
        if isinstance(texts[0], tuple) or isinstance(texts[1], tuple):
            return path, [] if texts[0] == texts[1] else ["one import fails"], 0
        if "marked: true" in texts[0]:
            # What stands for a denial that is not read may be told apart otherwise; nothing else may differ.
            stands = re.compile(r"const Unread(Guardrails|Polic(ies|yOf)|Deny)\w*: |// note: google_iam_deny_policy\..*does not show its rules")
            rest = [[x for x in t.split("\n") if not stands.match(x)] for t in texts]
            diff = [] if rest[0] == rest[1] else ["more than what stands for unread denials differs"]
        else:
            diff = compare(*texts)
        diff += [f"{c} answers differently" for c, a, b in zip(("verify", "compromise"), *answers) if a != b]
        return path, diff, texts[1].count("uncertain(")
    with cf.ThreadPoolExecutor(JOBS) as ex:
        got = list(ex.map(one, enumerate(paths)))
    shutil.rmtree(tmp, ignore_errors=True)
    bad = [(p, d) for p, d, _ in got if d]
    for p, d in bad[:12]:
        print(f"  {p}:")
        for x in d[:4]:
            print("    " + x[:1500].replace("\n", "\n    "))
    print(f"marks.py states: {len(got)} states, {sum(n for *_, n in got)} marks, differing {len(bad)}")
    return bad


if __name__ == "__main__":
    if "--before" in sys.argv:
        i = sys.argv.index("--before")
        BEFORE = sys.argv[i + 1]
        del sys.argv[i:i + 2]
    what, R, B, *more = sys.argv[1:]
    R, B = os.path.abspath(R), os.path.abspath(B)
    sys.exit(bool(models(R, B) if what == "models" else states(R, B, more)))
