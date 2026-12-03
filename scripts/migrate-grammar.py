#!/usr/bin/env python3
"""Rewrites infracle model text to the grammar of docs/grammar.md, in place.

Stage 1 takes the quotes off durations: a quoted `720h` after `mtbf` becomes `mtbf 720h`.
Stage 2 moves the relation predicates into declaration clauses:

    the predicate for a domain's parent            becomes `in <Domain>` on the domain
    the predicate for a component's placement      becomes `in <Domain>` on the component
    a component's role (with the primary method)   becomes `fulfils <Role> [primary]`
    a dependency (with the soft method)            becomes `requires <Role> [soft]`
    a backup, a failed, a destroyed or a corrupted event
                                                    becomes `backs_up`, `fails`, `destroys`, `corrupts`

The script refuses (exit 1, nothing written for that model) when the move would change what
the checker sees: a role's member order (component declaration order against the original
`fulfils` order, likewise `primary` and `backs_up`), a scenario's event order, a relation
whose subject is declared in another file, a duplicate relation, or a layout it does not
understand. Order reaches temporal counterexamples and recovery-time ties, so a silent
reorder is not allowed.

usage: migrate-grammar.py [--stage 1|2|all] PATH...
  PATH  a .infra file (one model), a directory (its .infra files, one model), or a .rs file
        (every string literal that holds a whole model is rewritten as its own model; a literal
        that holds only part of one is left and reported as `manual`).
"""
import re
import sys
from pathlib import Path

DURATION_CLAUSES = {"mtbf", "mttr", "max_repair", "switchover", "max_lag", "backup_interval",
                    "max_restore", "retention", "max_detection", "window", "rto", "rpo"}
KINDS = {"domain", "component", "role", "service", "scenario", "profile"}
# predicate -> (clause it becomes, kinds of subject, kinds of target are left to the checker)
RELATIONS = {
    "within": ("in", {"domain"}),
    "placed": ("in", {"component"}),
    "fulfils": ("fulfils", {"component"}),
    "requires": ("requires", {"component", "role", "service"}),
    "backs_up": ("backs_up", {"component"}),
    "fails": ("fails", {"scenario"}),
    "destroys": ("destroys", {"scenario"}),
    "corrupts": ("corrupts", {"scenario"}),
}
MODIFIER = {"fulfils": ("primary", "primary"), "requires": ("soft", "soft")}  # predicate: (method, word)
# The order the clauses are written in on one declaration.
CLAUSE_ORDER = ["in", "fulfils", "requires", "backs_up", "fails", "destroys", "corrupts"]
WIDTH = 100

TOKEN = re.compile(
    r'(?P<ws>[ \t\r]+)|(?P<nl>\n)|(?P<comment>//[^\n]*)|(?P<str>"[^"\n]*")'
    r'|(?P<dur>\d+(?:\.\d+)?[smhd](?![A-Za-z0-9_]))|(?P<num>\d+(?:\.\d+)?)'
    r'|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)|(?P<punct>[(),.])|(?P<other>.)', re.S)
QUOTED_DURATION = re.compile(r'^"(\d+(?:\.\d+)?[smhd])"$')


class Refuse(Exception):
    """The move would change the model, or the layout is not one the script knows."""


class Skip(Exception):
    """A Rust literal that holds only part of a model."""


class Tok:
    def __init__(self, kind, text, start, end, line, first):
        self.kind, self.text, self.start, self.end, self.line, self.first = kind, text, start, end, line, first


def lex(text):
    toks, pos, line, seen = [], 0, 1, False
    while pos < len(text):
        m = TOKEN.match(text, pos)
        kind, s = m.lastgroup, m.group()
        if kind == "nl":
            line, seen = line + 1, False
        elif kind not in ("ws", "comment"):
            toks.append(Tok(kind, s, pos, m.end(), line, not seen))
            seen = True
        pos = m.end()
    return toks


# ---- stage 1 ---------------------------------------------------------------------------

def stage1(text):
    """Takes the quotes off a duration that follows a duration clause. Returns the new text."""
    toks, edits = lex(text), []
    for prev, t in zip(toks, toks[1:]):
        m = QUOTED_DURATION.match(t.text) if t.kind == "str" else None
        if m and prev.kind == "ident" and prev.text in DURATION_CLAUSES:
            edits.append((t.start, t.end, m.group(1)))
    return apply_edits(text, edits)


def apply_edits(text, edits):
    for start, end, new in sorted(edits, reverse=True):
        text = text[:start] + new + text[end:]
    return text


# ---- stage 2: reading ------------------------------------------------------------------

class Decl:
    def __init__(self, kind, ident, file, last_end, first_line):
        self.kind, self.id, self.file, self.last_end, self.first_line = kind, ident, file, last_end, first_line
        self.rel = {}  # clause -> [(target, word or None)]


class Pred:
    def __init__(self, name, args, chain, start, end, file):
        self.name, self.args, self.chain, self.start, self.end, self.file = name, args, chain, start, end, file


def read(file, text):
    """The declarations and the predicates of one file, in order."""
    t, i, decls, preds = lex(text), 0, [], []

    def skip_call(i):
        assert t[i].text == "(", f"line {t[i].line}: expected `(`"
        depth = 0
        while True:
            depth += (t[i].text == "(") - (t[i].text == ")")
            i += 1
            if depth == 0:
                return i

    while i < len(t):
        w = t[i]
        nxt = t[i + 1] if i + 1 < len(t) else None
        if w.text in ("module", "import") and nxt and nxt.kind == "ident":
            i += 2
            while i + 1 < len(t) and t[i].text == "." and t[i + 1].kind == "ident":
                i += 2
        elif w.text == "property" and nxt and nxt.kind == "ident":
            i += 3  # property Id "Label"
            i = skip_form(t, i, skip_call)
        elif nxt and nxt.text == "(":
            start = i
            name, i = w.text, skip_call(i + 1)
            args = split_args(t[start + 2:i - 1])
            chain = []
            while i < len(t) and t[i].text == ".":
                m, j = t[i + 1].text, skip_call(i + 2)
                chain.append((m, split_args(t[i + 3:j - 1])))
                i = j
            preds.append(Pred(name, args, chain, t[start].start, t[i - 1].end, file))
        elif nxt and nxt.kind == "ident":
            kind, ident = w.text, nxt.text
            if kind not in KINDS:
                raise Skip(f"line {w.line}: unknown declaration kind `{kind}`")
            i += 3  # kind Id "Label"
            last = t[i - 1]
            while i < len(t) and starts_clause(t, i):
                relation = t[i].text in CLAUSE_ORDER
                i += 2
                while t[i - 1].kind == "ident" and i + 1 < len(t) and t[i].text == "." and t[i + 1].kind == "ident":
                    i += 2
                if relation:  # already migrated: `in A, B`, `fulfils R primary`
                    while i < len(t) and (t[i].text == "," or t[i].text in ("primary", "soft")):
                        i += 2 if t[i].text == "," else 1
                last = t[i - 1]
            decls.append(Decl(kind, ident, file, last.end, w.line))
        else:
            raise Skip(f"line {w.line}: cannot read `{w.text}`")
    return decls, preds


def skip_form(t, i, skip_call):
    i = skip_call(i + 1)
    while i < len(t) and t[i].text == ".":
        i = skip_call(i + 2)
    return i


def starts_clause(t, i):
    if t[i].kind != "ident" or t[i].text in ("module", "import"):
        return False
    n1 = t[i + 1] if i + 1 < len(t) else None
    n2 = t[i + 2] if i + 2 < len(t) else None
    return not ((n1 and n1.text == "(") or (n1 and n1.kind == "ident" and n2 and n2.kind == "str"))


def split_args(toks):
    return [x.text for x in toks if x.text != ","]


# ---- stage 2: moving -------------------------------------------------------------------

def stage2(files):
    """files: [(label, text)] of one model. Returns the new texts, or raises Refuse."""
    decls, preds, by_file = [], [], []
    for k, (label, text) in enumerate(files):
        d, p = read(k, text)
        decls += d
        preds += p
        by_file.append((d, p))
    where = {}
    for d in decls:
        where.setdefault(d.id, d)
    old = {"fulfils": {}, "primary": {}, "backs_up": {}, "scenario": {}, "corrupts": {}}
    deletes = [[] for _ in files]
    for p in preds:
        rel = RELATIONS.get(p.name)
        if rel is None:
            continue
        label = files[p.file][0]
        clause, kinds = rel
        if len(p.args) != 2:
            raise Refuse(f"{label}: `{p.name}` takes two arguments")
        subject, target = p.args
        decl = where.get(subject)
        if decl is None:
            raise Skip(f"{label}: `{subject}` of `{p.name}` is not declared in this model")
        if decl.file != p.file:
            raise Refuse(f"{label}: `{p.name}({subject}, ...)` is in a different file from the declaration of "
                         f"`{subject}` ({files[decl.file][0]}); the subject's declaration must hold its relations")
        if decl.kind not in kinds:
            raise Refuse(f"{label}: `{p.name}` needs a {'/'.join(sorted(kinds))} as its first argument, "
                         f"but `{subject}` is a {decl.kind}")
        word = None
        for method, margs in p.chain:
            if p.name in MODIFIER and method == MODIFIER[p.name][0] and not margs:
                word = MODIFIER[p.name][1]
            else:
                raise Refuse(f"{label}: `{p.name}(...).{method}(...)` has no clause form")
        items = decl.rel.setdefault(clause, [])
        if any(x[0] == target for x in items):
            raise Refuse(f"{label}: `{p.name}({subject}, {target})` is given twice")
        items.append((target, word))
        if p.name == "fulfils":
            seq = old["fulfils"].setdefault(target, [])
            seq.append(subject)
            if word:
                old["primary"].setdefault(target, []).append(subject)
        elif p.name == "backs_up":
            old["backs_up"].setdefault(target, []).append(subject)
        elif p.name in ("fails", "destroys"):
            old["scenario"].setdefault(subject, []).append((p.name, target))
        elif p.name == "corrupts":
            old["corrupts"].setdefault(subject, []).append(target)
        deletes[p.file].append(p)
    check_order(decls, old, files)
    return [rewrite(files[k][1], by_file[k][0], deletes[k]) for k in range(len(files))]


def check_order(decls, old, files):
    new = {"fulfils": {}, "primary": {}, "backs_up": {}}
    for d in decls:
        for clause, items in d.rel.items():
            if clause in ("fulfils", "backs_up"):
                for target, word in items:
                    new[clause].setdefault(target, []).append(d.id)
                    if word:
                        new["primary"].setdefault(target, []).append(d.id)
    for key, what in (("fulfils", "member"), ("primary", "primary"), ("backs_up", "backup")):
        for role, seq in old[key].items():
            if new[key].get(role) != seq:
                raise Refuse(f"role `{role}`: the {what} order would change from {', '.join(seq)} to "
                             f"{', '.join(new[key].get(role, []))}; reorder the component declarations "
                             f"(or the original predicates) so that they agree, then rerun")
    for d in decls:
        if d.kind != "scenario":
            continue
        want = dedupe([t for _, t in old["scenario"].get(d.id, [])])
        got = dedupe([t for c in clause_order(d) if c != "corrupts" for t, _ in d.rel[c]])
        if want != got or old["corrupts"].get(d.id, []) != [t for t, _ in d.rel.get("corrupts", [])]:
            raise Refuse(f"scenario `{d.id}`: the event order would change from {', '.join(want)} to "
                         f"{', '.join(got)}")


def dedupe(xs):
    return list(dict.fromkeys(xs))


def clause_order(d):
    """The clauses of a declaration in the order they are written: the canonical order, except
    that a scenario's `fails` and `destroys` keep the order their first predicates had."""
    if d.kind == "scenario":
        return list(d.rel)
    return [c for c in CLAUSE_ORDER if c in d.rel]


def render(d):
    return [c + " " + ", ".join(t + (f" {w}" if w else "") for t, w in d.rel[c]) for c in clause_order(d)]


def rewrite(text, decls, deleted):
    edits = []
    for p in deleted:
        start = text.rfind("\n", 0, p.start) + 1
        end = text.find("\n", p.end)
        end = len(text) if end < 0 else end + 1
        if text[start:p.start].strip() or text[p.end:end].strip():
            raise Refuse(f"line {text.count(chr(10), 0, p.start) + 1}: a relation predicate shares its line "
                         f"with other text; put it on a line of its own")
        edits.append((start, end, ""))
    for d in decls:
        if not d.rel:
            continue
        line_start = text.rfind("\n", 0, d.last_end) + 1
        parts = render(d)
        joined = "  ".join(parts)
        line = text[line_start:d.last_end]
        if len(line) + 2 + len(joined) <= WIDTH:
            edits.append((d.last_end, d.last_end, "  " + joined))
        else:
            edits.append((d.last_end, d.last_end, "\n  " + joined))
    out = apply_edits(text, edits)
    if edits:
        out = re.sub(r"\n{3,}", "\n\n", out)
    return out


# ---- driver ----------------------------------------------------------------------------

def migrate_model(files, stage):
    texts = [t for _, t in files]
    if stage in ("1", "all"):
        texts = [stage1(t) for t in texts]
    if stage in ("2", "all"):
        texts = stage2([(label, t) for (label, _), t in zip(files, texts)])
    return texts


def literals(src):
    """(start, end, raw, kind) of every Rust string literal, comments and chars skipped."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            i = src.find("\n", i)
            i = n if i < 0 else i
        elif src.startswith("/*", i):
            i = src.find("*/", i) + 2
        elif c == "'":
            m = re.compile(r"'(?:\\.|[^\\'])'").match(src, i)
            i = m.end() if m else i + 1
        elif c == "r" and re.compile(r'r#*"').match(src, i) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = len(re.compile(r"r(#*)").match(src, i).group(1))
            body = i + 2 + hashes
            end = src.find('"' + "#" * hashes, body)
            out.append((body, end, src[body:end], "raw"))
            i = end + 1 + hashes
        elif c == '"':
            j = i + 1
            while src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append((i + 1, j, src[i + 1:j], "str"))
            i = j + 1
        else:
            i += 1
    return out


NAMED = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def mask(text):
    """Makes the text of a `format!` string readable: a `{name}` at the very end is set aside, and
    one inside a line becomes an identifier. Any other brace is not understood."""
    tail = ""
    m = re.search(r"\n?(\{[A-Za-z_][A-Za-z0-9_]*\})\Z", text)
    if m:
        tail = text[m.start(1):]
        text = text[:m.start(1)]
    text = NAMED.sub(lambda m: f"PH_{m.group(1)}_", text)
    if "{" in text or "}" in text:
        raise Skip("a format string with `{}` or `{{`")
    return text, tail


def unmask(text, tail):
    return re.sub(r"PH_([A-Za-z_][A-Za-z0-9_]*?)_(?![A-Za-z0-9_])", r"{\1}", text) + tail


def unescape(raw):
    if re.search(r"\\[^n\"\\]", raw):
        raise Skip("a string with escapes other than \\n, \\\" and \\\\")
    return raw.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")


def escape(text):
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


# A quoted duration after a duration clause inside Rust text, where the quotes may be escaped.
UNQUOTE = re.compile(r'\b(' + "|".join(sorted(DURATION_CLAUSES)) + r')(\s+)(\\?)"(\d+(?:\.\d+)?[smhd])\\?"')
RELATION_CALL = re.compile(r"\b(?:placed|within|fulfils|requires|fails|destroys|corrupts|backs_up)\(")


def migrate_rust(path, stage):
    src = path.read_text()
    edits, notes, failed = [], [], False
    for start, end, raw, kind in literals(src):
        line = src.count("\n", 0, start) + 1
        if not re.search(r"\b(?:module|domain|component|role|service|scenario|profile)\s+\w+\s+\\?\"|"
                         r"\b(?:placed|within|fulfils|requires|fails|destroys|corrupts|backs_up)\(|"
                         r"\b(?:mtbf|mttr|max_repair|switchover|max_lag|backup_interval|max_restore|retention|max_detection|window|rto|rpo)"
                         r"\s+\\?\"\d", raw):
            continue
        new = raw
        try:
            if stage in ("1", "all"):
                new = UNQUOTE.sub(r"\1\2\4", new)
            if stage in ("2", "all") and RELATION_CALL.search(new):
                text = unescape(new) if kind == "str" else new
                text = unmask(stage2([(f"{path}:{line}", mask(text)[0])])[0], mask(text)[1])
                multiline = "\n" in new
                new = text if kind == "raw" else escape(text).replace("\\n", "\n") if multiline else escape(text)
        except Skip as e:
            notes.append(f"{path}:{line}: manual: {e}")
        except Refuse as e:
            notes.append(f"{path}:{line}: FAIL: {e}")
            failed = True
        if new != raw:
            edits.append((start, end, new))
    if edits:
        path.write_text(apply_edits(src, edits))
    return notes, failed


def main(argv):
    stage, args = "all", []
    it = iter(argv)
    for a in it:
        if a == "--stage":
            stage = next(it)
        else:
            args.append(a)
    if stage not in ("1", "2", "all") or not args:
        print(__doc__, file=sys.stderr)
        return 2
    failed = False
    for a in args:
        p = Path(a)
        try:
            if p.suffix == ".rs":
                notes, bad = migrate_rust(p, stage)
                for note in notes:
                    print(note, file=sys.stderr)
                failed |= bad
                continue
            paths = sorted(p.glob("*.infra")) if p.is_dir() else [p]
            files = [(str(q), q.read_text()) for q in paths]
            for q, new in zip(paths, migrate_model(files, stage)):
                if new != q.read_text():
                    q.write_text(new)
        except Skip as e:
            print(f"FAIL {a}: {e}", file=sys.stderr)
            failed = True
        except Refuse as e:
            print(f"FAIL {a}: {e}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
