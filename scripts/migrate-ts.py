#!/usr/bin/env python3
"""Rewrites infracle model text from the clause grammar to the TypeScript-like notation of
docs/ts-syntax.md, in place. This is stage 1 of the migration there: the notation changes and
every profile value becomes a default (`=`); no constraint is added.

    domain Az1 "a" level zone  mtbf 8760h  in Tokyo
        ->  const Az1: Zone = { label: "a", mtbf: 8760h, in: Tokyo }
    component App "app" from aws.Ec2Instance  in Az1  fulfils Web primary
        ->  const App: Ec2Instance = { label: "app", in: Az1, fulfils: primary(Web) }
    profile Vm "plain vm" of component  type vm  sla 99.5
        ->  interface Vm extends Component { label = "plain vm"  type = "vm"  sla = 99.5 }
    property P "p"  recovers(S).over(zone)
        ->  const P: Property = { label: "p", holds: recovers(S).over("zone") }
    meets_rto(S, X)   ->  meetsRto(S, X)        import aws  ->  import { Ec2Instance } from "aws"

Names follow the table below, never a pattern: a type value such as `object_store` is data and
keeps its spelling. A domain's `level` becomes its type (`Zone`, `Region`, or an interface the
script adds, such as `interface Rack extends Domain { level: "rack" }`). A profile whose id is
the name of a built-in type gets the suffix `Profile`.

The script refuses (exit 1, nothing written for that model) when the move would change what
the checker sees or it does not understand a layout. The order of declarations, of the names
in every relation field, and of every check is compared before and after (`signature`), so a
silent reorder is not possible: order reaches temporal counterexamples and recovery-time ties.

usage: migrate-ts.py [--check] PATH...
  PATH   a .infra file (one model), a directory (its .infra files, one model), a .rs file
         (every string literal that holds a whole model is rewritten as its own model; every
         other literal gets the spelling table, because it quotes output or a message), or a
         .md file (every fenced block that holds a model; other blocks get the spelling table).
         A file under presets/ or a Rust literal that holds only `module` and profiles is a
         built-in module, so its interfaces are `export interface`.
  --check  write nothing; exit 1 if any file would change (the script is idempotent).

Rust generators that build models from pieces (cross_check.rs, outage.rs, rpo.rs) are not
rewritten here: a literal that is part of a line is reported as `manual`.
"""
import re
import sys
from pathlib import Path

# ---- the table: every old spelling and its new one ------------------------------------------

FIELDS = {
    "max_repair": "maxRepair", "backup_interval": "backupInterval", "max_restore": "maxRestore",
    "max_lag": "maxLag", "max_outages": "maxOutages", "max_detection": "maxDetection",
    "backs_up": "backsUp", "as_of": "asOf",
}
CHECKS = {"meets_rto": "meetsRto", "meets_rpo": "meetsRpo", "single_active": "singleActive"}
SPELLING = {**FIELDS, **CHECKS}

OLD_KINDS = {"domain", "component", "role", "service", "scenario", "profile", "property"}
ROOT_TYPE = {"domain": "Domain", "component": "Component", "role": "Role", "service": "Service",
             "scenario": "Scenario", "property": "Property"}
BUILTIN_TYPES = {"Domain", "Region", "Zone", "Component", "Role", "Service", "Scenario", "Property",
                 "Duration", "number", "string", "boolean"}
LEVEL_TYPE = {"region": "Region", "zone": "Zone"}
RELATIONS = ["in", "fulfils", "requires", "backs_up", "fails", "destroys", "corrupts"]
WORD = {"fulfils": "primary", "requires": "soft"}
# A relation with one name is a bare name, except these, which are always a list.
LIST_ALWAYS = {"requires", "fails", "destroys", "corrupts"}
# A clause whose bare word is a string in the new notation.
WORD_CLAUSES = {"type", "scope", "mode", "replication", "level"}
WIDTH = 100

TOKEN = re.compile(
    r'(?P<ws>[ \t\r]+)|(?P<nl>\n)|(?P<comment>//[^\n]*)|(?P<str>"[^"\n]*")'
    r'|(?P<dur>\d+(?:\.\d+)?[smhd](?![A-Za-z0-9_]))|(?P<num>\d+(?:\.\d+)?)'
    r'|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)|(?P<punct>[(),.])|(?P<other>.)', re.S)


class Refuse(Exception):
    """The move would change the model, or the layout is not one the script knows."""


class Skip(Exception):
    """A Rust literal that is only part of a model."""


class Tok:
    def __init__(self, kind, text, start, end, line, first):
        self.kind, self.text, self.start, self.end, self.line, self.first = kind, text, start, end, line, first


def lex(text):
    """(tokens without comments, comment tokens)."""
    toks, comments, pos, line, seen = [], [], 0, 1, False
    while pos < len(text):
        m = TOKEN.match(text, pos)
        kind, s = m.lastgroup, m.group()
        if kind == "nl":
            line, seen = line + 1, False
        elif kind == "comment":
            comments.append(Tok(kind, s, pos, m.end(), line, not seen))
        elif kind != "ws":
            toks.append(Tok(kind, s, pos, m.end(), line, not seen))
            seen = True
        pos = m.end()
    return toks, comments


# ---- reading the old grammar ----------------------------------------------------------------

class Stmt:
    """One statement of old text: its character range and what it says."""

    def __init__(self, kind, start, end, **kw):
        self.kind, self.start, self.end = kind, start, end
        self.__dict__.update(kw)


def starts_clause(t, i):
    if t[i].kind != "ident" or t[i].text in ("module", "import"):
        return False
    n1 = t[i + 1] if i + 1 < len(t) else None
    n2 = t[i + 2] if i + 2 < len(t) else None
    return not ((n1 and n1.text == "(") or (n1 and n1.kind == "ident" and n2 and n2.kind == "str"))


def read_call(t, i, text):
    """`name(args)` at t[i]: (name, [raw argument text], index after)."""
    name = t[i].text
    assert t[i + 1].text == "(", f"line {t[i].line}: expected `(` after `{name}`"
    depth, j, args, cur = 0, i + 1, [], []
    while True:
        tok = t[j]
        depth += (tok.text == "(") - (tok.text == ")")
        j += 1
        if depth == 0:
            break
        if depth == 1 and tok.text == ",":
            args.append(cur)
            cur = []
        elif not (depth == 1 and tok.text == "("):
            cur.append(tok)
    if cur or args:
        args.append(cur)
    raw = [text[a[0].start:a[-1].end] for a in args if a]
    return name, raw, j


def read_predicate(t, i, text):
    name, args, i = read_call(t, i, text)
    chain = []
    while i < len(t) and t[i].text == "." and i + 1 < len(t) and t[i + 1].kind == "ident" \
            and i + 2 < len(t) and t[i + 2].text == "(":
        m, margs, i = read_call(t, i + 1, text)
        chain.append((m, margs))
    return (name, args, chain), i


def read(text):
    """The statements of one old-grammar text, in order, and its comments."""
    try:
        return read_statements(text)
    except IndexError:
        raise Skip("the text ends inside a statement")


def read_statements(text):
    t, comments = lex(text)
    i, out = 0, []
    while i < len(t):
        w = t[i]
        nxt = t[i + 1] if i + 1 < len(t) else None
        start = w.start
        if w.text == "module" and nxt and nxt.kind == "ident":
            j = i + 2
            while j + 1 < len(t) and t[j].text == "." and t[j + 1].kind == "ident":
                j += 2
            out.append(Stmt("module", start, t[j - 1].end))
            i = j
        elif w.text == "import" and nxt and nxt.kind == "ident":
            out.append(Stmt("import", start, nxt.end, module=nxt.text))
            i += 2
        elif w.text == "property" and nxt and nxt.kind == "ident" and i + 2 < len(t) and t[i + 2].kind == "str":
            ident, label = nxt.text, t[i + 2].text
            pred, j = read_predicate(t, i + 3, text)
            out.append(Stmt("property", start, t[j - 1].end, id=ident, label=label, pred=pred))
            i = j
        elif nxt and nxt.text == "(":
            pred, j = read_predicate(t, i, text)
            out.append(Stmt("predicate", start, t[j - 1].end, pred=pred))
            i = j
        elif w.kind == "ident" and w.text in OLD_KINDS and nxt and nxt.kind == "ident" \
                and i + 2 < len(t) and t[i + 2].kind == "str":
            kind, ident, label = w.text, nxt.text, t[i + 2].text
            i += 3
            last = t[i - 1]
            clauses = []
            while i < len(t) and starts_clause(t, i):
                name = t[i].text
                if name.startswith("PH_"):
                    raise Skip(f"line {t[i].line}: a placeholder where a clause belongs")
                if i + 1 >= len(t):
                    raise Refuse(f"line {t[i].line}: clause `{name}` needs a value")
                if name in RELATIONS:
                    i += 1
                    items = []
                    while True:
                        item = t[i]
                        if item.kind != "ident":
                            raise Refuse(f"line {item.line}: `{name}` needs a name")
                        i += 1
                        word = None
                        if i < len(t) and WORD.get(name) == t[i].text and not (
                                i + 1 < len(t) and t[i + 1].text == "(" ):
                            word = t[i].text
                            i += 1
                        items.append((item.text, word))
                        if i < len(t) and t[i].text == ",":
                            i += 1
                            continue
                        break
                    clauses.append((name, ("rel", items)))
                else:
                    v = t[i + 1]
                    i += 2
                    if v.kind == "ident":
                        path = v.text
                        while i + 1 < len(t) and t[i].text == "." and t[i + 1].kind == "ident":
                            path += "." + t[i + 1].text
                            i += 2
                        clauses.append((name, ("ident", path)))
                    elif v.kind in ("str", "num", "dur"):
                        clauses.append((name, (v.kind, v.text)))
                    else:
                        raise Refuse(f"line {v.line}: clause `{name}` needs a value")
                last = t[i - 1]
            out.append(Stmt("decl", start, last.end, decl=kind, id=ident, label=label, clauses=clauses,
                            line=w.line))
        else:
            raise Skip(f"line {w.line}: cannot read `{w.text}`")
    return out, comments


# ---- writing the new notation ---------------------------------------------------------------

def cap(word):
    return word[:1].upper() + word[1:]


def field_name(name):
    return FIELDS.get(name, name)


def value_text(name, kind, text):
    """A value clause as the new value."""
    if kind == "ident":
        if name == "fencing" and text in ("on", "off"):
            return "true" if text == "on" else "false"
        if name in WORD_CLAUSES:
            return f'"{text}"'
        return text
    return text


def rel_text(name, items):
    word = WORD.get(name)
    parts = [f"{w}({n})" if w else n for n, w in items]
    if len(parts) == 1 and name not in LIST_ALWAYS:
        return parts[0]
    return "[" + ", ".join(parts) + "]"


def pred_text(pred):
    name, args, chain = pred
    name = CHECKS.get(name, name)
    out = f"{name}({', '.join(args)})"
    for m, margs in chain:
        if m == "over":
            margs = [f'"{a}"' if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a) else a for a in margs]
        out += f".{m}({', '.join(margs)})"
    return out


def layout(head, fields, indent=""):
    """`head` and the fields, wrapped at WIDTH, closed with ` }`."""
    lines, cur, has = [], head, False
    for k, f in enumerate(fields):
        piece = f + ("," if k < len(fields) - 1 else "")
        if has and len(cur) + 1 + len(piece) > WIDTH:
            lines.append(cur)
            cur, has = indent + "  " + piece, True
        else:
            cur += " " + piece
            has = True
    lines.append(cur + " }")
    return "\n".join(lines)


class Model:
    """Everything the conversion of one model needs to know across its statements."""

    def __init__(self, stmts_by_file, builtin):
        self.builtin = builtin
        self.renames = {}      # profile id -> new id
        self.levels = {}       # level word -> the interface type that carries it
        self.uses = {}         # module -> [names in order of first use]
        self.imported = set()
        self.decl_ids = set()
        for stmts in stmts_by_file:
            for s in stmts:
                if s.kind in ("decl", "property"):
                    self.decl_ids.add(s.id)
        for stmts in stmts_by_file:
            for s in stmts:
                if s.kind == "decl" and s.decl == "profile" and s.id in BUILTIN_TYPES:
                    new = s.id + "Profile"
                    if new in self.decl_ids:
                        raise Refuse(f"profile `{s.id}` is the name of a built-in type and `{new}` is taken")
                    self.renames[s.id] = new
                if s.kind == "decl" and s.decl != "profile" and s.id in BUILTIN_TYPES:
                    raise Refuse(f"line {s.line}: `{s.id}` is the name of a built-in type; rename it first")

    def level_type(self, level, line):
        if level in LEVEL_TYPE:
            return LEVEL_TYPE[level]
        t = cap(level)
        if t in self.decl_ids or t in BUILTIN_TYPES:
            raise Refuse(f"line {line}: `level {level}` needs an interface named `{t}`, which is taken")
        self.levels[level] = t
        return t

    def type_of(self, ref):
        """The new type name for the target of a `from`, recording an import."""
        if "." in ref:
            module, name = ref.split(".", 1)
            self.uses.setdefault(module, [])
            if name not in self.uses[module]:
                self.uses[module].append(name)
            return name
        return self.renames.get(ref, ref)

    def decl(self, s):
        """The new text of a `domain`, `component`, `role`, `service` or `scenario`."""
        clauses = list(s.clauses)
        names = [n for n, _ in clauses]
        level = next((v[1] for n, v in clauses if n == "level" and v[0] == "ident"), None)
        if "level" in names and level is None:
            raise Refuse(f"line {s.line}: `level` takes a word")
        frm = next((v[1] for n, v in clauses if n == "from"), None)
        if frm is not None and level is not None:
            raise Refuse(f"line {s.line}: `from` and `level` together need an interface that is both; write it by hand")
        if frm is not None:
            ty = self.type_of(frm)
        elif s.decl == "domain" and level is not None:
            ty = self.level_type(level, s.line)
        else:
            ty = ROOT_TYPE[s.decl]
        fields = [f"label: {s.label}"]
        for name, (kind, *rest) in clauses:
            if name == "from" or (name == "level" and s.decl == "domain"):
                continue
            if kind == "rel":
                fields.append(f"{field_name(name)}: {rel_text(name, rest[0])}")
            else:
                fields.append(f"{field_name(name)}: {value_text(name, kind, rest[0])}")
        return layout(f"const {s.id}: {ty} = {{", fields)

    def profile(self, s):
        """The new text of a `profile`."""
        clauses = list(s.clauses)
        of = next((v[1] for n, v in clauses if n == "of"), None)
        if of not in ("component", "role", "domain"):
            raise Refuse(f"line {s.line}: profile `{s.id}` needs `of component`, `of role` or `of domain`")
        extends = ROOT_TYPE[of]
        fields = [f"label = {s.label}"]
        for name, (kind, *rest) in clauses:
            if name == "of":
                continue
            if name == "level" and of == "domain" and kind == "ident":
                extends = self.level_type(rest[0], s.line)
                continue
            if kind == "rel":
                fields.append(f"{field_name(name)} = {rel_text(name, rest[0])}")
            elif name in ("source", "as_of"):
                fields.append(f"{field_name(name)} = {rest[0]}")
            else:
                fields.append(f"{field_name(name)} = {value_text(name, kind, rest[0])}")
        export = "export " if self.builtin else ""
        body = "\n".join("  " + f for f in fields)
        return f"{export}interface {self.renames.get(s.id, s.id)} extends {extends} {{\n{body}\n}}"

    def prop(self, s):
        name, args, chain = s.pred
        return layout(f"const {s.id}: Property = {{", [f"label: {s.label}", f"holds: {pred_text(s.pred)}"])

    def interface_for(self, level):
        return f'interface {self.levels[level]} extends Domain {{ level: "{level}" }}'

    def import_line(self, module):
        names = ", ".join(self.uses.get(module, []))
        return f'import {{ {names} }} from "{module}"' if names else f'import {{}} from "{module}"'


def comments_within(comments, a, b):
    return [c for c in comments if a < c.start < b]


def convert(files, builtin_hint=False):
    """files: [(label, text)] of one model. Returns the new texts, or raises Refuse/Skip."""
    read_files = [read(t) for _, t in files]
    only_profiles = all(s.kind == "module" or (s.kind == "decl" and s.decl == "profile")
                        for st, _ in read_files for s in st)
    has_module = any(s.kind == "module" for st, _ in read_files for s in st)
    has_profile = any(s.kind == "decl" and s.decl == "profile" for st, _ in read_files for s in st)
    builtin = builtin_hint or (only_profiles and has_module and has_profile)
    model = Model([st for st, _ in read_files], builtin)
    texts = []
    first_import = {}
    for k, ((label, text), (stmts, comments)) in enumerate(zip(files, read_files)):
        edits = []
        emitted = set()
        for s in stmts:
            if s.kind == "module":
                continue
            if s.kind == "import":
                if s.module in first_import:
                    new = None
                else:
                    first_import[s.module] = (k, s)
                    new = "\0import:" + s.module
            elif s.kind == "predicate":
                new = pred_text(s.pred)
            elif s.kind == "property":
                new = model.prop(s)
            elif s.decl == "profile":
                new = model.profile(s)
            else:
                new = model.decl(s)
            pre = []
            # An interface for a level the model uses, before its first use in this file.
            if s.kind == "decl" and s.decl == "domain":
                level = next((v[1] for n, v in s.clauses if n == "level" and v[0] == "ident"), None)
                if level is not None and level in model.levels and level not in emitted:
                    emitted.add(level)
                    pre.append(model.interface_for(level))
            if s.kind == "decl" and s.decl == "profile":
                level = next((v[1] for n, v in s.clauses if n == "level" and v[0] == "ident"), None)
                if level is not None and level in model.levels and level not in emitted:
                    emitted.add(level)
                    pre.append(model.interface_for(level))
            for c in comments_within(comments, s.start, s.end):
                pre.insert(0, c.text)
            edits.append((s, new, pre))
        texts.append((text, edits))
    out = []
    for k, (text, edits) in enumerate(texts):
        pieces, pos = [], 0
        for s, new, pre in edits:
            pieces.append(text[pos:s.start])
            line_start = text.rfind("\n", 0, s.start) + 1
            indent = text[line_start:s.start] if not text[line_start:s.start].strip() else ""
            lead = "".join(p + "\n" + indent for p in pre)
            if new is None:
                # A later `import` of a module the model already imports: drop its line.
                pieces[-1] = pieces[-1].rstrip(" \t")
                end = s.end
                if text[end:end + 1] == "\n":
                    end += 1
                pos = end
                continue
            if new.startswith("\0import:"):
                new = model.import_line(new.split(":", 1)[1])
            pieces.append(lead + new.replace("\n", "\n" + indent))
            pos = s.end
        pieces.append(text[pos:])
        out.append("".join(pieces))
    for (label, old), new in zip(files, out):
        guard(label, old, new)
    return [spell_comments(t) for t in out]


# ---- the order guard ------------------------------------------------------------------------

def signature(stmts):
    """The order of declarations, the names in each of their relations, and every check."""
    sig = []
    for s in stmts:
        if s.kind == "decl" and s.decl != "profile":
            rels = [(n, [t for t, _ in v[1]]) for n, v in s.clauses if v[0] == "rel"]
            sig.append(("decl", s.id, rels))
        elif s.kind == "property":
            sig.append(("decl", s.id, []))
        elif s.kind == "predicate":
            name, args, chain = s.pred
            sig.append(("check", CHECKS.get(name, name), args))
    return sig


def new_signature(text):
    """The same facts read back from new text."""
    toks, _ = lex(text)
    sig, i = [], 0
    opening, closing = {"{", "[", "("}, {"}", "]", ")"}
    while i < len(toks):
        t = toks[i]
        if t.text == "const" and i + 5 < len(toks) and toks[i + 2].text == ":" and toks[i + 4].text == "=":
            ident, j, depth = toks[i + 1].text, i + 6, 1  # after `const Id: Type = {`
            rels, field = [], None
            while depth:
                x = toks[j]
                if x.text in opening:
                    depth += 1
                elif x.text in closing:
                    depth -= 1
                elif depth == 1 and x.kind == "ident" and toks[j + 1].text == ":":
                    field = FIELD_BACK.get(x.text, x.text)
                    if field in RELATIONS:
                        rels.append((field, []))
                    else:
                        field = None
                elif field and x.kind == "ident" and not (x.text in ("primary", "soft") and toks[j + 1].text == "("):
                    rels[-1][1].append(x.text)
                j += 1
            sig.append(("decl", ident, rels))
            i = j
        elif t.kind == "ident" and i + 1 < len(toks) and toks[i + 1].text == "(" and t.text in (
                "survives", "tolerates", "meetsRto", "meetsRpo"):
            name, args, i = read_call(toks, i, text)
            sig.append(("check", name, args))
        else:
            i += 1
    return sig


FIELD_BACK = {v: k for k, v in FIELDS.items()}


def guard(label, old, new):
    old_sig, new_sig = signature(read(old)[0]), new_signature(new)
    if old_sig != new_sig:
        for x, y in zip(old_sig, new_sig):
            if x != y:
                raise Refuse(f"{label}: the order guard failed: {x} became {y}")
        raise Refuse(f"{label}: the order guard failed: {len(old_sig)} facts became {len(new_sig)}")


# ---- spelling for text that only quotes a name ----------------------------------------------

SPELL = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(sorted(SPELLING, key=len, reverse=True)) + r")(?![A-Za-z0-9_])")
OVER = re.compile(r'\.over\((\\?)(?:"?)([A-Za-z_][A-Za-z0-9_]*)(?:"?)\)')


def spell(text, escaped=False):
    """Applies the table to prose, output and messages. `.over(zone)` becomes `.over("zone")`."""
    text = SPELL.sub(lambda m: SPELLING[m.group(1)], text)
    q = '\\"' if escaped else '"'
    return re.sub(r"\.over\((?!\\?\")([A-Za-z_][A-Za-z0-9_]*)\)", lambda m: f".over({q}{m.group(1)}{q})", text)


def spell_comments(text):
    """The spelling table applied to the comments of model text, and nowhere else: a string
    holds data, and a `source` URL holds `//`."""
    toks, comments = lex(text)
    out, pos = [], 0
    for c in comments:
        out.append(text[pos:c.start])
        out.append(spell(c.text).replace("`import aws`", "`import { ... } from \"aws\"`")
                   .replace("`import gcp`", "`import { ... } from \"gcp\"`"))
        pos = c.end
    out.append(text[pos:])
    return "".join(out)


NEW_FORM = re.compile(r"(?m)^(?:export\s+)?(?:interface|const)\s+\w+")


def already_new(text):
    return bool(NEW_FORM.search(text)) and not OLD_DECL.search(text)


# ---- code spans in prose ----------------------------------------------------------------------

STRING_FIELDS = {"type", "scope", "mode", "replication"}
VALUE_FIELDS = STRING_FIELDS | {
    "sla", "estimate", "mtbf", "mttr", "maxRepair", "backupInterval", "maxRestore", "retention",
    "needs", "switchover", "fencing", "maxLag", "slo", "window", "rto", "rpo", "maxOutages",
    "maxDetection", "degradedBelow"}
RELATION_FIELDS = {"in", "fulfils", "requires", "backsUp", "fails", "destroys", "corrupts"}
NAME = r"(?:[A-Z][A-Za-z0-9_]*|<[^<>`]+>)"
NUMBER = r"[0-9]+(?:\.[0-9]+)?[smhd]?"
# A value is a word only for the fields that take one, so `switchover term` (the heading of an
# output column) stays as it is.
FIELD_VALUE = re.compile(
    r"(?:(" + "|".join(sorted(STRING_FIELDS, key=len, reverse=True)) + r") ([a-z][a-z0-9]*)"
    r"|(fencing) (on|off)"
    r"|(" + "|".join(sorted(VALUE_FIELDS - STRING_FIELDS - {"fencing"}, key=len, reverse=True))
    + r") (" + NUMBER + r"))(?= |$)")
RELATION_SPAN = re.compile(
    r"^(" + "|".join(sorted(RELATION_FIELDS, key=len, reverse=True)) + r") (" + NAME + r"(?:, " + NAME
    + r")*)(?: (primary|soft))?$")


def field_value(name, value):
    if name == "fencing":
        return {"on": "true", "off": "false"}.get(value, value)
    if name in STRING_FIELDS:
        return f'"{value}"'
    return value


def inline_span(code):
    """The new spelling of a code span that holds one or more clauses of the earlier notation:
    `fulfils A, B primary`, `replication async maxLag 5s`, `mtbf 4000h mttr 30m`. Any other span
    comes back as it is."""
    m = RELATION_SPAN.match(code)
    if m:
        field, names, word = m.groups()
        items = names.split(", ")
        if word:
            items = [f"{word}({n})" for n in items]
        return f"{field}: [{', '.join(items)}]"
    if " " not in code:
        return code
    parts, rest = [], code
    while rest:
        v = FIELD_VALUE.match(rest)
        if not v:
            return code
        name, value = [(v.group(i), v.group(i + 1)) for i in (1, 3, 5) if v.group(i)][0]
        parts.append(f"{name}: {field_value(name, value)}")
        rest = rest[v.end():].lstrip(" ")
    return ", ".join(parts)


CODE_SPAN = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")


def prose(text):
    """The table, the clause words and the code spans of text between fences."""
    # A line about the `OldForm` diagnostic names the earlier spellings on purpose.
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if "OldForm" in line:
            continue
        line = spell(line)
        line = CODE_SPAN.sub(lambda m: "`" + inline_span(m.group(1)) + "`", line)
        lines[i] = re.sub(r"節(?= ?`)", "項目", line)
    return "\n".join(lines)


# ---- drivers --------------------------------------------------------------------------------

def migrate_model(files, builtin=False):
    return convert(files, builtin)


NAMED = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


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


def mask(text):
    """Makes the text of a `format!` string readable: a `{name}` at the very end is set aside, and
    one inside a line becomes an identifier. Any other brace is not understood."""
    tail = ""
    m = re.search(r"\n?(\{[A-Za-z_][A-Za-z0-9_]*\})\Z", text)
    if m:
        tail = text[m.start(1):]
        text = text[:m.start(1)]
    placeholders = bool(NAMED.search(text)) or bool(tail)
    text = NAMED.sub(lambda m: f"PH_{m.group(1)}_", text)
    if "{" in text or "}" in text:
        raise Skip("a format string with `{}` or `{{`")
    return text, tail, placeholders


def unmask(text, tail):
    return re.sub(r"PH_([A-Za-z_][A-Za-z0-9_]*?)_(?![A-Za-z0-9_])", r"{\1}", text) + tail


def unescape(raw):
    if re.search(r"\\[^n\"\\]", raw):
        raise Skip("a string with escapes other than \\n, \\\" and \\\\")
    return raw.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")


def escape(text):
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


OLD_DECL = re.compile(r"(?m)(?:^|(?<=[\s\"`]))(?:domain|component|role|service|scenario|profile|property)\s+\w+\s+\\?\"")
PURE_PREDICATES = re.compile(
    r'^(?:\s*(?:survives|tolerates|meets_rto|meets_rpo|fails|within|placed)\([^)\n]*\)(?:\.\w+\([^)\n]*\))*\s*)+$')
OLD_NAME = re.compile(r"(?<![A-Za-z0-9_.])(?:" + "|".join(SPELLING) + r")(?![A-Za-z0-9_])")


def is_model(raw):
    """Whether a literal (unescaped) is a whole old-grammar model or a list of old checks."""
    return bool(OLD_DECL.search(raw) or PURE_PREDICATES.match(raw))


def migrate_rust(path, check):
    src = Path(path).read_text()
    edits, notes, failed = [], [], False
    # In a source file only the unit tests hold models; the rest quotes the new spellings.
    first = src.find("#[cfg(test)]") if "src" in Path(path).parts else 0
    if first < 0:
        return notes, failed, False
    for start, end, raw, kind in literals(src):
        if start < first:
            continue
        line = src.count("\n", 0, start) + 1
        text = raw
        try:
            text = unescape(raw) if kind == "str" else raw
        except Skip:
            text = None
        new = raw
        if text is not None and is_model(text):
            try:
                masked, tail, placeholders = mask(text)
                converted = convert([(f"{path}:{line}", masked)])[0]
                if placeholders:
                    converted = converted.replace("{", "{{").replace("}", "}}")
                body = unmask(converted, tail)
                multiline = "\n" in raw
                new = body if kind == "raw" else (escape(body).replace("\\n", "\n") if multiline else escape(body))
            except Skip as e:
                notes.append(f"{path}:{line}: manual: {e}")
            except Refuse as e:
                notes.append(f"{path}:{line}: FAIL: {e}")
                failed = True
        elif OLD_NAME.search(raw) or re.search(r"\.over\((?!\\?\")\w+\)", raw):
            new = spell(raw, escaped=(kind == "str"))
        if new != raw:
            edits.append((start, end, new))
    if edits and not check:
        for start, end, new in sorted(edits, reverse=True):
            src = src[:start] + new + src[end:]
        Path(path).write_text(src)
    return notes, failed, bool(edits)


FENCE = re.compile(r"^(```[^\n]*)\n(.*?)^```[ \t]*$", re.S | re.M)


def migrate_markdown(path, check):
    src = Path(path).read_text()
    notes, failed, changed = [], False, False

    def block(m):
        nonlocal failed, changed
        body = m.group(2)
        line = src.count("\n", 0, m.start()) + 1
        new = body
        if re.search(r"^\s*(?:domain|component|role|service|scenario|profile|property)\s+\w+\s+\"", body, re.M) \
                and not re.search(r"^\s+(?:basic events|availability|slo|minimal cut sets|importance)", body, re.M):
            try:
                new = convert([(f"{path}:{line}", body)])[0]
            except (Skip, Refuse) as e:
                notes.append(f"{path}:{line}: manual: {e}")
                new = body
        elif OLD_NAME.search(body) or re.search(r"\.over\((?!\")\w+\)", body):
            new = spell(body)
        if new != body:
            changed = True
        return m.group(1) + "\n" + new + "```"

    # Prose names the checks and fields too, so the table applies between the fences.
    out, pos = [], 0
    for m in FENCE.finditer(src):
        out.append(prose(src[pos:m.start()]))
        out.append(block(m))
        pos = m.end()
    out.append(prose(src[pos:]))
    out = "".join(out)
    changed = changed or out != src
    if changed and not check:
        Path(path).write_text(out)
    return notes, failed, changed


def main(argv):
    check, args = False, []
    for a in argv:
        if a == "--check":
            check = True
        else:
            args.append(a)
    if not args:
        print(__doc__, file=sys.stderr)
        return 2
    failed, changed = False, False
    for a in args:
        p = Path(a)
        try:
            if p.suffix == ".rs":
                notes, bad, did = migrate_rust(p, check)
            elif p.suffix == ".md":
                notes, bad, did = migrate_markdown(p, check)
            else:
                paths = sorted(p.glob("*.infra")) if p.is_dir() else [p]
                files = [(str(q), q.read_text()) for q in paths]
                builtin = any("presets" in q.parts for q in paths)
                if all(already_new(t) for _, t in files):
                    new = [spell_comments(t) for _, t in files]
                else:
                    new = migrate_model(files, builtin)
                did = False
                for q, t in zip(paths, new):
                    if t != q.read_text():
                        did = True
                        if not check:
                            q.write_text(t)
                notes, bad = [], False
            for n in notes:
                print(n, file=sys.stderr)
            failed |= bad
            changed |= did
        except (Skip, Refuse) as e:
            print(f"FAIL {a}: {e}", file=sys.stderr)
            failed = True
    if check and changed:
        print("would change", file=sys.stderr)
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
