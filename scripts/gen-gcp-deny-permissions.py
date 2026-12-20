#!/usr/bin/env python3
"""Generates crates/infracle-core/src/terraform/gcp_deny_permissions.tsv, the permissions that
GCP IAM deny policies support, from the page "Permissions supported in deny policies"
(Decision 12 of docs/guardrail-import.md).

Usage:
    gen-gcp-deny-permissions.py PAGE.html --fetched YYYY-MM-DD [-o OUT]
    gen-gcp-deny-permissions.py --fetch [-o OUT]   # downloads the page, dates it today (UTC)

Each data line is `V2<TAB>V1`: the deny-policy name exactly as the page gives it
(SERVICE_FQDN/RESOURCE.VERB) and the IAM v1 name (SERVICE_ID.RESOURCE.VERB). The v1 name is

* the one the page states in the row ("Note: In the IAM v1 API, this permission is named X."),
* otherwise the page's rule: SERVICE_FQDN minus the `.googleapis.com` suffix;
* for a wildcard row (`*` in RESOURCE or VERB) of a service where some rows carry a stated v1
  name, the service ID its concrete member rows share, as the page states no v1 name for
  wildcard rows; `-` when the members disagree. These rows are listed in the header.

An alias the page gives ("Aliases: Y") gets its own line with the v1 name of the row it is an
alias of, since the page says either name can be used in deny policies.

Only the standard library is used. The parser accepts the four cell shapes the page used when
this script was written and exits non-zero on any other, so a changed page fails loudly.
"""
import argparse
import datetime
import html.parser
import os
import re
import sys
import urllib.request

URL = "https://cloud.google.com/iam/docs/deny-permissions-support"
SUFFIX = ".googleapis.com"
DEFAULT_OUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "crates", "infracle-core", "src", "terraform", "gcp_deny_permissions.tsv",
)
V2_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.googleapis\.com/[A-Za-z0-9_*]+\.[A-Za-z0-9_*]+")
V1_RE = re.compile(r"[a-z0-9]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_]+")
NOTE_V1 = "<C> Note: In the IAM v1 API, this permission is named <C>."
ALIASES = "<C> Aliases: <C>"
ORGPOLICY_NOTE = (
    "<C> Note: This permission is for the Organization Policy <C> API. It doesn't prevent "
    "principals from setting organization policies using the Organization Policy <C> API."
)


class TableParser(html.parser.HTMLParser):
    """Collects the rows of the page's tables: each cell's text, <code> texts and attributes."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self.depth = 0
        self.row = None
        self.cell = None
        self.code = None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.tables.append([])
        if not self.depth:
            return
        if tag == "tr":
            self.row = []
        elif tag in ("td", "th"):
            self.cell = {"tag": tag, "text": "", "codes": [], "attrs": dict(attrs)}
        elif tag == "code":
            self.code = ""

    def handle_endtag(self, tag):
        if not self.depth:
            return
        if tag == "table":
            self.depth -= 1
        elif tag == "code" and self.code is not None:
            if self.cell is not None:
                self.cell["codes"].append(self.code)
            self.code = None
        elif tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append(self.cell)
            self.cell = None
        elif tag == "tr" and self.row is not None:
            self.tables[-1].append(self.row)
            self.row = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell["text"] += data
        if self.code is not None:
            self.code += data


def fail(msg):
    sys.exit(f"gen-gcp-deny-permissions: {msg}")


def shape(cell):
    """The cell text with whitespace collapsed and each <code> text replaced by <C>."""
    text = " ".join(cell["text"].split())
    for code in sorted(cell["codes"], key=len, reverse=True):
        text = text.replace(code, "<C>")
    return text


def rule_v1(v2):
    fqdn, rest = v2.split("/", 1)
    if not fqdn.endswith(SUFFIX):
        fail(f"{v2}: FQDN does not end in {SUFFIX}")
    return fqdn[: -len(SUFFIX)] + "." + rest


def parse(page):
    parser = TableParser()
    parser.feed(page)
    tables = [t for t in parser.tables
              if t and [" ".join(c["text"].split()) for c in t[0]] == ["Service", "Supported permissions"]]
    if len(tables) != 1:
        fail(f"expected one table headed Service / Supported permissions, found {len(tables)}")
    header, *rows = tables[0]
    rowspan_total = 0
    entries = []  # (v2, stated v1 or None, aliases)
    for row in rows:
        if len(row) == 2:
            rowspan_total += int(row[0]["attrs"].get("rowspan", "1"))
        elif len(row) != 1:
            fail(f"row with {len(row)} cells: {row}")
        cell = row[-1]
        codes = [" ".join(c.split()) for c in cell["codes"]]
        kind = shape(cell)
        if kind == "<C>":
            entries.append((codes[0], None, []))
        elif kind == NOTE_V1 and len(codes) == 2:
            if not V1_RE.fullmatch(codes[1]):
                fail(f"{codes[0]}: stated v1 name {codes[1]!r} is not SERVICE_ID.RESOURCE.VERB")
            entries.append((codes[0], codes[1], []))
        elif kind == ALIASES and len(codes) == 2:
            entries.append((codes[0], None, [codes[1]]))
        elif kind == ORGPOLICY_NOTE and codes[1:] == ["v1", "v2"]:
            entries.append((codes[0], None, []))
        else:
            fail(f"unknown cell shape {kind!r} with codes {codes}")
    if rowspan_total != len(rows):
        fail(f"service rowspans add up to {rowspan_total}, but the table has {len(rows)} rows")
    for v2, _, aliases in entries:
        for name in [v2, *aliases]:
            if not V2_RE.fullmatch(name):
                fail(f"{name!r} is not SERVICE_FQDN/RESOURCE.VERB")
    return entries


def resolve(entries):
    """Returns ({v2: v1}, primary count, alias count, wildcard rows resolved from members)."""
    stated_fqdns = {v2.split("/")[0] for v2, v1, _ in entries if v1 is not None}
    concrete = {}
    for v2, v1, _ in entries:
        if "*" not in v2:
            concrete[v2] = v1 if v1 is not None else rule_v1(v2)
    out = {}
    from_members = []

    def put(name, v1):
        if name in out:
            fail(f"{name} listed twice")
        out[name] = v1

    for v2, v1, aliases in entries:
        fqdn, rest = v2.split("/", 1)
        if v1 is None and "*" in rest and fqdn in stated_fqdns:
            resource, verb = rest.split(".", 1)
            members = [c for c in concrete
                       if c.split("/")[0] == fqdn
                       and (resource == "*" or c.split("/", 1)[1].split(".", 1)[0] == resource)]
            ids = sorted({concrete[m].split(".", 1)[0] for m in members})
            v1 = f"{ids[0]}.{rest}" if len(ids) == 1 else "-"
            from_members.append((v2, v1, ids, len(members)))
        elif v1 is None:
            v1 = rule_v1(v2)
        put(v2, v1)
        for alias in aliases:
            put(alias, v1)
    n_alias = sum(len(a) for _, _, a in entries)
    return out, len(entries), n_alias, from_members


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("page", nargs="?", help="downloaded HTML of the page")
    ap.add_argument("--fetch", action="store_true", help=f"download {URL} instead")
    ap.add_argument("--fetched", help="date the page was downloaded (YYYY-MM-DD, UTC)")
    ap.add_argument("-o", "--out", default=DEFAULT_OUT)
    args = ap.parse_args()
    if args.fetch == bool(args.page):
        ap.error("give either PAGE.html or --fetch")
    if args.fetch:
        req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req) as resp:
            page = resp.read().decode("utf-8")
        fetched = args.fetched or datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    else:
        if not args.fetched:
            ap.error("--fetched DATE is required with a downloaded page")
        with open(args.page, encoding="utf-8") as f:
            page = f.read()
        fetched = args.fetched
    datetime.date.fromisoformat(fetched)

    table, n_primary, n_alias, from_members = resolve(parse(page))
    lines = [
        f"# Permissions supported in GCP IAM deny policies, from {URL}",
        f"# (fetched {fetched}; redirects to docs.cloud.google.com).",
        "# Generated by scripts/gen-gcp-deny-permissions.py; do not edit by hand.",
        f"# {len(table)} rows: {n_primary} table rows and {n_alias} aliases the page gives.",
        "# Columns: v2 name as the page gives it (SERVICE_FQDN/RESOURCE.VERB), TAB, v1 name",
        "# (SERVICE_ID.RESOURCE.VERB): the page's per-row note where it states one, else the",
        "# FQDN minus .googleapis.com; an alias carries the v1 name of the row it aliases.",
        "# The page states no v1 name for wildcard rows; in services with stated exceptions these",
        "# take the service ID their concrete members share (- when the members disagree):",
    ]
    for v2, v1, ids, n in sorted(from_members):
        lines.append(f"#   {v2} -> {v1} (members: {n}, service IDs: {', '.join(ids) or 'none'})")
    lines += [f"{v2}\t{table[v2]}" for v2 in sorted(table)]
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {args.out}: {len(table)} rows ({n_primary} table rows, {n_alias} aliases, "
          f"{len(from_members)} wildcard rows resolved from members)", file=sys.stderr)


if __name__ == "__main__":
    main()
