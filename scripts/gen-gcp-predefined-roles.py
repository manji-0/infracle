#!/usr/bin/env python3
"""Generates the table of Google Cloud predefined roles and the permissions each holds, from the
IAM "Roles and permissions" reference pages (docs/managed-templates.md, Decisions 6 and 15), and
the projection of that map the import reads.

Usage:
    gen-gcp-predefined-roles.py --fetch CACHE_DIR [-o OUT]                # downloads, dates it today (UTC)
    gen-gcp-predefined-roles.py CACHE_DIR --fetched YYYY-MM-DD [-o OUT]   # reads pages already downloaded
    gen-gcp-predefined-roles.py --project [--permissions "P ..."] [-o PROJECTION]
        # the projection, from the whole map: each role, its permission count, the SHA-256 of its
        # whole list, and the permissions the import reads that it holds. The permissions are the
        # ones the existing projection's header names unless --permissions gives others (a new row
        # of the action table); the crate's unit test names them when they differ.

The index page https://docs.cloud.google.com/iam/docs/roles-permissions links one page per
service. Each service page has two tables:

* the roles of the service: per role an `<h4 class="role-title" id="ROLE">`, its title, its
  description and its permissions (a wildcard group `x.y.*` is shown with its members listed);
* the permissions of the service: per permission an `<h4 class="permission-name" id="PERM">` and
  every role that holds it, of any service, the basic roles (`roles/admin`, `roles/writer`,
  `roles/reader`, `roles/owner`, `roles/editor`, `roles/viewer`) and service agent roles included.

The basic roles have no roles table of their own, so the generated role-to-permission map is the
inverse of the permissions tables. The script checks it against every roles table: each permission
a roles table lists for a role must be one the permissions tables give that role, and the other way
round: each permission the permissions tables give a role that has a roles table must be in it.
A disagreement is listed in the header, not
silently resolved.

Output: `ROLE<TAB>TITLE<TAB>PERMISSION_COUNT<TAB>SHA256<TAB>PERMISSIONS` per role, in role order,
PERMISSIONS space-separated in sorted order, SHA256 over that field. The header names the source,
the fetch date, the counts and the SHA-256 of the data lines.

Only the standard library is used. A page whose tables do not have the shapes this script was
written against makes it exit non-zero.
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import html
import os
import re
import sys
import time
import urllib.request

ORIGIN = "https://docs.cloud.google.com"
INDEX = ORIGIN + "/iam/docs/roles-permissions"
DEFAULT_OUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "prototype", "permissions", "templates", "data", "gcp-predefined-roles.tsv",
)
PROJECTION = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "crates", "infracle-core", "src", "terraform", "gcp_predefined_roles.tsv",
)
PAGE_RE = re.compile(r'href="(/iam/docs/roles-permissions/[A-Za-z0-9_.-]+)"')
PERM_H4 = re.compile(r'<h4 class="permission-name[^"]*" id="([^"]+)"')
ROLE_H4 = re.compile(r'<h4 class="role-title[^"]*" id="([^"]+)" data-text="([^"]*)"')
ROLE_NAME = re.compile(r'<code class="role-name"[^>]*>(roles/.*?)</code>', re.S)
CODE = re.compile(r"<code[^>]*>(.*?)</code>", re.S)
WILDCARD_SPAN = re.compile(r'<span class="iamperm-wildcard">.*?</span>', re.S)
# A v1 name (SERVICE.RESOURCE.VERB), or the few the pages give in another form (the v2 form
# SERVICE_FQDN/RESOURCE.VERB, some on a partner's domain), kept as written: no space, a dot.
PERM_SHAPE = re.compile(r"^[A-Za-z0-9_.:/-]+\.[A-Za-z0-9_-]+$")
PERM_CODE = re.compile(r'<h4 class="permission-name[^"]*"[^>]*>\s*<code[^>]*>(.*?)</code>', re.S)


def text(fragment):
    return html.unescape(re.sub(r"<[^>]+>", "", fragment)).strip()


def get(url, tries=4):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; docs-table-generator)"})
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            if i == tries - 1:
                raise RuntimeError(f"{url}: {e}") from e
            time.sleep(2 ** i)


def page_name(path):
    return path.rsplit("/", 1)[-1]


def fetch(cache):
    os.makedirs(cache, exist_ok=True)
    index = get(INDEX)
    with open(os.path.join(cache, "_index.html"), "wb") as f:
        f.write(index)
    pages = sorted(set(PAGE_RE.findall(index.decode("utf-8"))))

    def one(path):
        out = os.path.join(cache, page_name(path) + ".html")
        if os.path.exists(out) and os.path.getsize(out) > 0:
            return
        body = get(ORIGIN + path)
        with open(out, "wb") as f:
            f.write(body)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(one, pages))


def tables(page):
    """Each top-level <table>...</table> of the page."""
    return re.findall(r"<table.*?</table>", page, re.S)


def parse_page(name, page):
    """(permission -> roles, role -> (title, permissions)) of one service page."""
    holders = {}
    roles = {}
    for table in tables(page):
        if 'class="permission-name' in table:
            cuts = [m.start() for m in PERM_H4.finditer(table)] + [len(table)]
            for a, b in zip(cuts, cuts[1:]):
                seg = table[a:b]
                code = PERM_CODE.match(seg)
                if not code:
                    sys.exit(f"{name}: a permission row with no <code> name")
                perm = text(code.group(1))
                if not PERM_SHAPE.match(perm):
                    sys.exit(f"{name}: a permission row of an unknown shape: {perm!r}")
                found = [text(r) for r in ROLE_NAME.findall(seg)]
                if any(not r.startswith("roles/") or " " in r for r in found):
                    sys.exit(f"{name}: {perm}: a role of an unknown shape: {found!r}")
                if perm in holders and set(holders[perm]) != set(found):
                    sys.exit(f"{name}: {perm} listed twice with different roles")
                holders[perm] = found
        if 'class="role-title' in table:
            cuts = [m.start() for m in ROLE_H4.finditer(table)] + [len(table)]
            for a, b in zip(cuts, cuts[1:]):
                seg = table[a:b]
                m = ROLE_H4.match(seg)
                ident = text(seg[seg.find("(<code"):seg.find("</code>)") + 7]) if "(<code" in seg else ""
                ident = ident.strip("()")
                if not ident.startswith("roles/"):
                    sys.exit(f"{name}: role {m.group(1)}: no roles/ identifier")
                cell = seg.find('class="role-permissions"')
                if cell < 0:
                    sys.exit(f"{name}: role {ident}: no permissions cell")
                perm_cell = WILDCARD_SPAN.sub("", seg[cell:])
                perms = [text(c) for c in CODE.findall(perm_cell)]
                perms = [p for p in perms if p]
                bad = [p for p in perms if not PERM_SHAPE.match(p)]
                if bad:
                    sys.exit(f"{name}: role {ident}: permissions of an unknown shape: {bad[:3]!r}")
                roles[ident] = (m.group(2).strip(), sorted(set(perms)))
    return holders, roles


def parse(cache):
    with open(os.path.join(cache, "_index.html"), encoding="utf-8") as f:
        pages = sorted(set(PAGE_RE.findall(f.read())))
    holders = {}
    tables_of_roles = {}
    page_of_perm = {}
    for path in pages:
        name = page_name(path)
        with open(os.path.join(cache, name + ".html"), encoding="utf-8") as f:
            h, r = parse_page(name, f.read())
        for perm, rs in h.items():
            if perm in holders and set(holders[perm]) != set(rs):
                sys.exit(f"{perm}: two pages give different roles ({page_of_perm[perm]}, {name})")
            holders[perm] = rs
            page_of_perm[perm] = name
        for role, v in r.items():
            if role in tables_of_roles and tables_of_roles[role][1] != v[1]:
                sys.exit(f"{role}: two roles tables disagree")
            tables_of_roles[role] = v
    role_perms = {}
    for perm, rs in holders.items():
        for role in rs:
            role_perms.setdefault(role, set()).add(perm)
    # Cross-check: the roles tables against the inverse of the permissions tables.
    disagree = []
    for role, (_, perms) in tables_of_roles.items():
        inv = role_perms.get(role, set())
        missing = [p for p in perms if p in holders and p not in inv]
        unlisted = [p for p in perms if p not in holders]
        if missing:
            disagree.append(f"{role}: {len(missing)} permissions its roles table lists are not given it by the permissions tables (e.g. {missing[0]})")
        if unlisted:
            disagree.append(f"{role}: {len(unlisted)} permissions its roles table lists have no permissions-table row (e.g. {unlisted[0]})")
    # And the other way: each role a permissions table names, where that role has a roles table,
    # must have the permission in it.
    for role, inv in role_perms.items():
        if role not in tables_of_roles:
            continue
        listed = set(tables_of_roles[role][1])
        extra = sorted(p for p in inv if p not in listed)
        if extra:
            disagree.append(f"{role}: {len(extra)} permissions the permissions tables give it are not in its roles table (e.g. {extra[0]})")
    titles = {role: v[0] for role, v in tables_of_roles.items()}
    # A role only a roles table lists (no permission row names it) still has its permissions.
    for role, (_, perms) in tables_of_roles.items():
        role_perms.setdefault(role, set()).update(perms)
    return role_perms, titles, holders, disagree, len(pages)


def project(whole, out, permissions):
    """Writes the projection of the whole map `whole` the import reads (Decision 6 (b))."""
    header, roles = [], []
    with open(whole, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                header.append(line.rstrip("\n"))
                continue
            role, _, count, sha, field = line.rstrip("\n").split("\t")
            roles.append((role, count, sha, set(field.split())))
    if permissions is None:
        with open(out, encoding="utf-8") as f:
            named = [l for l in f if l.startswith("# Permissions read: ")]
        if len(named) != 1:
            sys.exit(f"{out} names no permissions; give --permissions")
        permissions = named[0][len("# Permissions read: "):].split()
    permissions = sorted(set(permissions))
    fetched = re.search(r"fetched (\d{4}-\d{2}-\d{2}) UTC", "\n".join(header)).group(1)
    digest = re.search(r"SHA-256 of the data lines: ([0-9a-f]{64})", "\n".join(header)).group(1)
    lines = ["\t".join([role, count, sha, " ".join(p for p in permissions if p in held)])
             for role, count, sha, held in roles]
    body = "".join(line + "\n" for line in lines)
    head = [
        "# Google Cloud predefined roles as the import reads them: the projection of",
        "# prototype/permissions/templates/data/gcp-predefined-roles.tsv (fetched "
        f"{fetched} UTC; SHA-256 of its data lines {digest}).",
        f"# {len(lines)} roles. Each line: role, the number of its permissions, the SHA-256 of its whole",
        "# list (as the map gives it), and the permissions read below that it holds.",
        "# Permissions read: " + " ".join(permissions),
        f"# SHA-256 of the data lines: {hashlib.sha256(body.encode()).hexdigest()}",
        "# Generated by scripts/gen-gcp-predefined-roles.py --project; do not edit.",
    ]
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(head) + "\n" + body)
    print(f"{len(lines)} roles, {len(permissions)} permissions -> {out}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cache", nargs="?")
    ap.add_argument("--fetch", metavar="CACHE_DIR")
    ap.add_argument("--fetched", metavar="YYYY-MM-DD")
    ap.add_argument("--project", action="store_true")
    ap.add_argument("--permissions")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()
    if a.project:
        project(DEFAULT_OUT, a.out or PROJECTION, a.permissions.split() if a.permissions else None)
        return
    a.out = a.out or DEFAULT_OUT
    if a.fetch:
        cache = a.fetch
        fetch(cache)
        fetched = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    elif a.cache and a.fetched:
        cache, fetched = a.cache, a.fetched
    else:
        ap.error("give --fetch CACHE_DIR, or CACHE_DIR --fetched YYYY-MM-DD")
    role_perms, titles, holders, disagree, n_pages = parse(cache)
    lines = []
    for role in sorted(role_perms):
        perms = sorted(role_perms[role])
        field = " ".join(perms)
        sha = hashlib.sha256(field.encode()).hexdigest()
        title = titles.get(role, "(basic role: no roles table)" if "." not in role[6:] else "")
        lines.append("\t".join([role, title, str(len(perms)), sha, field]))
    body = "".join(line + "\n" for line in lines)
    digest = hashlib.sha256(body.encode()).hexdigest()
    header = [
        f"# Google Cloud predefined roles and their permissions, from {INDEX} and the {n_pages} service",
        f"# pages it links (fetched {fetched} UTC). A role's permissions are every permission whose row in a",
        "# permissions table lists the role (the basic roles have no roles table of their own), joined with",
        "# the permissions its own roles table lists.",
        f"# {len(lines)} roles, {len(holders)} permissions.",
        f"# Disagreements between the roles tables and the permissions tables: {len(disagree)}.",
    ]
    header += [f"#   {d}" for d in disagree[:50]]
    if len(disagree) > 50:
        header.append(f"#   ... and {len(disagree) - 50} more")
    header += [
        "# Columns: role, title, number of permissions, SHA-256 of the permissions field, permissions.",
        f"# SHA-256 of the data lines: {digest}",
        "# Generated by scripts/gen-gcp-predefined-roles.py; do not edit.",
    ]
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("\n".join(header) + "\n" + body)
    print(f"{len(lines)} roles, {len(holders)} permissions, {len(disagree)} disagreements -> {a.out} "
          f"({len(body)} bytes of data)", file=sys.stderr)


if __name__ == "__main__":
    main()
