#!/usr/bin/env python3
"""The sources of docs/compute-roles.md: its action rows and its quotes.

usage: python3 -I sources.py                                 the rows against data/service-reference.tsv
       python3 -I sources.py --pages DIR [DIR ...]           and every quote against the downloaded pages
       python3 -I sources.py --regenerate SREF_DIR           write data/service-reference.tsv from the
                                                             service reference JSON of AWS

Every action of data/rows.tsv must exist in the service reference with the resource type of its row
(`*` for an action without one). The third column of the reference is what the operation of the same
name authorizes besides: where it names iam:PassRole, some use of the call checks it.
Every permission of data/gcp-rows.tsv must be held by a predefined role of P48's data, and must be one
that a deny policy can name, but for those of NOT_DENIABLE, which must not be.
With --pages, the quote of each row must stand on the page the row cites (a file whose name is the URL
without its scheme, `/` as `_`), and every quotation of the memo of 25 characters or more must stand in
some page, or in docs/ for a quotation of an earlier decision. The pages are not tracked.
"""
import html
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
MEMO = os.path.join(REPO, "docs/compute-roles.md")
ROWS, REF = os.path.join(HERE, "data/rows.tsv"), os.path.join(HERE, "data/service-reference.tsv")


# Not in Google's list of the permissions that deny policies support (fetched 2026-12-23).
NOT_DENIABLE = {f"container.{p}" for p in (
    "pods.create", "pods.exec", "deployments.create", "deployments.update", "daemonSets.create",
    "statefulSets.create", "jobs.create", "cronJobs.create")}


def table(path):
    return [ln.rstrip("\n").split("\t") for ln in open(path) if ln.strip() and not ln.startswith("#")]


def norm(t):
    t = html.unescape(re.sub(r"<[^>]+>", " ", t))
    for a, b in (("’", "'"), ("‘", "'"), ("“", '"'), ("”", '"'), ("–", "-"), ("—", "-")):
        t = t.replace(a, b)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"[*`{}]|__", "", t)
    return re.sub(r"\s+", " ", t).strip().lower()


def regenerate(directory):
    want = {}
    for a, _, _, _, _, _, _ in table(ROWS):
        want.setdefault(a.split(":")[0], set()).add(a.split(":")[1])
    lines = ["# From https://servicereference.us-east-1.amazonaws.com/v1/<service>/<service>.json, fetched 2026-12-23",
             "# action\tresource types\tIAM actions the operation of that name authorizes (tagging left out)"]
    for service in sorted(want):
        doc = json.load(open(os.path.join(directory, f"{service}.json")))
        operations = {o["Name"]: o for o in doc.get("Operations", [])}
        for a in doc["Actions"]:
            if a["Name"] in want[service]:
                calls = sorted(f"{x['Service']}:{x['Name']}" for x in operations.get(a["Name"], {}).get("AuthorizedActions", [])
                               if "Tag" not in x["Name"])
                lines.append(f"{service}:{a['Name']}\t{','.join(r['Name'] for r in a.get('Resources', [])) or '*'}\t{','.join(calls)}")
    open(REF, "w").write("\n".join(lines) + "\n")


def main():
    if "--regenerate" in sys.argv:
        return regenerate(sys.argv[-1])
    bad, rows = [], table(ROWS)
    ref = {a: set(r.split(",")) for a, r, *_ in table(REF)}
    for action, _, _, rtype, tag, page, _ in rows:
        if rtype not in ref.get(action, set()):
            bad.append(f"{action} does not act on `{rtype}` in the service reference")
        if tag not in ("page", "inference") or not page.startswith("https://"):
            bad.append(f"{action}: tag {tag}, page {page}")
    roles = open(os.path.join(HERE, "../templates/data/gcp-predefined-roles.tsv")).read()
    denies = open(os.path.join(REPO, "crates/infracle-core/src/terraform/gcp_deny_permissions.tsv")).read()
    google = table(os.path.join(HERE, "data/gcp-rows.tsv"))
    for permission, *_ in google:
        service, rest = permission.split(".", 1)
        if not re.search(rf"[\t ,]{re.escape(permission)}[\s,]", roles):
            bad.append(f"{permission}: no predefined role holds it")
        nameable = re.search(rf"^{re.escape(service)}\.googleapis\.com/{re.escape(rest)}\t", denies, re.M)
        if permission in NOT_DENIABLE and nameable:
            bad.append(f"{permission}: a deny policy can name it now")
        if permission not in NOT_DENIABLE and not nameable:
            bad.append(f"{permission}: a deny policy cannot name it")
    memo = open(MEMO).read() if os.path.exists(MEMO) else ""
    for action, *_ in rows:
        if memo and action.split(":")[1] not in memo:
            bad.append(f"{action} is not in the memo")
    quotes = 0
    if "--pages" in sys.argv:
        pages = {}
        for d in sys.argv[sys.argv.index("--pages") + 1:]:
            for root, _, files in os.walk(d):
                for f in files:
                    pages[re.sub(r"(\.html|\.md)$", "", f)] = norm(open(os.path.join(root, f), errors="replace").read())
        for action, _, _, _, _, page, quote in rows:
            name = page.split("://")[1].replace("/", "_")
            if norm(quote) not in pages.get(name, ""):
                bad.append(f"{action}: not on {page}: {quote}")
        for permission, _, _, _, page, quote in google:
            name = page.split("://")[1].replace("/", "_")
            if norm(quote) not in pages.get(name, ""):
                bad.append(f"{permission}: not on {page}: {quote}")
        docs = [norm(open(os.path.join(REPO, "docs", f)).read()) for f in os.listdir(os.path.join(REPO, "docs"))
                if f.endswith(".md") and f != "compute-roles.md"]
        everything = "\n".join(list(pages.values()) + docs)
        body = re.sub(r"```.*?```", "", memo, flags=re.S).replace('"*"', "*")
        for line in body.splitlines():
            for q in re.findall(r'"([^"]{25,}?)"', line):
                if "|" in q or q.startswith((")", ",", " ")):
                    continue
                quotes += 1
                if not all(p.strip(" .,;:") in everything for p in re.split(r"\.\.\.|…", norm(q)) if len(p.strip(" .,;:")) >= 8):
                    bad.append(f"memo quote not found: {q}")
    for b in bad:
        print(f"  {b}")
    print(f"sources.py: {len(rows)} AWS rows, {len(google)} Google rows, {quotes} memo quotes, problems {len(bad)}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
