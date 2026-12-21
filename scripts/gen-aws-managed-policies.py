#!/usr/bin/env python3
"""Generates the table of AWS managed policies, whole documents, from the AWS Managed Policy
Reference Guide (docs/managed-templates.md, Decisions 1 to 4 and 15). The import reads the output
whole (`crates/infracle-core/src/terraform/aws_managed_policies.tsv`), and a unit test recomputes
its hashes.

Usage:
    gen-aws-managed-policies.py --fetch CACHE_DIR [-o OUT]      # downloads every page, dates it today (UTC)
    gen-aws-managed-policies.py CACHE_DIR --fetched YYYY-MM-DD [-o OUT]   # reads pages already downloaded

The guide lists its pages in `toc-contents.json`; each policy page has a Markdown version
(`<name>.md`, linked from the page as "View a markdown version of this page") with the policy's
type, creation and edit times, ARN, default version and its JSON document. The script reads those
fields and nothing else.

Each data line is `ARN<TAB>VERSION<TAB>EDITED<TAB>TYPE<TAB>SHA256<TAB>DOCUMENT`: the ARN exactly as
the page gives it (always the `aws` partition), the default version (`v<N>`), the edit time of
that version as the page gives it, the policy type, the SHA-256 of DOCUMENT, and the document
minified (`json.dumps(..., separators=(",", ":"), sort_keys=False)`, key order kept). Lines are
in ARN order. The header names the source, the fetch date, the number of policies and the SHA-256
of the data lines.

Only the standard library is used. A page whose fields do not have the shapes this script was
written against makes it exit non-zero, so a changed guide fails loudly.
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import sys
import time
import urllib.request

BASE = "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/"
DEFAULT_OUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "crates", "infracle-core", "src", "terraform", "aws_managed_policies.tsv",
)
NOT_POLICIES = {"about-managed-policy-reference.html", "policy-list.html"}

TYPE_RE = re.compile(r"^\+ \*\*Type\*\*: (.+?)\s*$", re.M)
CREATED_RE = re.compile(r"^\+ \*\*Creation time\*\*: (.+?)\s*$", re.M)
EDITED_RE = re.compile(r"^\+ \*\*Edited time:\*\* (.+?)\s*$", re.M)
ARN_RE = re.compile(r"^\+ \*\*ARN\*\*: `(arn:aws:iam::aws:policy/[^`]+)`\s*$", re.M)
VERSION_RE = re.compile(r"^\*\*Policy version:\*\* (v\d+) \(default\)\s*$", re.M)
JSON_RE = re.compile(r"^```json\n(.*?)\n```\s*$", re.M | re.S)


def get(url, tries=4):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; docs-table-generator)"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            if i == tries - 1:
                raise RuntimeError(f"{url}: {e}") from e
            time.sleep(2 ** i)


def toc_pages(toc):
    out = []

    def walk(n):
        if isinstance(n, dict):
            if "href" in n:
                out.append(n["href"])
            for c in n.get("contents", []):
                walk(c)
        elif isinstance(n, list):
            for c in n:
                walk(c)

    walk(toc)
    return [h for h in out if h.endswith(".html") and h not in NOT_POLICIES]


def fetch(cache):
    os.makedirs(cache, exist_ok=True)
    toc_raw = get(BASE + "toc-contents.json")
    with open(os.path.join(cache, "toc-contents.json"), "wb") as f:
        f.write(toc_raw)
    pages = toc_pages(json.loads(toc_raw))

    def one(href):
        name = href[: -len(".html")]
        path = os.path.join(cache, name + ".md")
        if os.path.exists(path) and os.path.getsize(path) > 0:
            return
        body = get(BASE + name + ".md")
        with open(path, "wb") as f:
            f.write(body)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(one, pages))


def one_field(regex, text, what, name):
    found = regex.findall(text)
    if len(found) != 1:
        sys.exit(f"{name}: expected one {what}, found {len(found)}")
    return found[0]


def parse(cache):
    with open(os.path.join(cache, "toc-contents.json")) as f:
        pages = toc_pages(json.load(f))
    rows = []
    for href in pages:
        name = href[: -len(".html")]
        with open(os.path.join(cache, name + ".md"), encoding="utf-8") as f:
            text = f.read()
        arn = one_field(ARN_RE, text, "ARN", name)
        if arn.rsplit("/", 1)[-1] != name:
            sys.exit(f"{name}: the ARN {arn} does not end in the page's name")
        version = one_field(VERSION_RE, text, "default version", name)
        edited = one_field(EDITED_RE, text, "edit time", name)
        one_field(CREATED_RE, text, "creation time", name)
        type_ = one_field(TYPE_RE, text, "type", name)
        raw = one_field(JSON_RE, text, "JSON document", name)
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as e:
            sys.exit(f"{name}: the JSON document does not parse: {e}")
        if not isinstance(doc, dict) or "Statement" not in doc:
            sys.exit(f"{name}: the JSON document has no Statement")
        mini = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
        sha = hashlib.sha256(mini.encode("utf-8")).hexdigest()
        rows.append((arn, version, edited, type_, sha, mini))
    rows.sort()
    arns = [r[0] for r in rows]
    if len(set(arns)) != len(arns):
        sys.exit("two pages give one ARN")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cache", nargs="?")
    ap.add_argument("--fetch", metavar="CACHE_DIR")
    ap.add_argument("--fetched", metavar="YYYY-MM-DD")
    ap.add_argument("-o", "--out", default=DEFAULT_OUT)
    a = ap.parse_args()
    if a.fetch:
        cache = a.fetch
        fetch(cache)
        fetched = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    elif a.cache and a.fetched:
        cache, fetched = a.cache, a.fetched
    else:
        ap.error("give --fetch CACHE_DIR, or CACHE_DIR --fetched YYYY-MM-DD")
    rows = parse(cache)
    lines = ["\t".join(r) for r in rows]
    body = "".join(line + "\n" for line in lines)
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    by_type = {}
    for r in rows:
        by_type[r[3]] = by_type.get(r[3], 0) + 1
    header = [
        f"# AWS managed policies, whole default versions, from {BASE}",
        f"# (toc-contents.json and each <name>.md page; fetched {fetched} UTC).",
        f"# {len(rows)} policies: "
        + ", ".join(f"{n} {t}" for t, n in sorted(by_type.items())) + ".",
        "# Every ARN is in the aws partition, as the guide gives it; the guide does not cover aws-cn or",
        "# aws-us-gov (docs/managed-templates.md, Decision M3). A deprecated policy is removed from the guide.",
        "# Columns: ARN, default version, edit time of that version, type, SHA-256 of the document, document.",
        f"# SHA-256 of the data lines: {digest}",
        "# Generated by scripts/gen-aws-managed-policies.py; do not edit.",
    ]
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("\n".join(header) + "\n" + body)
    print(f"{len(rows)} policies -> {a.out} ({len(body)} bytes of data)", file=sys.stderr)


if __name__ == "__main__":
    main()
