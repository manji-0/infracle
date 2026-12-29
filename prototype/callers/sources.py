"""The quotes of docs/callers.md: each has to stand on the page that its line links to.

usage: python3 -I sources.py --urls         the pages, one per line
       python3 -I sources.py --pages DIR    every quote against the downloaded pages

A file is named as in ../permissions/compute/sources.py: the URL without its scheme, `/` as `_`, and `.html` at the end. The
pages are not tracked. A quote is any text of 25 characters or more between double quotes, on a line that links to a page
of a provider; `…` in it leaves something out. One without a link is of a memo of this repository and is not looked for.
"""
import html
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MEMO = os.path.join(HERE, "..", "..", "docs", "callers.md")
LINK = re.compile(r"\]\((https://(?:docs\.aws\.amazon|docs\.cloud\.google)\.com/[^)#]+)")


def norm(text):
    text = re.sub(r"<(script|style)\b.*?</\1>", "", text, flags=re.S)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    text = text.replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"').replace("`", "").replace("\u00a0", " ")
    return re.sub(r"\s+", " ", text)


def name(url):
    return re.sub(r"\.html$", "", url.split("://")[1].replace("/", "_")) + ".html"


def main():
    quotes, last = [], []
    for n, line in enumerate(open(MEMO, encoding="utf-8"), 1):
        links = LINK.findall(line)
        last = links or (last if "| The same |" in line else [])
        for q in re.findall(r'"([^"]{25,}?)"', line) if last else []:
            quotes.append((n, q, last))
    urls = sorted({u for _, _, links in quotes for u in links})
    if "--urls" in sys.argv:
        print("\n".join(urls))
        return 0
    if "--pages" not in sys.argv:
        sys.exit(__doc__)
    folder = sys.argv[sys.argv.index("--pages") + 1]
    pages, bad = {}, []
    for u in urls:
        path = os.path.join(folder, name(u))
        pages[u] = norm(open(path, encoding="utf-8", errors="replace").read()) if os.path.exists(path) else None
        if pages[u] is None:
            bad.append(f"no page {name(u)}")
    for n, q, links in quotes:
        parts = [p.strip(" .,;:") for p in re.split(r"\.\.\.|…", norm(q))]
        if not any(all(p in pages[u] for p in parts) for u in links if pages[u]):
            bad.append(f"line {n}: not on {' or '.join(links)}: {q}")
    print("\n".join(bad))
    print(f"sources.py: {len(quotes)} quotes, {len(urls)} pages, problems {len(bad)}")
    return 1 if bad or not quotes else 0


if __name__ == "__main__":
    sys.exit(main())
