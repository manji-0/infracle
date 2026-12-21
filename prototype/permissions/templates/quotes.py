#!/usr/bin/env python3
"""Search every quote of docs/managed-templates.md in downloaded pages.

usage: python3 -I quotes.py PAGE_DIR [PAGE_DIR ...]

A quote is text in double quotes of at least 25 characters, outside code spans. Both the quote
and the pages are normalized: HTML tags and Markdown emphasis removed, entities decoded, curly
quotes and dashes made plain, whitespace collapsed. A quote with "..." or "…" is searched part by
part. The pages are not tracked: download them again (the memo's Sources name the URLs) and
pass their directories; the repository's docs/ is searched too, for quotes of earlier
decisions. Prints every quote that is not found, and exits 1 if there is one.
"""
import html
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MEMO = os.path.join(HERE, "../../../docs/managed-templates.md")


def norm(t):
    t = re.sub(r"<[^>]+>", " ", t)
    t = html.unescape(t)
    t = t.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    t = t.replace("–", "-").replace("—", "-").replace(" ", " ")
    t = re.sub(r"\*\*|__|(?<!\w)\*(?!\s)|(?<!\s)\*(?!\w)|`", "", t)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    return re.sub(r"\s+", " ", t).strip().lower()


def quotes(memo):
    body = re.sub(r"```.*?```", "", memo, flags=re.S)
    body = re.sub(r"`[^`\n]*`", lambda m: m.group(0).strip("`"), body)
    for line in body.splitlines():
        for q in re.findall(r'"([^"]{25,}?)"', line):
            if "|" not in q and not q.startswith((")", ",", " ")):
                yield q


def main():
    # The repository's own docs hold the earlier decisions the memo quotes.
    dirs = sys.argv[1:] + [os.path.join(HERE, "../../../docs")] if sys.argv[1:] else []
    if not dirs:
        sys.exit(__doc__)
    corpus = []
    for d in dirs:
        for root, _, files in os.walk(d):
            for f in files:
                if f.endswith((".md", ".html", ".txt", ".json")) and f != "managed-templates.md":
                    corpus.append(norm(open(os.path.join(root, f), errors="replace").read()))
    text = "\n".join(corpus)
    missing = total = 0
    for q in quotes(open(MEMO).read()):
        total += 1
        parts = [p for p in re.split(r"\.\.\.|…", norm(q)) if len(p.strip(" .,;:")) >= 8]
        if not all(p.strip(" .,;:") in text for p in parts):
            missing += 1
            print(f"  not found: {q}")
    print(f"quotes.py: {total} quotes, {missing} not found")
    sys.exit(1 if missing else 0)


if __name__ == "__main__":
    main()
