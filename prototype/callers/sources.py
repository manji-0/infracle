"""The quotes of docs/callers.md: each has to stand on the page that its line links to.

usage: python3 -I sources.py --urls         the pages, one per line
       python3 -I sources.py --pages DIR    every quote against the downloaded pages
       python3 -I sources.py --rows DIR     the rows of P54c against apigateway.json and execute-api.json of the service
                                            reference (https://servicereference.us-east-1.amazonaws.com/v1/<s>/<s>.json)

Every row on the channels of an API must name an action of the reference, with resource types that it takes there. Every
writing action of the two services that acts on an API must have a row or a reason in NO_ROW.

A file is named as in ../permissions/compute/sources.py: the URL without its scheme, `/` as `_`, and `.html` at the end. The
pages are not tracked. A quote is any text of 25 characters or more between double quotes, on a line that links to a page
of a provider; `…` in it leaves something out. One without a link is of a memo of this repository and is not looked for.
"""
import html
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MEMO = os.path.join(HERE, "..", "..", "docs", "callers.md")
LINK = re.compile(r"\]\((https://(?:docs\.aws\.amazon|docs\.cloud\.google)\.com/[^)#]+)")

ROWS = os.path.join(HERE, "..", "..", "crates", "infracle-core", "src", "terraform", "iam_actions.rs")
# The resource types of an API and of its parts that say who may call it or where it delivers.
OF_API = {"Api", "Apis", "RestApi", "RestApis", "Route", "Routes", "Method", "Integration", "Integrations", "Authorizer",
          "Authorizers", "execute-api-general", "execute-api-domain"}
NO_ROW = {
    "apigateway:DELETE": "takes a part away, and what is left asks for no less but for $connect, which needs a deployment",
    "execute-api:InvalidateCache": "calls nothing",
    "execute-api:ManageConnections": "sends to the clients and calls nothing",
}


def rows(folder):
    """The rows of the import on the channels of an API, against the service reference."""
    found = re.findall(r'way\(\s*"([\w-]+:\w+)",\s*(\w+),\s*Api,\s*&\[(.*?)\]', open(ROWS, encoding="utf-8").read(), re.S)
    have = {a: set(re.findall(r'"([^"]+)"', types)) for a, _, types in found}
    known, writes = {}, set()
    for service in ("apigateway", "execute-api"):
        for a in json.load(open(os.path.join(folder, service + ".json"), encoding="utf-8"))["Actions"]:
            name = f"{service}:{a['Name']}"
            known[name] = {r["Name"] for r in a.get("Resources", [])}
            if a["Annotations"]["Properties"]["IsWrite"] and known[name] & OF_API:
                writes.add(name)
    bad = [f"{a}: not in the reference" for a in have if a not in known]
    bad += [f"{a}: takes no {', '.join(sorted(t - known[a]))}" for a, t in have.items() if a in known and t - known[a]]
    bad += [f"{a}: no row and no reason" for a in sorted(writes - set(have) - set(NO_ROW))]
    bad += [f"{a}: a reason and nothing that needs it" for a in sorted(set(NO_ROW) - (writes - set(have)))]
    print("\n".join(bad))
    print(f"sources.py: {len(have)} rows, {len(writes)} writing actions on an API, problems {len(bad)}")
    return 1 if bad or not have else 0


def norm(text):
    text = re.sub(r"<(script|style)\b.*?</\1>", "", text, flags=re.S)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    text = text.replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"').replace("`", "").replace("\u00a0", " ")
    return re.sub(r"\s+", " ", text)


def name(url):
    return re.sub(r"\.html$", "", url.split("://")[1].replace("/", "_")) + ".html"


def main():
    if "--rows" in sys.argv:
        return rows(sys.argv[sys.argv.index("--rows") + 1])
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
