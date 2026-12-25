#!/usr/bin/env python3
"""The sources of docs/compute-roles.md: its action rows and its quotes.

usage: python3 -I sources.py                                 the rows against data/service-reference.tsv
       python3 -I sources.py --pages DIR [DIR ...]           and every quote against the downloaded pages
       python3 -I sources.py --regenerate SREF_DIR           write data/service-reference.tsv from the
                                                             service reference JSON of AWS
       python3 -I sources.py --table                         write the table the import's notes come from

Every action of data/rows.tsv must exist in the service reference with the resource type of its row
(`*` for an action without one). The third column of the reference is what the operation of the same
name authorizes besides: where it names iam:PassRole, some use of the call checks it.
Every permission of data/gcp-rows.tsv must be held by a predefined role of P48's data, and must be one
that a deny policy can name, but for those of NOT_DENIABLE, which must not be.
data/image-rows.tsv has the rows on the repositories of images (P51g), of both clouds. Each has to be a row of the
import, and each such row has to be there.
Every action the service reference marks as a write, in a service of data/rows.tsv or image-rows.tsv, and every writing permission of
Google Cloud on the kinds, must have a row, here or in the import's own tables, or exactly one reason in
data/no-row.tsv. --gaps lists those whose reason is that they are not read.
The import says in a note which of the rows and the gaps a set holds. Its table, compute_actions.tsv of the
crate, is made from rows.tsv, gcp-rows.tsv, no-row.tsv, gaps.tsv and arn-formats.tsv, and every run fails when
it is not what they give.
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
GAPS, ARNS = os.path.join(HERE, "data/gaps.tsv"), os.path.join(HERE, "data/arn-formats.tsv")
TABLE = os.path.join(REPO, "crates/infracle-core/src/terraform/compute_actions.tsv")
IMAGES = os.path.join(HERE, "data/image-rows.tsv")
WRITING, NOROW = os.path.join(HERE, "data/writing-actions.tsv"), os.path.join(HERE, "data/no-row.tsv")


# Not in Google's list of the permissions that deny policies support (fetched 2026-12-23).
# Of `container.*` the list has only clusters and operations, without `clusters.impersonate`.
# Of Artifact Registry it has the files and the repositories, and no tag, version or package (looked up 2026-12-26).
NOT_DENIABLE = re.compile(r"container\.(?!clusters\.(?!impersonate)|operations\.)|artifactregistry\.(?:packages|versions)\.|artifactregistry\.tags\.(?:update|delete)")


def table(path):
    return [ln.rstrip("\n").split("\t") for ln in open(path) if ln.strip() and not ln.startswith("#")]


def norm(t):
    t = html.unescape(re.sub(r"<[^>]+>", " ", t))
    for a, b in (("’", "'"), ("‘", "'"), ("“", '"'), ("”", '"'), ("–", "-"), ("—", "-")):
        t = t.replace(a, b)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"[*`{}]|__", "", t)
    return re.sub(r"\s+", " ", t).strip().lower()


# Verbs of Google permissions that only read. `getCredentials` hands out a credential.
READS = re.compile(r"(list\w*|get(?!Credentials$)\w*|watch)$")
GOOGLE = re.compile(r"\b(?:(?:container|run|composer|cloudfunctions|artifactregistry)\.\w+|"
                    r"compute\.(?:instances|instanceTemplates|instanceGroups|instanceGroupManagers|autoscalers))\.\w+")
# EC2 has 550 writing actions. Those that act only on other resource types than these are left out unnamed.
EC2 = {"instance", "launch-template", "fleet", "spot-fleet-request", "spot-instances-request"}
CLASSES = {"nothing", "pass", "half", "other", "gap"}


def writing(directory, services):
    """Every action the service reference marks as a write, tagging left out."""
    lines, skipped = [], 0
    for service in sorted(services):
        for a in json.load(open(os.path.join(directory, f"{service}.json")))["Actions"]:
            is_ = a["Annotations"]["Properties"]
            types = {r["Name"] for r in a.get("Resources", [])}
            if not is_["IsWrite"] or is_["IsTaggingOnly"]:
                continue
            if service == "ec2" and types and not types & EC2:
                skipped += 1
                continue
            lines.append(f"{service}:{a['Name']}")
    head = ["# From the same files as service-reference.tsv: each action marked IsWrite and not IsTaggingOnly.",
            f"# Left out: {skipped} actions of ec2 that act only on resource types other than {', '.join(sorted(EC2))}."]
    open(WRITING, "w").write("\n".join(head + lines) + "\n")


def completeness(rows, google, roles, memo):
    """A writing action has a row here, a row in the import's tables, or one stated reason."""
    source = os.path.join(REPO, "crates/infracle-core/src/terraform")
    aws = open(os.path.join(source, "iam_actions.rs")).read()
    gcp = open(os.path.join(source, "iam_gcp.rs")).read()
    images = open(os.path.join(source, "iam_gcp/repositories.rs")).read()
    names = dict(re.findall(r'const (\w+): &str = "(artifactregistry[\w.]+)"', images))
    own = re.search(r"REPOSITORIES: .*?\n\];", images, re.S)[0]
    coded = {names.get(p, p.strip('"')) for p in re.findall(r'\(\s*("[\w.]+"|[A-Z]+),\s*Deed::', own)}
    coded |= set(re.findall(r'\b(?:row|way)\(\s*"(ecr(?:-public)?:\w+)"', aws))
    have = {r[0] for r in rows} | {r[0] for r in google}
    have |= set(re.findall(r'(?:\brow\(|\baction:)\s*"([^"]+)"', aws)) | set(re.findall(r'\(\s*"([\w.]+)",\s*Deed::', gcp))
    universe = {ln.strip() for ln in open(WRITING) if not ln.startswith("#")}
    universe |= {p for p in GOOGLE.findall(roles) if not READS.match(p.rsplit(".", 1)[1])}
    reasons, bad = table(NOROW), []
    # The rows on the repositories of images are the import's, each with its page.
    named = {r[0] for r in table(IMAGES)}
    bad += [f"{a} is in image-rows.tsv and has no row" for a in sorted(named - coded)]
    bad += [f"{a} has a row and is not in image-rows.tsv" for a in sorted(coded - named)]
    have |= coded
    used, counts, gaps = {p: 0 for p, _, _ in reasons}, dict.fromkeys(sorted(CLASSES), 0), []
    for _, c, why in reasons:
        if c not in CLASSES or not why:
            bad.append(f"no-row.tsv: class {c}, reason {why}")
    for a in sorted(universe):
        hits = [(p, c) for p, c, _ in reasons if re.fullmatch(p, a)]
        if a in have:
            bad += [f"{a} has a row and a reason ({p})" for p, _ in hits]
            continue
        if len(hits) != 1:
            bad.append(f"{a} writes and has {'no row and no reason' if not hits else 'two reasons'}")
            continue
        used[hits[0][0]] += 1
        counts[hits[0][1]] += 1
        if hits[0][1] == "gap":
            gaps.append(a)
    bad += [f"no-row.tsv: no action matches {p}" for p, n in used.items() if not n]
    # A Google permission may stand in the memo as `*.verb`, for every resource.
    bad += [f"the gap {a} is not in the memo" for a in gaps if memo and a.split(":")[-1].split(".", 1)[-1] not in memo
            and f"*.{a.rsplit('.', 1)[-1]}`" not in memo]
    print(f"completeness: {len(universe)} writing actions, {len(universe & have)} with a row, "
          + ", ".join(f"{n} {c}" for c, n in counts.items()))
    if "--gaps" in sys.argv:
        print("\n".join(f"  gap {a}" for a in gaps))
    return bad, gaps


# What a caller may do to a kind with a row of each deed, where the row says no more.
WHAT = {"write": "run code in it as its role", "delete": "stop or delete it", "read": "read its settings and the values in them",
        "pass": "run its machines as another role"}
SPECIAL = {
    "ec2:CreateLaunchTemplateVersion": "give its instances another image or another role",
    "ec2:ModifyLaunchTemplate": "give its instances another image or another role",
    "container.secrets.get": "read the secrets in it",
    "container.secrets.list": "read the secrets in it",
    "container.validatingWebhookConfigurations.create": "read what is written to it",
    "container.validatingWebhookConfigurations.update": "read what is written to it",
    "container.clusters.create": "act as the workload identities of its project",
}


def notes_table(rows, google, gaps):
    """The table of the import's notes: each row and each gap with its kind and what it lets a caller do."""
    formats = {a: f for a, f in table(ARNS)}

    def template(action, rtype):
        # A type of the reference may name another service's resource (`ssm:SendCommand` on an instance).
        if rtype in ("*", "-"):
            return rtype if rtype == "*" else ""
        f = formats[f"{action.split(':')[0]}:{rtype}"]
        return re.sub(r"\$\{\w+\}", "?*", f.replace("${Account}", "{account}").replace("${Partition}", "?*"))

    lines, bad = [], []
    for action, deed, kind, rtype, _, _, _, *need in rows:
        lines.append((action, kind, deed, SPECIAL.get(action, WHAT[deed]), need[0] if need else "", template(action, rtype)))
    for permission, deed, kind, _, _, _, *need in google:
        lines.append((permission, kind, deed, SPECIAL.get(permission) or WHAT[deed].replace("its role", "its service account"), need[0] if need else "", ""))
    patterns = table(GAPS)
    used = dict.fromkeys((p for p, *_ in patterns), 0)
    for a in gaps:
        hits = [x for x in patterns if re.fullmatch(x[0], a)]
        if len(hits) != 1:
            bad.append(f"gaps.tsv: {len(hits)} lines match {a}")
            continue
        p, kind, rtype, what = hits[0]
        used[p] += 1
        lines.append((a, kind, "gap", what, "", template(a, rtype)))
    bad += [f"gaps.tsv: no gap matches {p}" for p, n in used.items() if not n]
    head = ["# What a permission set may do to compute, and the import does not read (docs/compute-roles.md, Implemented (P51a)).",
            "# Generated by prototype/permissions/compute/sources.py --table from its data; do not edit.",
            "# action\tkind\tdeed\twhat a caller may do to the kind\tanother action it needs\tthe ARN it acts on (AWS; `*`: not checked)"]
    return "\n".join(head + ["\t".join(x) for x in lines]) + "\n", bad


def regenerate(directory):
    want = {}
    for a, *_ in table(ROWS) + [r for r in table(IMAGES) if ":" in r[0]]:
        want.setdefault(a.split(":")[0], set()).add(a.split(":")[1])
    lines = ["# From https://servicereference.us-east-1.amazonaws.com/v1/<service>/<service>.json, fetched 2026-12-26",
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
    writing(directory, want)
    # The ARN formats of the resource types that rows.tsv and gaps.tsv name.
    named = {(a.split(":")[0], r) for a, _, _, r, *_ in table(ROWS)}
    named |= {(p.split(":")[0], r) for p, _, r, _ in table(GAPS)}
    lines = ["# From the same files as service-reference.tsv: the ARN format of each resource type rows.tsv and gaps.tsv name.",
             "# service:type\tformat"]
    for service, rtype in sorted(named):
        if rtype not in ("*", "-"):
            doc = json.load(open(os.path.join(directory, f"{service}.json")))
            (found,) = [r["ARNFormats"] for r in doc["Resources"] if r["Name"] == rtype]
            lines.append(f"{service}:{rtype}\t{found[0]}")
    open(ARNS, "w").write("\n".join(lines) + "\n")


def main():
    if "--regenerate" in sys.argv:
        return regenerate(sys.argv[-1])
    bad, rows = [], table(ROWS)
    ref = {a: set(r.split(",")) for a, r, *_ in table(REF)}
    images = table(IMAGES)
    of_aws = [(a, d, "", *rest) for a, d, *rest in images if ":" in a]
    of_google = [(a, d, "", *rest) for a, d, _, *rest in images if ":" not in a]
    for action, _, _, rtype, tag, page, *_ in rows + of_aws:
        if rtype not in ref.get(action, set()):
            bad.append(f"{action} does not act on `{rtype}` in the service reference")
        if tag not in ("page", "inference") or not page.startswith("https://"):
            bad.append(f"{action}: tag {tag}, page {page}")
    roles = open(os.path.join(HERE, "../templates/data/gcp-predefined-roles.tsv")).read()
    denies = open(os.path.join(REPO, "crates/infracle-core/src/terraform/gcp_deny_permissions.tsv")).read()
    google = table(os.path.join(HERE, "data/gcp-rows.tsv"))
    for permission, *_ in google + of_google:
        service, rest = permission.split(".", 1)
        if not re.search(rf"[\t ,]{re.escape(permission)}[\s,]", roles):
            bad.append(f"{permission}: no predefined role holds it")
        nameable = re.search(rf"^{re.escape(service)}\.googleapis\.com/{re.escape(rest)}\t", denies, re.M)
        if NOT_DENIABLE.match(permission) and nameable:
            bad.append(f"{permission}: a deny policy can name it now")
        if not NOT_DENIABLE.match(permission) and not nameable:
            bad.append(f"{permission}: a deny policy cannot name it")
    memo = open(MEMO).read() if os.path.exists(MEMO) else ""
    for action, *_ in rows + of_aws:
        if memo and action.split(":")[1] not in memo:
            bad.append(f"{action} is not in the memo")
    for permission, *_ in google + of_google:
        if memo and permission.split(".", 1)[1] not in memo:
            bad.append(f"{permission} is not in the memo")
    for need in {n for r in google for n in re.split(r" or ", r[6] if len(r) > 6 else "") if n}:
        if not re.search(rf"[\t ,]{re.escape(need)}[\s,]", roles):
            bad.append(f"{need}, needed by a row, is held by no predefined role")
    missing, gaps = completeness(rows, google, roles, memo)
    bad += missing
    text, wrong = notes_table(rows, google, gaps)
    bad += wrong
    if "--table" in sys.argv:
        open(TABLE, "w").write(text)
    elif not os.path.exists(TABLE) or open(TABLE).read() != text:
        bad.append("compute_actions.tsv is not what the data gives: run sources.py --table")
    quotes = 0
    if "--pages" in sys.argv:
        pages = {}
        for d in sys.argv[sys.argv.index("--pages") + 1:]:
            for root, _, files in os.walk(d):
                for f in files:
                    pages[re.sub(r"(\.html|\.md)$", "", f)] = norm(open(os.path.join(root, f), errors="replace").read())
        for action, _, _, _, _, page, quote, *_ in rows + of_aws:
            name = re.sub(r"\.html$", "", page.split("://")[1].replace("/", "_"))
            if norm(quote) not in pages.get(name, ""):
                bad.append(f"{action}: not on {page}: {quote}")
        for permission, _, _, _, page, quote, *_ in google + of_google:
            name = re.sub(r"\.html$", "", page.split("://")[1].replace("/", "_"))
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
    print(f"sources.py: {len(rows)} AWS rows, {len(google)} Google rows, {len(images)} rows of images, {quotes} memo quotes, problems {len(bad)}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
