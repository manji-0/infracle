"""What a store in the generated file does to every other command (docs/data-policies.md, Decision 1).

For every tracked .infra model that `check` accepts, compares the model with the same model plus a
bucket and a key that nothing requires, on nine commands. Every differing line must be one of the
kinds listed in KINDS, and no exit code may differ except where a decided cost becomes `not decided`
(those models are counted: the store has no price). Then the
hand-written intent of aws-static-site is checked beside a generated bucket: as it stands today, and
with the `override const` the memo's migration asks for.

Run from the repository root:  python3 prototype/permissions/datastores/availability.py B [--after]

`--after` is for the implementation: the added stores carry an `account`, as an import writes it, and
there must be no OrphanComponent warning for them and no `property` that explores more states. The
migration compared is then the tracked one, against the files of 1901b67.
"""
import concurrent.futures
import difflib
import os
import re
import shutil
import subprocess
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
OUT = os.path.join(HERE, "out", "corpus")
B = os.path.abspath(sys.argv[1])
AFTER = "--after" in sys.argv
COMMANDS = ["check", "avail", "cuts", "impact", "paths", "verify", "compromise", "cost", "diagram"]
STORES = '''const ZzRegion: Region = { label: "zz region" }
const ZzBucket: Component = { label: "zz bucket", type: "s3", in: ZzRegion }
const ZzKey: Component = { label: "zz key", type: "key", in: ZzRegion }
'''
if AFTER:
    STORES = 'const ZzAccount: Account = { label: "zz account" }\n' + STORES.replace("in: ZzRegion", "in: ZzRegion, account: ZzAccount")
KINDS = [
    ("the OrphanComponent warning of a store", re.compile(r"warning\[OrphanComponent\]: component `Zz(Bucket|Key)`")),
    ("a row `Zz...: down -` of a scenario over everything", re.compile(r"^\s*Zz\w+: down -; degraded -$")),
    ("the parts with no price (CostMissing)", re.compile(r"not decided \(CostMissing")),
    ("a line that names the store", re.compile(r"Zz|zz ")),
    ("the region's box around the store", re.compile(r"^\s+end$")),
    ("the number of states a `property` explored, verdict equal", re.compile(r"^property \w+: \w+  \[\d+ states\]$")),
]


def run(cmd, path):
    r = subprocess.run([B, cmd, path], capture_output=True, text=True, cwd=os.path.dirname(path), timeout=120)
    return r.returncode, (r.stdout + r.stderr).replace(os.path.basename(path), "MODEL")


EXAMPLES = []


def one(path):
    stem, _ = os.path.splitext(path)
    plain, extra = stem + ".zz-a.infra", stem + ".zz-b.infra"
    ext = f'extends "./{os.path.basename(path)}"\n'
    open(plain, "w").write(ext + "\n" * STORES.count("\n"))
    open(extra, "w").write(ext + STORES)
    kinds, unknown, codes, undecided = Counter(), [], 0, 0
    if run("check", plain)[0]:
        return None
    for cmd in COMMANDS:
        (ca, a), (cb, b) = run(cmd, plain), run(cmd, extra)
        if cmd == "compromise":  # the lists of what a set reaches name the stores
            b, n = re.subn(r"(?<=: )Zz\w+, |, Zz\w+", "", b)
            kinds["compromise: a store in the list of what a set reaches"] += n
        if cmd == "cost" and "not decided" not in a and "not decided" in b:
            undecided = 1
        elif ca != cb:
            codes += 1
        for ln in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0):
            if ln[:2] in ("--", "++", "@@") or not ln[1:].strip():
                continue
            kind = next((k for k, rx in KINDS if rx.search(ln[1:])), None)
            if kind is None and cmd == "cost" and re.match(r"^\s+\S.*\s\d[\d.]*( per month.*)?$", ln[1:]):
                kind = "a total no longer printed, or the same figure in another column"
            if kind:
                kinds[f"{cmd}: {kind}"] += 1
                if "names" in kind and cmd != "diagram" and len(EXAMPLES) < 8:
                    EXAMPLES.append(f"{cmd}: {ln}")
            else:
                unknown.append(f"{cmd}: {ln}")
    return path, kinds, unknown, codes, undecided


def corpus():
    shutil.rmtree(OUT, ignore_errors=True)
    files = subprocess.run(["git", "ls-files", "-z", "*.infra", "*/MODEL"], capture_output=True, text=True, cwd=REPO).stdout.split("\0")
    out = []
    for f in filter(None, files):
        dst = os.path.join(OUT, f)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(os.path.join(REPO, f), dst)
        if f.endswith(".infra"):
            out.append(dst)
    return out


def migration():
    d = os.path.join(OUT, "migration")
    os.makedirs(d, exist_ok=True)
    src = os.path.join(REPO, "prototype/terraform/patterns/aws-static-site")
    gen = open(os.path.join(src, "generated.infra")).read()
    intent = open(os.path.join(src, "intent.infra")).read()
    if AFTER:  # the tracked files are the migrated ones: compare them with those of 1901b67
        old = {n: subprocess.run(["git", "show", f"1901b67:prototype/terraform/patterns/aws-static-site/{n}.infra"],
                                 capture_output=True, text=True, cwd=REPO, check=True).stdout
               for n in ("generated", "intent")}
        files = {"today": old["intent"].replace("./generated.infra", "./gen0.infra"), "gen0": old["generated"],
                 "generated": gen, "unchanged": old["intent"], "migrated": intent}
        for n, text in files.items():
            open(os.path.join(d, f"{n}.infra"), "w").write(text)
        return compare(d)
    open(os.path.join(d, "today.infra"), "w").write(intent.replace("./generated.infra", "./gen0.infra"))
    open(os.path.join(d, "gen0.infra"), "w").write(gen)
    open(os.path.join(d, "generated.infra"), "w").write(gen + '''const ApNortheast1: Region = { label: "ap-northeast-1" }
const S3BucketSite: Component = { label: "aws_s3_bucket.site", type: "s3", in: ApNortheast1, terraform: "aws_s3_bucket.site" }
''')
    intent = re.sub(r"^const ApNortheast1: .*\n", "", intent, flags=re.M)
    open(os.path.join(d, "unchanged.infra"), "w").write(intent)
    moved = intent.replace("const SiteBucket: S3Standard", "override const S3BucketSite: S3Standard")
    open(os.path.join(d, "migrated.infra"), "w").write(moved)
    return compare(d)


def compare(d):
    a, b, c = (run("verify", os.path.join(d, f"{n}.infra")) for n in ("today", "unchanged", "migrated"))
    clash = [ln.split("error")[1] for ln in b[1].splitlines() if "error[" in ln]
    norm = lambda t: [re.sub(r" at /.*", "", ln.replace("SiteBucket", "S3BucketSite")) for ln in t.splitlines() if not re.search(r"warning\[|^bounds:", ln)]
    same = norm(a[1]) == norm(c[1]) and a[0] == c[0]
    print(f"migration: unchanged intent exits {b[0]}: error{clash[0] if clash else ' none'}")
    print(f"migration: `override const S3BucketSite` gives today's verify lines: {same} ({len(norm(a[1]))} lines)")
    if not same:
        print("\n".join(difflib.unified_diff(norm(a[1]), norm(c[1]), lineterm="", n=0)))
    return same and b[0] != 0


def main():
    paths = corpus()
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        rows = [r for r in pool.map(one, paths) if r]
    kinds, unknown = Counter(), []
    for path, k, u, _, _ in rows:
        kinds.update(k)
        unknown += [f"{os.path.relpath(path, OUT)}: {x}" for x in u]
    print(f"models {len(rows)} of {len(paths)} (the rest do not check on their own), commands {len(COMMANDS)}")
    print(f"exit codes that differ, those costs aside: {sum(r[3] for r in rows)}")
    lost = [os.path.relpath(r[0], OUT) for r in rows if r[4]]
    print(f"models whose cost was decided and is not any more: {len(lost)}")
    for x in lost[:5]:
        print(f"  {x}")
    for k, n in sorted(kinds.items()):
        print(f"  {n:6} lines  {k}")
    print("examples of a line that names the store, outside the diagram:")
    for x in EXAMPLES:
        print(f"  {x[:200]}")
    print(f"lines of any other kind: {len(unknown)}")
    for x in unknown[:15]:
        print(f"  {x[:260]}")
    if AFTER:
        unknown += [f"{k}: {n} lines" for k, n in kinds.items() if "OrphanComponent" in k or "states a" in k]
    ok = migration() and not unknown and not sum(r[3] for r in rows)
    print(f"availability.py: {'ok' if ok else 'FAIL'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
