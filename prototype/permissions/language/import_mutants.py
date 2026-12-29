"""Does some check see a mark that the import forgets (docs/permission-questions.md, Decision 2)?

Every place of crates/infracle-core/src/terraform that says a right is only assumed, that a deny may hold or
that a reader may need a key is made to say the opposite, one at a time and by rule: nobody picks the places, so one that is
added later is tried as well. The mistakes that no pattern makes are in MORE.

Each is built in a copy of the crates (out/mark-N, untracked) and asked of imports.py, of sound.py, and, when
those two see nothing, of the tests of the import. Fails when a mistake goes unseen that UNSEEN does not explain.

Run from the repository root:  python3 prototype/permissions/language/import_mutants.py [--jobs N] [--list] [PART OF A NAME...]
"""
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
ROOT = os.path.join(HERE, "out", "mark-source")  # the crates as they are at the start, so that they can be worked on
TF = "crates/infracle-core/src/terraform/"
# What is looked for, and what is put in its place.
RULES = [(r"(?<!== Some\()Proof::Assumed\b(?!\s*=>)", "Proof::Proven"),
         (r"Proof::when\((?!true)", "Proof::when(true || "),
         (r"self\.outside\.doubt\(", "drop("),
         (r"(?<!== )KeyNeed::Maybe\b(?!\)?\s*=>)", "KeyNeed::No"),
         (r"\bself\.doubt_\w+\((dropped|lost|hidden|lacking)\b[^;]*\);", r"drop(\1);"),
         (r"(Fact::\w+) => (?!false)", r"\1 if true => true, \g<0>")]
NOT_IN = ("skeleton.rs",)  # what a proof is
MORE = {
    "an unsure attachment keeps its Denies": ("iam_aws.rs", "        if !sure {\n            let all", "        if false {\n            let all"),
    "a marked any hides a named deny": ("iam_sets.rs", "(*d == Deed::Any && p.is_proven())", "*d == Deed::Any"),
    "an assumed pattern swallows a proven name": ("iam_sets.rs", ".is_some_and(|p| *p <= proof)", ".is_some_and(|p| *p <= proof || true)"),
    "the weaker of two proofs wins": ("iam_sets.rs", "*proof = proof.or(i.proof);", "*proof = proof.and(i.proof);"),
    "a machine without metadata has the rights of its role": ("compute_aws.rs", 'o.text("http_endpoint") == Some("disabled")', 'o.text("http_endpoint") == Some("off")'),
    "a role is taken by any service": ("compute_aws.rs", ".any(|s| services.contains(&s.strip_suffix(\".cn\").unwrap_or(s)));", ".any(|_| true);"),
    "a condition of a trust lets the service in": ("compute_aws.rs", "(named && read && ", "(named && "),
    "a Deny of a trust lets the service in": ("compute_aws.rs", "all.iter().all(|st| st.effect == iam::Effect::Allow) && all", "all"),
    "a template without metadata gives the rights": ("compute_aws.rs", "if !gets_credentials(t) {", "if false {"),
    "a launch configuration without metadata gives the rights": ("compute_aws.rs", "if !gets_credentials(c) {", "if false {"),
    "any scope is whole": ("compute_gcp.rs", '== Some("cloud-platform")', '!= Some("")'),
    "a barred set may be left out": ("drift.rs", "held(|hold| hold == Hold::Assumed)", "held(|hold| hold != Hold::Proven)"),
    "a barred set has no mark": ("render.rs", "*hold == Hold::Proven", "*hold != Hold::Assumed"),
    "a grant on a topic consumes": ("iam_gcp/marks.rs", "if on_topic && ", "if false && on_topic && "),
    "to empty a queue is to delete it": ("iam_actions.rs", 'row("sqs:PurgeQueue", Delete, Queue, Page, No)', 'row("sqs:PurgeQueue", Delete, Queue, Page, Alone)'),
    "a trace: a policy that the state holds is unseen": ("iam_aws/marks.rs", "_ if !outside => Unseen::No,", "_ if false => Unseen::No,"),
    "a trace: any organization is unseen": ("iam_aws/marks.rs", "match traced {", "match false && traced {"),
    "a trace: a policy attached nowhere": ("iam_aws/org.rs", "if loose {", "if false && loose {"),
    "a trace: a level that lacks one": ("iam_aws/org.rs", "lacks || unplaced || listed", "false && lacks || unplaced || listed"),
    "a trace: an attachment in no known place": ("iam_aws/org.rs", "lacks || unplaced || listed", "lacks || false && unplaced || listed"),
    "a trace: a list with an unknown policy": ("iam_aws/org.rs", "lacks || unplaced || listed", "lacks || unplaced || false && listed"),
    "a trace: a policy of a function that is not read": ("iam_aws/resource.rs", 'calls::URL => &["aws_lambda_resource_policy"],', 'calls::URL => &[],'),
    "a trace: a policy of a project that is not read": ("iam_aws/resource.rs", '"aws_codebuild_project" => &["aws_codebuild_resource_policy"],', '"aws_codebuild_project" => &[],'),
    "a function's policy: none of its Allows": ("iam_aws/resource.rs", ".extend(allows.into_iter()", ".extend(allows.into_iter().take(0)"),
    "a function's policy: a Deny leaves no doubt": ("iam_aws/resource.rs", "self.denies.push(p.address.clone());\n                self.known = false;", "self.denies.push(p.address.clone());"),
    "a function's policy: one that is not read is known": ("iam_aws/resource.rs", "else {\n                self.known = false;\n                continue;", "else {\n                continue;"),
    "a function's policy: that of an alias is the whole": ("iam_aws/resource.rs", '.any(|p| p.attrs.text("resource_arn") == Some(arn));', ".any(|_| true);"),
    "a function's policy: an alias is the function": ("iam_aws/resource.rs", "let whole = is_for_whole(holder, x.arn) && names(x.arn);", "let whole = true;"),
    "a function's policy: an alias gives nothing": ("iam_aws/resource.rs", "if !whole && st.resource", "if false && st.resource"),
    "a function's policy: it lets anyone in for sure": ("iam_aws/resource.rs", "let sure = Proof::when(!hidden);", "let sure = Proof::when(true);"),
    "a function's policy: a permission on an alias is of the function": ("iam_aws/resource.rs", "!on.is_empty() && !calls::has_qualifier(on) && qualifier.is_empty()", "true"),
    "a function's policy: any action counts": ("iam_aws.rs", "&& !RESOURCE_POLICY.contains(&r.action)\n                {", "&& false\n                {"),
    "a trace: a registry policy that nobody shows": ("iam_aws/resource.rs", "&& !has_registry_policy(self.ids, r)", "&& false && !has_registry_policy(self.ids, r)"),
    "a trace: a policy resource that is not read": ("iam_aws/resource.rs", "!all.any(|p| is_part_of(p, of))", "true || !all.any(|p| is_part_of(p, of))"),
    "a trace: a limit of Google Cloud is unseen": ("iam_gcp/marks.rs", "unseen: match self.ids.google_limits {", "unseen: match false && self.ids.google_limits {"),
    "a trace: a limit beside the states of the organization": ("build.rs", "state.google_limits || state.resources.iter().any(is_google_limit)",
                                                              "state.google_limits || false && state.resources.iter().any(is_google_limit)"),
    "a trace: a deny policy without rules": ("iam_gcp/deny.rs", 'if !r.attrs.has("rules") {', 'if false && !r.attrs.has("rules") {'),
    "seven assumed deeds make a proven any": ("iam_sets.rs", ".fold(Proof::Proven, |a, b| a.and(*b));", ".fold(Proof::Proven, |a, _| a);"),
}
FAST = {**os.environ, "CARGO_PROFILE_RELEASE_INCREMENTAL": "true", "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}
# The mistakes that nothing sees, each with why it is none.
UNSEEN = {
    "iam_gcp/marks.rs row_proves: r.map_or(Proof::Assumed, |r| proves.on(r, self.ids))":
        "each target of a row is a resource of the state, so it is always found",
    "iam_aws/keys.rs find_admissions: .map(|a| (What::Grantee(a), Proof::Assumed)),":
        "nothing reads whether an entry for who may make a grant is proven",
}


NO_BUILD = "does not build"


def sites():
    """{name: (file, start, end, text)} of every place."""
    out = {}
    for folder, _, files in os.walk(os.path.join(ROOT, TF)):
        for f in sorted(files):
            path = os.path.relpath(os.path.join(folder, f), os.path.join(ROOT, TF))
            if not f.endswith(".rs") or path in NOT_IN:
                continue
            text = open(os.path.join(folder, f)).read()
            code = text.split("#[cfg(test)]\nmod tests")[0]
            seen = {}
            for pattern, instead in RULES:
                for m in re.finditer(pattern, code):
                    line = code[code.rfind("\n", 0, m.start()) + 1:code.find("\n", m.start())]
                    if line.strip().startswith("//"):
                        continue
                    fn = re.findall(r"\bfn (\w+)", code[:m.start()])
                    name = f"{path} {fn[-1] if fn else ''}: {line.strip()[:70]}"
                    seen[name] = seen.get(name, 0) + 1
                    out[name + (f" #{seen[name]}" if seen[name] > 1 else "")] = (path, m.start(), m.end(), m.expand(instead))
    for name, (path, code, mistake) in MORE.items():
        text = open(os.path.join(ROOT, TF, path)).read()
        if text.count(code) != 1:
            sys.exit(f"import_mutants.py: {name}: the code is {text.count(code)} times in {path}")
        at = text.index(code)
        out[name] = (path, at, at + len(code), mistake)
    return out


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=FAST)


def copy(src, dst):
    # Without the times: cargo takes a changed file with an old time for one that it has built.
    os.makedirs(dst, exist_ok=True)
    for d in ("crates", "presets", "docs", "samples", "prototype"):
        subprocess.run(["rsync", "-a", "--no-times", "--checksum", "--delete", "--exclude", "out", "--exclude", "target", "--exclude", "__pycache__",
                        os.path.join(src, d) + "/", os.path.join(dst, d) + "/"], check=True)
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(os.path.join(src, f), dst)


def seen(site, dst):
    """What sees the mistake; none for the code as it is."""
    copy(ROOT, dst)
    if site:
        path, start, end, instead = site
        path = os.path.join(dst, TF, path)
        text = open(path).read()
        open(path, "w").write(text[:start] + instead + text[end:])
    manifest = ["--release", "--quiet", "--manifest-path", os.path.join(dst, "Cargo.toml")]
    build = run("cargo", "build", *manifest)
    if build.returncode:
        return [NO_BUILD]
    b = os.path.join(dst, "target", "release", "infracle")
    by = []
    if run(sys.executable, os.path.join(HERE, "imports.py"), b).returncode:
        by.append("imports.py")
    if run(sys.executable, os.path.join(HERE, "sound.py"), b, "--seeds", "1500", "--jobs", "4").returncode:
        by.append("sound.py")
    if by:
        return by
    test = run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-core", "--lib", "terraform::")
    more = run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", "--test", "terraform*")
    failed = re.findall(r"^    ([\w:]+)$", test.stdout + more.stdout, re.M)
    if (test.returncode or more.returncode) and not failed:
        sys.exit(f"import_mutants.py: the tests did not run\n{(test.stderr + more.stderr)[-1500:]}")
    return failed[:1]


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 4
    names = [a for a in args if not a.startswith("--")]
    copy(REPO, ROOT)
    todo = {k: v for k, v in sites().items() if not names or any(n in k for n in names)}
    if "--list" in args:
        print("\n".join(todo), f"\n{len(todo)} places")
        return 0
    FAST["CARGO_BUILD_JOBS"] = FAST["RUST_TEST_THREADS"] = str(max(1, 14 // jobs))
    free = Queue()
    for n in range(jobs):
        free.put(os.path.join(HERE, "out", f"mark-{n}"))

    def one(item):
        dst = free.get()
        try:
            return item[0], seen(item[1], dst)
        finally:
            free.put(dst)
    by = one(("no mistake", None))[1]
    if by:
        sys.exit(f"import_mutants.py: the code without a mistake is seen by {'; '.join(by)}")
    unseen = no_build = 0
    with ThreadPoolExecutor(jobs) as pool:
        for name, by in pool.map(one, todo.items()):
            no_build += by == [NO_BUILD]
            word = "-     " if by == [NO_BUILD] else "seen  " if by else "none  " if name in UNSEEN else "UNSEEN"
            unseen += word == "UNSEEN"
            print(f"{word} {name}: {'; '.join(by) or UNSEEN.get(name, '')}", flush=True)
    print(f"import_mutants.py: {len(todo) - no_build} mistakes, unseen {unseen}; {no_build} more do not build")
    return 1 if unseen else 0


if __name__ == "__main__":
    sys.exit(main())
