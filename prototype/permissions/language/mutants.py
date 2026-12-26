"""Does some check see a mistake in the forms of P52a (docs/permission-questions.md)?

Plants one mistake at a time in a copy of the crates (out/mutant-N, untracked) and asks `load.py --core`,
`oracle.py --forms` over 120 models, and the tests of the forms. Fails when a mistake goes unseen, when the
code it replaces is not there exactly once, or when the code without a mistake is seen.

Run from the repository root:  python3 prototype/permissions/language/mutants.py [--jobs N] [NAME...]   (about ten minutes)
"""
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
CORE = "crates/infracle-core/src/"
E, M, R, V, C, D = "permissions/each.rs", "permissions/mod.rs", "resolve/permissions.rs", "resolve/variants.rs", "check.rs", "render.rs"
MISTAKES = {
    # name: (file, code, mistake)
    "subject: a created set is one": (E, ".filter(|&s| exists(m, s) && asked(s))", ".filter(|&s| asked(s))"),
    "subject: a component that runs as a created set is none": (E, "runs_as.iter().all(|&s| asked(s))", "runs_as.iter().all(|&s| exists(m, s) && asked(s))"),
    "subject: a component that runs as one created set is none": (E, "runs_as.len() < 2 && runs_as.iter().all(|&s| exists(m, s));", "runs_as.len() < 2;"),
    "subject: an anyone set is none": (E, "m.permission_set(s).created_by.is_empty()", "m.permission_set(s).created_by.is_empty() && !m.permission_set(s).anyone"),
    "subject: `.except` takes out nobody": (E, "glob(pattern, name, true) && !excepted", "glob(pattern, name, true) && (!excepted || true)"),
    "subject: a pattern of `.except` takes out nobody": (E, "SetRef::Pattern(p) => glob(&p.text, name, true),", "SetRef::Pattern(p) => p.text.is_empty(),"),
    "subject: a component is none": (E, "!alone && runs_as", "!alone && runs_as.len() > 99 && runs_as"),
    "subject: a component that runs as one set is one": (E, "!alone && runs_as", "!runs_as.is_empty() && runs_as"),
    "subject: one set of a component is enough": (E, "runs_as.iter().all(|&s| asked(s))", "runs_as.iter().any(|&s| asked(s))"),
    "subject: the components come first": (E, "    sets.append(&mut components);\n    sets\n", "    components.append(&mut sets);\n    components\n"),
    "answers: another place gives the same": (E, "(sets.into_iter().collect(), origin)", "(sets.into_iter().collect(), origin.filter(|_| false))"),
    "answers: another subject gives the same": (E, "let sets = start_sets(self.table.m, holder);", "let sets: Vec<PermissionSetId> = start_sets(self.table.m, holder).into_iter().take(0).collect();"),
    "answers: only what the first check asks": (E, "wanted.entry(check.origin).or_default().extend(atoms);", "wanted.entry(check.origin).or_insert_with(|| atoms.collect());"),
    "answers: a block says that who writes deletes": (E, "(Action::Delete, &reach.delete)", "(Action::Delete, &reach.write)"),
    "goal: what each holds from the start counts": (E, "|s| start.contains(&s)", "|s| start.contains(&s) && false"),
    "goal: `both` is either": (E, "check.goal.aims().all(|aim| {", "check.goal.aims().any(|aim| {"),
    "goal: `both` of one subject is either": (M, "(self.f.and(each), format!", "(self.f.or(each), format!"),
    "goal: a third deed is left out": (R, "more: aims.collect(),", "more: aims.take(0).collect(),"),
    "goal: `.besides` narrows nothing": (E, "&& !besides.contains(s))", "&& (!besides.contains(s) || true))"),
    "goal: `.besides` narrows the first deed alone": (R, "                *besides = sets.clone();\n", "                if !narrowed {\n                    *besides = sets.clone();\n                }\n"),
    "stop: a subject that was stopped reaches nothing": (E, "let answered = self.answers(holder, check.origin)?;", "let Ok(answered) = self.answers(holder, check.origin) else {\n                continue;\n            };"),
    "output: the chain of the last subject": (E, "let Some(&first) = by.first() else {", "let Some(&first) = by.last() else {"),
    "output: a line that two deeds share is printed twice": (M, "if !last.contains(&line) {", "if !last.contains(&line) || true {"),
    "output: who reaches it is not said": (D, "if let Attackers::Each { .. } = check.subject {", "if false {"),
    "who: components are left out": (E, 'for holder in holders(m, "*", &[]) {', 'for holder in holders(m, "*", &[]).into_iter().filter(|h| matches!(h, Holder::Set(_))) {'),
    "who: a delete is a write": (E, "let deeds = [Deed::Read, Deed::Write, Deed::Delete].into_iter();", "let deeds = [Deed::Read, Deed::Write, Deed::Write].into_iter();"),
    "smt2: the formulas of the subjects are not written": (M, "report.smt.extend(known.into_smt());", "let _ = known.into_smt();"),
    "warning: a subject that matches nothing": (M, "for p in std::iter::once(pattern).chain(excepted) {", "for p in std::iter::once(pattern).take(0).chain(excepted) {"),
    "warning: an exception that matches nothing": (M, "for p in std::iter::once(pattern).chain(excepted) {", "for p in std::iter::once(pattern).chain(excepted.take(0)) {"),
    "warning: a created set is matched": (E, "        .filter(|&s| exists(m, s))\n        .chain(run)", "        .chain(run)"),
    "warning: a created set that a component runs as is not matched": (E, ".chain(run)", ".chain(run.take(0))"),
    "warning: nobody is left": (M, "holders(model, text, except).is_empty()", "false"),
    "warning: a store in a second deed is an orphan": (C, ".flat_map(|c| c.goal.aims())", ".flat_map(|c| c.goal.aims().take(1))"),
    "variant: the names in a `both` are not read": (V, "Arg::Call(q) => names_of(q, out),", "Arg::Call(_) => {}"),
}

FAST = {**os.environ, "CARGO_PROFILE_RELEASE_INCREMENTAL": "true", "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=FAST)


def seen(name, file, code, mistake, dst):
    """What sees the mistake."""
    os.makedirs(dst, exist_ok=True)
    # The tests read samples, documents and data beside the crates.
    for d in ("crates", "presets", "docs", "samples", "prototype"):
        shutil.rmtree(os.path.join(dst, d), ignore_errors=True)
        shutil.copytree(os.path.join(ROOT, d), os.path.join(dst, d), ignore=shutil.ignore_patterns("out", "target", "__pycache__"))
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(os.path.join(ROOT, f), dst)
    path = os.path.join(dst, CORE, file)
    text = open(path).read()
    if text.count(code) != 1:
        sys.exit(f"mutants.py: {name}: the code is {text.count(code)} times in {file}")
    open(path, "w").write(text.replace(code, mistake))
    manifest = ["--release", "--quiet", "--manifest-path", os.path.join(dst, "Cargo.toml")]
    build = run("cargo", "build", *manifest)
    if build.returncode:
        sys.exit(f"mutants.py: {name} does not build\n{build.stderr[-2500:]}")
    b, by = os.path.join(dst, "target", "release", "infracle"), []
    core = run(sys.executable, os.path.join(HERE, "load.py"), "--core", "--asked", b)
    if "load.py --core:" not in core.stdout:
        sys.exit(f"mutants.py: {name}: load.py did not run\n{core.stderr[-1500:]}")
    by += ["load.py --core"] if core.returncode else []
    models = run(sys.executable, os.path.join(HERE, "oracle.py"), b, "120", "77", "--forms", "--jobs", FAST["CARGO_BUILD_JOBS"])
    if "oracle.py: 120 models" not in models.stdout and "rejected" not in models.stderr:
        sys.exit(f"mutants.py: {name}: oracle.py did not run\n{models.stderr[-1500:]}")
    by += ["oracle.py"] if models.returncode else []
    for package, tests in (("infracle-core", ["--lib", "each"]),
                           ("infracle-cli", ["--test", "permission_questions", "--test", "samples", "--test", "lsp_variants", "--", "--skip",
                                             "renaming_every_name_of_the_variants"])):
        test = run("cargo", "test", *manifest, "--no-fail-fast", "-p", package, *tests)
        failed = re.findall(r"^    ([\w:]+)$", test.stdout, re.M)
        if test.returncode and not failed:
            sys.exit(f"mutants.py: {name}: the tests of {package} did not run\n{test.stderr[-1500:]}")
        by += [failed[0]] if failed else []
    return by


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 4
    args = [a for a in args if a != "--jobs"]
    FAST["CARGO_BUILD_JOBS"] = FAST["RUST_TEST_THREADS"] = str(max(1, 8 // jobs))
    free = Queue()
    for n in range(jobs):
        free.put(os.path.join(HERE, "out", f"mutant-{n}"))

    def one(item):
        dst = free.get()
        try:
            return item[0], seen(item[0], *item[1], dst)
        except SystemExit as e:
            return item[0], e
        finally:
            free.put(dst)
    todo = {k: v for k, v in MISTAKES.items() if not args or k in args}
    if not todo or {*args} - {*todo}:
        sys.exit("mutants.py: no such mistake")
    file, code, _ = next(iter(MISTAKES.values()))
    by = seen("no mistake", file, code, code, os.path.join(HERE, "out", "mutant-0"))
    if by:
        sys.exit(f"mutants.py: the code without a mistake is seen by {'; '.join(by)}")
    unseen = 0
    with ThreadPoolExecutor(jobs) as pool:
        for name, by in pool.map(one, todo.items()):
            unseen += not by or isinstance(by, SystemExit)
            print(f"{by}" if isinstance(by, SystemExit) else f"{'seen  ' if by else 'UNSEEN'} {name}: {'; '.join(by)}", flush=True)
    print(f"mutants.py: {len(todo)} mistakes, unseen {unseen}")
    return 1 if unseen else 0


if __name__ == "__main__":
    sys.exit(main())
