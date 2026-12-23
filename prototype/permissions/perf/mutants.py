"""P51: does deployers.py see a mistake in the code that skips work? Plants one at a time in a copy of
the crates (prototype/permissions/perf/out/mutant, untracked), builds it, and compares it with the
reference binary. Fails when a mistake goes unseen, or when the code it replaces is gone.

Run from the repository root:  python3 prototype/permissions/perf/mutants.py R [COUNT] [NAME...]   (about six minutes)
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..", "..")
DST = os.path.join(HERE, "out", "mutant")
CODE = "crates/infracle-core/src/permissions/"
MUTANTS = {
    # name: (file, code, mistake)
    "a revoke does not ask again": ("mod.rs", "(other(&self.g), other(&self.r))", "(other(&self.g), false)"),
    "a grant does not ask again": ("mod.rs", "(other(&self.g), other(&self.r))", "(false, other(&self.r))"),
    "a set held by another literal keeps its terms": ("mod.rs", "if k > 0 && held != self.h[k - 1][s]", "if false && held != self.h[k - 1][s]"),
    "only the first bit of a request is asked": ("mod.rs", "visits.add(later, s);", "let _ = later;"),
    "bits of requests that are not plain are not asked": ("mod.rs", "for &bit in &of.always {", "for &bit in of.always.iter().take(0) {"),
    "a rewritten policy does not ask again": ("mod.rs", "if table.running[tt].iter().any(|&c| reopened(c)) {", "if false && table.running[tt].iter().any(|&c| reopened(c)) {"),
    "no layer gates where nothing allows": ("mod.rs", "        let blocked = self.blocked(k, r);\n        self.f.both(allowed", "        if allowed == self.f.falsity() {\n            return allowed;\n        }\n        let blocked = self.blocked(k, r);\n        self.f.both(allowed"),
    "a disjunction misses a changed term": ("mod.rs", "            self.gates[bit].changed = true;", "            self.gates[bit].changed |= can == 0;"),
    "the bits of a round are asked in another order": ("mod.rs", "for l in 0..layers {", "for l in (0..layers).rev() {"),
    "a trust does not widen a pattern": ("table.rs", "assume || self.in_scope(scope, obj)", "self.in_scope(scope, obj)"),
    "the documents' denies name nothing": ("table.rs", "documents.flat_map(|p| p.allow.iter().chain(&p.deny))", "documents.flat_map(|p| p.allow.iter())"),
    "a guardrail's ceiling blocks nothing": ("table.rs", "!deny.is_empty() || ceiling.as_ref().is_some_and(|c| c.is_empty())", "!deny.is_empty()"),
    "a trust by name is asked for an allow": ("table.rs", "if same && list.contains(&PermissionSetId(s as u32)) {", "if false && same && list.contains(&PermissionSetId(s as u32)) {"),
    "two inputs in the order given": ("formula.rs", "let key = (x.min(y), x.max(y));", "let key = (x, y);"),
}


def main():
    reference, args = os.path.abspath(sys.argv[1]), sys.argv[2:]
    count = args.pop(0) if args and args[0].isdigit() else "200"
    unseen = 0
    for name, (file, code, mistake) in MUTANTS.items():
        if args and name not in args:
            continue
        os.makedirs(DST, exist_ok=True)
        for d in ("crates", "presets"):
            shutil.rmtree(os.path.join(DST, d), ignore_errors=True)
            shutil.copytree(os.path.join(ROOT, d), os.path.join(DST, d))
        for f in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(os.path.join(ROOT, f), DST)
        path = os.path.join(DST, CODE, file)
        text = open(path).read()
        if text.count(code) != 1:
            sys.exit(f"mutants.py: `{code}` is {text.count(code)} times in {file}")
        open(path, "w").write(text.replace(code, mistake))
        build = subprocess.run(["cargo", "build", "--release", "--quiet", "--manifest-path", os.path.join(DST, "Cargo.toml")],
                               capture_output=True, text=True)
        if build.returncode:
            sys.exit(f"mutants.py: `{name}` does not build\n{build.stderr[-2000:]}")
        r = subprocess.run([sys.executable, os.path.join(HERE, "deployers.py"), reference,
                            os.path.join(DST, "target", "release", "infracle"), count], capture_output=True, text=True)
        line = next((x for x in r.stdout.splitlines() if x.startswith("deployers.py")), r.stderr[-300:])
        seen = "'differs': " in line
        unseen += not seen
        print(f"{'seen  ' if seen else 'UNSEEN'} {name}: {line.split('models ')[-1].split(', --smt2')[0]}", flush=True)
    print(f"mutants.py: mistakes unseen {unseen}")
    return 1 if unseen else 0


if __name__ == "__main__":
    sys.exit(main())
