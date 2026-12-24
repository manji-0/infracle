#!/usr/bin/env python3
"""mutants.py [--jobs N] [NAME...]: does some check see a mistake in the rows and the conditions of P51b?

Plants one mistake at a time in a copy of the crates (out/mutant-N, untracked): each row of
`iam_actions.rs` on compute that runs as a role is taken out, and each condition of MISTAKES is broken. A
mistake is seen when `hosts.py` fails over 600 states, or `checks.py`, or the tests `terraform_compute_aws`
and `terraform_compute`. Fails when a mistake goes unseen, or when the code it replaces is gone.

Run from the repository root (about an hour with 5 jobs).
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
CODE = "crates/infracle-core/src/terraform/"
C, I, A, N = "compute_aws.rs", "iam_aws.rs", "iam_actions.rs", "compute_actions.rs"
MISTAKES = {
    # name: (file, code, mistake)
    "exec: the switch is never off": (C, 'flag("enable_execute_command") == Some(false)', 'flag("enable_execute_command") == Some(false) && false'),
    "exec: a null switch is off": (C, 'flag("enable_execute_command") == Some(false)', 'flag("enable_execute_command") != Some(true)'),
    "hosts: no machine of the caller's joins them": (C, "if t.hosts.open {", "if false {"),
    "hosts: a machine joins Fargate too": (C, "if t.hosts.open {", "if true {"),
    "hosts: bare ones are not written": (C, "if t.hosts.bare {", "if false {"),
    "express: every service is one": (C, "if t.of.tf_type == EXPRESS {", "if true {"),
    "template: $Latest is a fixed version": (C, '"$Latest" => Version::Latest,', '"$Latest" => Version::Fixed,'),
    "template: $Default is a fixed version": (C, '"$Default" => Version::Default,', '"$Default" => Version::Fixed,'),
    "template: $Default moves with a new version": (C, '"$Default" => Version::Default,', '"$Default" => Version::Latest,'),
    "template: no version is $Latest": (C, 'spec.text("version").unwrap_or("$Default")', 'spec.text("version").unwrap_or("$Latest")'),
    "template: the state holds every version": (C, "        if !known {\n            return self.launched(", "        if false && !known {\n            return self.launched("),
    "template: a name of any account and Region": (C, '(None, Some(name)) => self.named(TEMPLATE, "name", name, &at),', '(None, Some(name)) => self.named(TEMPLATE, "name", name, &Place::NOWHERE),'),
    "configuration: a name of any account and Region": (C, 'self.named(CONFIGURATION, "name", name, &at)', 'self.named(CONFIGURATION, "name", name, &Place::NOWHERE)'),
    "configuration: a missing one runs as nobody": (C, "                own.add(self.launched(&what, &at));\n            }\n            for c in found", "                let _ = what;\n            }\n            for c in found"),
    "template: a missing one runs as nobody": (C, '                own.add(self.launched(\n', '                let _ = (self.launched(\n'),
    "template: it passes a role EC2 may not take": (C, "if !lets_in(role, EC2) {", "if false {"),
    "template: it passes a role of another account": (C, "for role in self.of_profiles(l.at.account) {", "for role in self.of_profiles(None) {"),
    "group: the capacity goes to zero whatever the least": (C, 'int("min_size").is_none_or(|n| n == 0)', 'int("min_size").is_none_or(|_| true)'),
    "group: the capacity never goes to zero": (C, 'int("min_size").is_none_or(|n| n == 0)', 'int("min_size").is_none_or(|_| false)'),
    "group: the tasks on it give it no role": (C, "extend(roles, &t.own.found);", "extend(roles, &[]);"),
    "group: an instance of the state is one of it": (C, "id.is_some_and(|id| self.known_instances.contains(id))", "id.is_some_and(|id| self.known_instances.contains(id) && false)"),
    "instance: the tasks on it give it no role": (I, "hosted.into_iter().flat_map(|(tasks, _)| tasks)", "hosted.into_iter().flat_map(|(tasks, _)| tasks).take(0)"),
    "instance: one whose profile is elsewhere is no host": (C, 'i.attrs.text("iam_instance_profile").is_some()', "!self.names.roles_run_by(i).is_empty()"),
    "check: a component the import writes is an orphan": ("../check.rs", "crate::terraform::is_compute(&t.address)", "false && crate::terraform::is_compute(&t.address)"),
    "check: one with a figure is no orphan": ("../check.rs", "    all.filter(|(_, c)| plain(&c.figures))", "    all.filter(|_| true)"),
    "note: a role that runs is taken by nobody": ("channels.rs", "let who = if by.is_empty() {", "let who = if true || by.is_empty() {"),
    "names: near is any account": (C, "may_share_account(self.account, other.account)\n            && may_share_account(self.region, other.region)", "may_share_account(self.region, other.region)"),
    "names: near is any Region": (C, "may_share_account(self.account, other.account)\n            && may_share_account(self.region, other.region)", "may_share_account(self.account, other.account)"),
    "names: only what is surely there": (C, "        if there.is_empty() {\n            all\n", "        if there.is_empty() {\n            there\n"),
    "roles: an unknown one is none": (C, "let found = self.trusting(service, account);", "let found: Vec<&'a Resource> = self.trusting(service, account).into_iter().take(0).collect();"),
    "roles: one whose profile is elsewhere is not counted": (C, "for r in self.trusting(EC2, account) {", "for r in self.trusting(EC2, account).into_iter().take(0) {"),
    "service: another revision is the one": (C, "            (family, false)\n", "            (family, true)\n"),
    "service: a definition that only may be the one is folded": (C, "                if held {", "                if true {"),
    "service: the host's role is not its": (C, "Some(g) => extend(&mut roles, &g.own.found),", "Some(_) => {}"),
    "service: the roles of other hosts are not its": (C, "            extend(&mut roles, &t.hosts.roles);\n", ""),
    "service: the tasks beside it give nothing": (C, "if n != i && beside(o) {", "if n != i && beside(o) && false {"),
    "service: tasks of any cluster are beside it": (C, "(o.cluster.is_none() || t.cluster.is_none() || o.cluster == t.cluster)", "true"),
    "service: Fargate has hosts": (C, 'Some("FARGATE") => return Hosts::default(),', 'Some("FARGATE") => return self.untied(at, groups),'),
    "service: no launch type is Fargate": (C, 'match from.text("launch_type") {', 'match from.text("launch_type").or(Some("FARGATE")) {'),
    "service: the default strategy is not read": (C, 'providers = named(one.attrs.blocks("default_capacity_provider_strategy"));', "providers = named(Vec::new()).into_iter().chain(one.attrs.texts(\"x\")).collect();"),
    "service: a task set is not read": (C, "= sets.iter().map(|t| &t.attrs).collect();", "= sets.iter().map(|t| &t.attrs).take(0).collect();"),
    "service: a task set of another cluster is read": (C, "&& on.rsplit('/').next() == Some(cluster)", ""),
    "external: the activation is not read": (C, 'a.attrs.text("iam_role").filter(|_| Place::of(a).near(at))', 'a.attrs.text("iam_role").filter(|_| false)'),
    "external: no activation is no role": (C, "        if untied {\n            extend(&mut roles", "        if untied && false {\n            extend(&mut roles"),
    "external: an activation of another account settles it": (C, "roles.is_empty() || !sure", "roles.is_empty()"),
    "cluster: providers of any Region settle it": (C, "at.region.is_some() && Place::of(r).region == at.region);\n        at.account", "at.region.is_some());\n        at.account"),
    "cluster: only ECS shows an account": (C, "all.filter(|p| p.region.is_some() && p.region == at.region)", "all.filter(|p| p.region.is_some() && p.region == at.region && false)"),
    "provider: a cluster that may be elsewhere is its only one": (C, "if !own {\n                        onto_hosts(", "if clusters.is_empty() {\n                        onto_hosts("),
    "provider: a group without its ARN is its": (C, "        (found, false)\n    }", "        let sure = !found.is_empty();\n        (found, sure)\n    }"),
    "task set: one that may be elsewhere is the service's": (C, "if !sure || s.attrs", "if sets.is_empty() || s.attrs"),
    "batch: an environment that may be elsewhere settles it": (C, "tied |= Place::of(e).same(at);", "tied = true;"),
    "provider: a missing one has no hosts": (C, "        if !self.is_sure(&found, at) {\n            hosts.add(self.untied(at, groups));", "        if false {"),
    "provider: a cluster names a missing one": (C, "if !listed.iter().all(held) {", "if false && !listed.iter().all(held) {"),
    "provider: one that a cluster lists is of any account": (C, "if !listed.iter().all(held) {", 'if listed.iter().any(|p| self.named("aws_ecs_capacity_provider", "name", p, &Place::of(c)).is_empty()) {'),
    "provider: a cluster's strategy is of any account": (C, "if !own {\n                        hosts.add(", "if false && !own {\n                        hosts.add("),
    "names: one that may be there is there": (C, "found.iter().any(|r| Place::of(r).same(at))", "found.iter().any(|r| Place::of(r).near(at))"),
    "profile: one that may be the one is": (C, "if !profiles.iter().any(sure) {", "if false && !profiles.iter().any(sure) {"),
    "provider: managed machines have no role": (C, "extend(&mut hosts.roles, &own.found);", "extend(&mut hosts.roles, &[]);"),
    "untied: no group and no instance is a host": (C, "        Hosts {\n            machines,\n", "        machines.clear();\n        Hosts {\n            machines,\n"),
    "batch: no capability is Fargate": (C, '(on.is_empty() || on.iter().any(|c| *c != "FARGATE"))', '(on.iter().any(|c| *c != "FARGATE"))'),
    "batch: the host's role is not its": (C, "extend(&mut roles, &hosts);", "extend(&mut roles, &hosts[..0]);"),
    "batch: only the whole ARN is submitted": (C, 'for on in [arn.clone(), bare.clone(), format!("{bare}:?*")] {', "for on in [arn.clone()] {"),
    "batch: taskRoleArn is not read": (C, 'key.eq_ignore_ascii_case("taskRoleArn")', 'key.eq_ignore_ascii_case("x")'),
    "batch: a definition that is no JSON runs as nobody": (C, "        if !read {\n            out.add(", "        if !read && false {\n            out.add("),
    "job: a role that is not in the state is any": (C, "        if found.is_empty() {\n            notes.push(format!(\n                \"it runs as {value}", "        if found.is_empty() {\n            return self.trusting(\"codebuild.amazonaws.com\", account).into_iter().fold(Roles::default(), |mut a, r| { a.extend(&[r]); a });\n        }\n        if found.is_empty() {\n            notes.push(format!(\n                \"it runs as {value}"),
    "ARN: an unknown part holds a colon": (C, "aligned(&p.split(':').collect::<Vec<_>>(), &parts)", "some(p, on)"),
    "ARN: the name of a trigger holds no colon": (C, "if open && !(same", "if open && !on.contains(\":trigger/\") && !(same"),
    "ARN: a wildcard stays in its segment": (C, "true => on.len().saturating_sub(rest.len()),", "true => 1.min(on.len()),"),
    "ARN: a stack has none": (C, 'r.arn().or_else(by_id)', "r.arn().or_else(|| by_id().filter(|_| false))"),
    "second action: not asked": (I, "for w in x.ways_of(row).iter().filter(|w| self.names_way(st, &w.on)) {", "for w in x.ways_of(row).iter().filter(|w| self.names_way(st, &w.on)) {\n            return (vec![Vec::new()], notes);\n            #[allow(unreachable_code)]"),
    "second action: on any ARN": (I, ".filter(|s| self.names_way(s, on))", ".filter(|_| !on.is_empty())"),
    "deny: every way is denied by one": (I, "                                ways.iter().all(|w| {", "                                ways.iter().any(|w| {"),
    "deny: of the second action is not read": (I, "|| w.also.as_ref().is_some_and(|(action, on)| {", "|| w.also.as_ref().filter(|_| false).is_some_and(|(action, on)| {"),
    "deny: of some ARNs is of all": (I, "by.covers_every(r.action, &Template(&w.on))", "by.covers_some(r.action, &Template(&w.on))"),
    "pattern: the rows of compute that is not there count": (I, "!matches!(row.reading, RowReading::Way(_))\n            ||", "true ||"),
    "pattern: a template's pass counts": ("iam_aws/resource.rs", "return row.deed != Deed::Pass && self.live(row);", "return self.live(row);"),
    "note: runsAs is compared by drift": ("build.rs", "if self.compute.get(address).is_none() {", "if true {"),
    "note: the trust of a role that runs is not modeled": (I, "&& !self.p.compute.runs(&role.address, s)", ""),
    "note: an action that is read is noted": (N, "mine.retain(|r| !self.compute.reads(r));", ""),
    "note: what is outside the state is not": (N, "a.read = a.deed != \"read\" && reading_of(a).is_some();", "a.read = true;"),
    "note: a target group is not named": (C, "if groups.is_empty() || roles.is_empty() {", "if true {"),
}


def mutants():
    out = {k: (f, code, mistake) for k, (f, code, mistake) in MISTAKES.items()}
    text = open(os.path.join(ROOT, CODE, A)).read()
    for m in re.finditer(r'^    way\(\s*"([^"]+)",\s*(\w+),\s*(\w+),.*?\),\n', text, re.M | re.S):
        out[f"row: {m[1]} {m[2]} {m[3]}"] = (A, m[0], "")
    return out


# A mistake is built for one short run.
FAST = {**os.environ, "CARGO_PROFILE_RELEASE_INCREMENTAL": "true", "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}


def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=FAST, **kw)


def seen(name, file, code, mistake, dst):
    """What sees the mistake, or None."""
    os.makedirs(dst, exist_ok=True)
    # The scripts too: each writes beside itself, and two runs would write over each other.
    for d in ("crates", "presets", "prototype"):
        shutil.rmtree(os.path.join(dst, d), ignore_errors=True)
        shutil.copytree(os.path.join(ROOT, d), os.path.join(dst, d), ignore=shutil.ignore_patterns("out", "target", "__pycache__"))
    here = os.path.join(dst, os.path.relpath(HERE, ROOT))
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(os.path.join(ROOT, f), dst)
    path = os.path.join(dst, CODE, file)
    text = open(path).read()
    if text.count(code) != 1:
        sys.exit(f"mutants.py: {name}: the code is {text.count(code)} times in {file}")
    open(path, "w").write(text.replace(code, mistake))
    manifest = ["--release", "--quiet", "--manifest-path", os.path.join(dst, "Cargo.toml")]
    build = run("cargo", "build", *manifest)
    if build.returncode:
        sys.exit(f"mutants.py: {name} does not build\n{build.stderr[-2500:]}")
    b, by = os.path.join(dst, "target", "release", "infracle"), []
    hosts = run(sys.executable, os.path.join(here, "hosts.py"), b, "600", "77")
    if hosts.returncode:
        lines = hosts.stdout.splitlines()
        by.append("hosts.py (" + ("a wrong met" if any("false met" in x for x in lines) else "too wide or too narrow") + ")")
    if not by and run(sys.executable, os.path.join(here, "checks.py"), b).returncode:
        by.append("checks.py")
    if not by:
        test = run("cargo", "test", *manifest, "--no-fail-fast", "-p", "infracle-cli", "--test", "terraform_compute_aws", "--test", "terraform_compute")
        failed = re.findall(r"^test (\w+) \.\.\. FAILED|^    (\w+)$", test.stdout, re.M)
        if test.returncode:
            by.append("the CLI tests: " + ", ".join(sorted({a or b for a, b in failed})[:2]))
    return by


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 4
    args = [a for a in args if a != "--jobs"]
    free = Queue()
    for n in range(jobs):
        free.put(os.path.join(HERE, "out", f"mutant-{n}"))

    def one(item):
        name, (file, code, mistake) = item
        dst = free.get()
        try:
            return name, seen(name, file, code, mistake, dst)
        except SystemExit as e:
            return name, e
        finally:
            free.put(dst)

    todo = [m for m in mutants().items() if not args or m[0] in args]
    unseen = 0
    with ThreadPoolExecutor(jobs) as pool:
        for name, by in pool.map(one, todo):
            unseen += not by or isinstance(by, SystemExit)
            print(f"{by}" if isinstance(by, SystemExit) else f"{'seen  ' if by else 'UNSEEN'} {name}: {'; '.join(by)}", flush=True)
    print(f"mutants.py: {len(todo)} mistakes, unseen {unseen}")
    return 1 if unseen else 0


if __name__ == "__main__":
    sys.exit(main())
