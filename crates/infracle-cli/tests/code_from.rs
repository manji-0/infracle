//! `codeFrom` through the binary (docs/compute-roles.md, Decision 7): whoever writes a component
//! writes those that take their code from it. The random comparison with an explicit fixpoint is
//! `prototype/permissions/compute/oracle.py`.

mod common;
use common::*;
use std::fs;

/// A build that takes its source from a bucket, and a service that runs what it pushes.
const BASE: &str = r#"const R: Region = { label: "r" }
const Source: Component = { label: "source", type: "s3", in: R }
const Images: Component = { label: "images", type: "registry", in: R }
const Build: Component = { label: "build", type: "container", in: R, runsAs: [BuildRole], codeFrom: [Source] }
const Shop: Component = { label: "shop", type: "container", in: R, runsAs: [ShopRole], codeFrom: [Images] }
const BuildRole: PermissionSet = { label: "build", allow: [write(Images)], trusts: [] }
const ShopRole: PermissionSet = { label: "shop", trusts: [] }
const S: PermissionSet = { label: "s", allow: [write(Source)], trusts: [] }
"#;

fn verify(text: &str) -> String {
    let (_dir, path) = fixture(text);
    let run = infracle(&["verify", &path]);
    assert!(run.code <= 1, "{}{}", run.stdout, run.stderr);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    run.stdout
}

/// Whether the one `cannot` is met, and its chain.
fn ask(text: &str) -> (bool, Vec<String>) {
    let out = verify(text);
    let block = out.split("\n\n").find(|b| b.starts_with("cannot("));
    let mut lines = block
        .unwrap_or_else(|| panic!("no cannot in\n{out}"))
        .lines();
    let met = lines.next().unwrap().ends_with(": met");
    (met, lines.map(|l| l.trim().to_string()).collect())
}

/// Each verdict of the first line of `core.infra`, which the oracle of the prototype gives too: a
/// chain, a cycle, each construct on the source and on what runs its code.
#[test]
fn the_hand_derived_verdicts_of_the_prototype_hold() {
    let path = repo_root().join("prototype/permissions/compute/core.infra");
    let text = fs::read_to_string(path).unwrap();
    let first = text.lines().next().unwrap().trim_start_matches("// ");
    let out = verify(&text);
    let mut checks = 0;
    for want in first.split("; ") {
        let (check, verdict) = want.rsplit_once(' ').unwrap();
        assert!(
            out.contains(&format!("{check}: {verdict}\n")),
            "{want}\n{out}"
        );
        checks += 1;
    }
    assert_eq!(checks, text.matches("\ncannot(").count());
}

#[test]
fn the_chain_names_every_component_the_code_goes_through() {
    let hold = ask(&format!("{BASE}cannot(S, \"hold\", ShopRole)\n"));
    assert_eq!(
        hold,
        (
            false,
            [
                "S writes Source",
                "Build takes its code from Source",
                "Build runs as BuildRole",
                "BuildRole writes Images",
                "Shop takes its code from Images",
                "Shop runs as ShopRole",
            ]
            .map(String::from)
            .to_vec()
        )
    );
    // With no compute between them, one write goes the whole way, by the shortest one.
    let direct = BASE
        .edit(
            "in: R }\nconst Build",
            "in: R, codeFrom: [Build, Shop] }\nconst Build",
        )
        .edit("allow: [write(Images)]", "allow: []");
    let write = ask(&format!("{direct}cannot(S, \"write\", Shop)\n"));
    assert_eq!(
        write.1,
        [
            "S writes Source",
            "Build takes its code from Source",
            "Images takes its code from Build",
            "Shop takes its code from Images",
        ]
    );
    // A set that writes the compute itself is told so, and not by way of a source.
    let own = BASE.edit("allow: [write(Source)]", "allow: [write(Source, Build)]");
    let own = ask(&format!("{own}cannot(S, \"hold\", BuildRole)\n"));
    assert_eq!(own.1, ["S writes Build", "Build runs as BuildRole"]);
}

/// Who may write a source is asked again once somebody rewrites its policy, also where no outsider gets in then.
#[test]
fn a_source_whose_policy_is_rewritten_is_asked_again() {
    let out = verify(
        r#"
const Far: Account = { label: "far" }
const Near: Account = { label: "near" }
const Bucket: Component = { label: "a bucket", type: "s3", account: Near, shareable: true, admits: [grant(Rewriter)] }
const Task: Component = { label: "a task", type: "container", account: Near, codeFrom: [Bucket], runsAs: [TaskRole] }
const TaskRole: PermissionSet = { label: "its role", allow: [], account: Near, trusts: [] }
const Rewriter: PermissionSet = { label: "rewrites", allow: [grant(Bucket)], deny: [write(Bucket)], account: Near, trusts: [Caller] }
const Caller: PermissionSet = { label: "writes", allow: [write(Bucket), assume(Rewriter)], account: Far, trusts: [] }
const Anyone: PermissionSet = { label: "*", allow: [], trusts: [], anyone: true, account: Far }
const Fence: Guardrail = { label: "nobody unknown writes", deny: [write(Bucket)], bounds: [Anyone] }
cannot(Caller, "hold", TaskRole)
"#,
    );
    assert!(
        out.contains("cannot(Caller, \"hold\", TaskRole): unmet"),
        "{out}"
    );
}

#[test]
fn a_set_block_lists_what_runs_the_code() {
    let (_dir, path) = fixture(BASE);
    let out = infracle(&["compromise", &path]).stdout;
    let block = out
        .split("\n\n")
        .find(|b| b.starts_with("permission set S "))
        .unwrap();
    for line in [
        "holds: BuildRole, S, ShopRole",
        "read: none",
        "write: Build, Images, Shop, Source",
        "delete: none",
    ] {
        assert!(block.contains(line), "{line}\n{block}");
    }
}

#[test]
fn a_variant_adds_drops_and_replaces_a_source() {
    let dir = tempfile::tempdir().unwrap();
    let base = format!("{BASE}cannot(S, \"hold\", BuildRole)\n");
    fs::write(dir.path().join("base.infra"), &base).unwrap();
    let verdict = |body: &str| {
        let path = dir.path().join("v.infra");
        fs::write(&path, format!("extends \"./base.infra\"\n{body}\n")).unwrap();
        let run = infracle(&["verify", path.to_str().unwrap()]);
        let line = run.stdout.lines().find(|l| l.starts_with("cannot("));
        match line {
            Some(l) => l.rsplit(' ').next().unwrap().to_string(),
            None => run.stdout,
        }
    };
    assert_eq!(verdict(""), "unmet");
    assert_eq!(verdict("override Build { codeFrom: [] }"), "met");
    assert_eq!(verdict("override Build { codeFrom: [Images] }"), "met");
    assert_eq!(verdict("override Images { codeFrom: [Source] }"), "unmet");
    // A source that is deleted has to go from the list as well.
    let gone = verdict("delete Images\noverride BuildRole { allow: [] }");
    assert!(gone.contains("error["), "{gone}");
    let both = "delete Images\noverride BuildRole { allow: [] }\noverride Shop { codeFrom: [] }";
    assert_eq!(verdict(both), "unmet");
}

#[test]
fn a_malformed_source_is_an_error_and_a_cycle_is_none() {
    let of = |sources: &str| {
        let text = BASE.edit("codeFrom: [Source]", &format!("codeFrom: {sources}"));
        let (_dir, path) = fixture(&text);
        infracle(&["check", &path]).stdout
    };
    for (sources, want) in [
        ("[Build]", "error[InvalidClause]: `Build` takes its code from itself; `codeFrom` names the component that holds the code"),
        ("[Source, Source]", "error[InvalidClause]: `Source` is listed twice in `codeFrom`"),
        ("[S]", "error[WrongKind]: `S` is a permission set, expected a component"),
        ("[R]", "error[WrongKind]: `R` is a domain, expected a component"),
        ("[Nobody]", "error[UnknownReference]: `Nobody` is not declared"),
        ("[caller(Source)]", "error[InvalidClause]: `codeFrom` takes a name or `uncertain(Name)`, or a list of them, as in `codeFrom: [A, B]`"),
    ] {
        let out = of(sources);
        assert!(out.contains(want), "{sources}: {out}");
        assert_eq!(out.matches("error[").count(), 1, "{sources}: {out}");
    }
    // `Shop` runs what `Build` builds, and `Build` what `Shop` serves.
    let out = of("[Source, Shop]");
    assert_eq!(out.matches("error[").count(), 0, "{out}");
}

/// A store that only a `codeFrom` names stands for something, as one that a statement names.
#[test]
fn a_source_is_no_orphan() {
    let model = r#"const R: Region = { label: "r" }
const Source: Component = { label: "source", type: "registry", in: R }
const Other: Component = { label: "other", type: "registry", in: R }
const Build: Component = { label: "build", type: "container", in: R, runsAs: [Role1], codeFrom: [Source] }
const Role1: PermissionSet = { label: "role" }
"#;
    let (_dir, path) = fixture(model);
    let out = infracle(&["check", &path]).stdout;
    assert!(out.contains("component `Other` fulfils no role"), "{out}");
    assert!(!out.contains("component `Source` fulfils"), "{out}");
}
