//! `infracle check`: diagnostics with `file:line:col`, and model loading.

mod common;
use common::*;

/// `<line>:<col>: <severity>[<code>]` as it appears after the path.
fn has(out: &str, line: usize, col: usize, severity: &str, code: &str) -> bool {
    out.contains(&format!(":{line}:{col}: {severity}[{code}]"))
}

#[test]
fn the_samples_have_no_diagnostics() {
    for name in [
        "checkout/checkout.infra",
        "checkout/checkout-fixed.infra",
        "shared-zone/shared-zone.infra",
    ] {
        let run = infracle(&["check", &sample(name)]);
        assert_eq!(run.code, 0, "{name}: {}", run.stdout);
        assert!(!run.stdout.contains("warning["), "{name}: {}", run.stdout);
        assert!(run.stdout.starts_with("bounds: "), "{}", run.stdout);
    }
}

const ERRORS: &str = r#"domain D "d" level zone estimate 99
component A "a" type vm estimate 99 colour red  in D  fulfils R, F, Q
component B "b" type vm estimate 99  in D  fulfils Nope
database X "x"
role R "r" needs 2
role F "f" needs 1 mode failover switchover 10s
role Q "q" requires D
bogus(A, B)
placed(A, D)
service S "s" slo 99  requires R, R
component A "again" type vm
"#;

/// The 1-based column of the first `needle` on 1-based line `line` of `ERRORS`.
fn col(line: usize, needle: &str) -> usize {
    ERRORS.lines().nth(line - 1).unwrap().find(needle).unwrap() + 1
}

#[test]
fn unknown_names_and_structural_errors_point_at_the_source() {
    let (_dir, path) = fixture(ERRORS);
    let run = infracle(&["check", &path]);
    let out = &run.stdout;
    assert!(
        has(out, 2, col(2, "colour"), "error", "UnknownClause"),
        "{out}"
    );
    assert!(
        has(out, 3, col(3, "Nope"), "error", "UnknownReference"),
        "{out}"
    );
    assert!(has(out, 4, 1, "error", "UnknownKind"), "{out}");
    assert!(has(out, 7, col(7, "D"), "error", "WrongKind"), "{out}");
    assert!(has(out, 8, 1, "error", "UnknownPredicate"), "{out}");
    assert!(has(out, 9, 1, "error", "UnknownPredicate"), "{out}");
    assert!(
        out.contains("write `in <Domain>` on the component"),
        "the removed predicate names its clause: {out}"
    );
    assert!(
        has(out, 10, col(10, "R, R") + 3, "error", "InvalidClause"),
        "{out}"
    );
    assert!(has(out, 11, 11, "error", "DuplicateDeclaration"), "{out}");
    assert!(has(out, 5, 6, "error", "RoleUnderfilled"), "{out}");
    assert!(has(out, 6, 6, "error", "PrimaryMissing"), "{out}");
    assert_eq!(out.matches("error[").count(), 10, "{out}");
    assert_eq!(run.code, 1);
}

const WARNINGS: &str = r#"domain D "d" level zone estimate 99
component Lone "lone" type vm estimate 99  fulfils R
component Edge "edge" type dns scope global estimate 99  fulfils R
component Spare "spare" type vm estimate 99  in D
role R "r" needs 1
service S "s" slo 99  requires R
scenario Quiet "touches nothing"  fails Spare
"#;

#[test]
fn warnings_do_not_fail_the_run_and_scope_suppresses_unplaced() {
    let (_dir, path) = fixture(WARNINGS);
    let run = infracle(&["check", &path]);
    let out = &run.stdout;
    assert!(has(out, 2, 11, "warning", "UnplacedComponent"), "{out}");
    assert!(
        !out.contains("`Edge` is placed"),
        "scope global suppresses it: {out}"
    );
    assert_eq!(out.matches("UnplacedComponent").count(), 1, "{out}");
    assert!(has(out, 4, 11, "warning", "OrphanComponent"), "{out}");
    assert!(has(out, 7, 10, "warning", "VacuousScenario"), "{out}");
    assert_eq!(run.code, 0);
}

#[test]
fn a_directory_is_one_model_and_repeated_ids_across_files_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.infra"),
        "component C \"c\" type vm scope global estimate 99 fulfils R\nrole R \"r\" needs 1\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("b.infra"),
        "service S \"s\" slo 90 window 30d requires R\n",
    )
    .unwrap();
    let run = infracle(&["avail", &dir.path().display().to_string()]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(
        run.stdout.contains("availability (exact):    99.00000%"),
        "{}",
        run.stdout
    );

    std::fs::write(dir.path().join("c.infra"), "role R \"again\" needs 1\n").unwrap();
    let run = infracle(&["check", &dir.path().display().to_string()]);
    assert!(
        run.stdout
            .contains("c.infra:1:6: error[DuplicateDeclaration]"),
        "{}",
        run.stdout
    );
    assert_eq!(run.code, 1);

    let run = infracle(&["check", &sample("checkout")]);
    assert!(
        run.stdout.contains("DuplicateDeclaration"),
        "{}",
        run.stdout
    );
    assert_eq!(run.code, 1);
}

#[test]
fn a_syntax_error_is_reported_with_its_position() {
    let (_dir, path) = fixture("component A\nrole R \"r\"\n");
    let run = infracle(&["check", &path]);
    assert!(has(&run.stdout, 2, 1, "error", "Syntax"), "{}", run.stdout);
    assert_eq!(run.code, 1);
}

#[test]
fn a_usage_error_exits_1_not_2() {
    let run = infracle(&[
        "verify",
        &sample("shared-zone/shared-zone.infra"),
        "--basis",
        "bogus",
    ]);
    assert_eq!(run.code, 1);
    assert_eq!(infracle(&["verify"]).code, 1);
    assert_eq!(infracle(&["--help"]).code, 0);
}
