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

const ERRORS: &str = r#"const D: Zone = { label: "d", estimate: 99 }
const A: Component = { label: "a", type: "vm", estimate: 99, colour: red, in: D, fulfils: [R, F, Q] }
const B: Component = { label: "b", type: "vm", estimate: 99, in: D, fulfils: Nope }
const X: Database = { label: "x" }
const R: Role = { label: "r", needs: 2 }
const F: Role = { label: "f", needs: 1, mode: "failover", switchover: 10s }
const Q: Role = { label: "q", requires: [D] }
bogus(A, B)
placed(A, D)
const S: Service = { label: "s", slo: 99, requires: [R, R] }
const A: Component = { label: "again", type: "vm" }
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
    assert!(
        has(out, 4, col(4, "Database"), "error", "UnknownReference"),
        "{out}"
    );
    assert!(has(out, 7, col(7, "D"), "error", "WrongKind"), "{out}");
    assert!(has(out, 8, 1, "error", "UnknownPredicate"), "{out}");
    assert!(has(out, 9, 1, "error", "UnknownPredicate"), "{out}");
    assert!(
        out.contains("unknown check `placed`"),
        "a relation is a field now, not a check: {out}"
    );
    assert!(
        has(out, 10, col(10, "R, R") + 3, "error", "InvalidClause"),
        "{out}"
    );
    assert!(has(out, 11, 7, "error", "DuplicateDeclaration"), "{out}");
    assert!(has(out, 5, 7, "error", "RoleUnderfilled"), "{out}");
    assert!(has(out, 6, 7, "error", "PrimaryMissing"), "{out}");
    assert_eq!(out.matches("error[").count(), 10, "{out}");
    assert_eq!(run.code, 1);
}

const WARNINGS: &str = r#"const D: Zone = { label: "d", estimate: 99 }
const Lone: Component = { label: "lone", type: "vm", estimate: 99, fulfils: R }
const Edge: Component = { label: "edge", type: "dns", scope: "global", estimate: 99, fulfils: R }
const Spare: Component = { label: "spare", type: "vm", estimate: 99, in: D }
const R: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", slo: 99, requires: [R] }
const Quiet: Scenario = { label: "touches nothing", fails: [Spare] }
"#;

#[test]
fn warnings_do_not_fail_the_run_and_scope_suppresses_unplaced() {
    let (_dir, path) = fixture(WARNINGS);
    let run = infracle(&["check", &path]);
    let out = &run.stdout;
    assert!(has(out, 2, 7, "warning", "UnplacedComponent"), "{out}");
    assert!(
        !out.contains("`Edge` is placed"),
        "scope global suppresses it: {out}"
    );
    assert_eq!(out.matches("UnplacedComponent").count(), 1, "{out}");
    assert!(has(out, 4, 7, "warning", "OrphanComponent"), "{out}");
    assert!(has(out, 7, 7, "warning", "VacuousScenario"), "{out}");
    assert_eq!(run.code, 0);
}

#[test]
fn a_directory_is_one_model_and_repeated_ids_across_files_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::write(
        dir.path().join("a.infra"),
        "const C: Component = { label: \"c\", type: \"vm\", scope: \"global\", estimate: 99, fulfils: R }\nconst R: Role = { label: \"r\", needs: 1 }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("b.infra"),
        "const S: Service = { label: \"s\", slo: 90, window: 30d, requires: [R] }\n",
    )
    .unwrap();
    let run = infracle(&["avail", &dir.path().display().to_string()]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(
        run.stdout.contains("availability (exact):    99.00000%"),
        "{}",
        run.stdout
    );

    std::fs::write(
        dir.path().join("c.infra"),
        "const R: Role = { label: \"again\", needs: 1 }\n",
    )
    .unwrap();
    let run = infracle(&["check", &dir.path().display().to_string()]);
    assert!(
        run.stdout
            .contains("c.infra:1:7: error[DuplicateDeclaration]"),
        "{}",
        run.stdout
    );
    assert_eq!(run.code, 1);
}

#[test]
fn a_directory_without_a_model_file_is_not_read_as_one_model() {
    // `samples/checkout` holds three variants of one design, each a model of its own.
    let run = infracle(&["check", &sample("checkout")]);
    assert_eq!(run.code, 1);
    assert!(run.stdout.is_empty(), "{}", run.stdout);
    assert!(
        run.stderr.contains("has no MODEL file")
            && run.stderr.contains("Pass a single .infra file"),
        "{}",
        run.stderr
    );
    // Each variant is read alone.
    for file in [
        "checkout.infra",
        "checkout-fixed.infra",
        "checkout-outage.infra",
    ] {
        let run = infracle(&["check", &format!("{}/{file}", sample("checkout"))]);
        assert!(
            !run.stdout.contains("DuplicateDeclaration"),
            "{}",
            run.stdout
        );
    }
}

#[test]
fn a_directory_below_a_model_with_its_own_model_file_is_another_model() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("inner");
    std::fs::create_dir_all(&inner).unwrap();
    let model = "const C: Component = { label: \"c\", type: \"vm\", scope: \"global\", estimate: 99, fulfils: R }\n\
                 const R: Role = { label: \"r\", needs: 1 }\n\
                 const S: Service = { label: \"s\", slo: 90, window: 30d, requires: [R] }\n";
    for at in [dir.path(), inner.as_path()] {
        std::fs::write(at.join("MODEL"), "").unwrap();
        std::fs::write(at.join("m.infra"), model).unwrap();
    }
    // The same names twice, but in two models: neither reads the other.
    for at in [dir.path(), inner.as_path()] {
        let run = infracle(&["check", &at.display().to_string()]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    }
    // Without the inner marker, the inner file is a member of the outer model.
    std::fs::remove_file(inner.join("MODEL")).unwrap();
    let run = infracle(&["check", &dir.path().display().to_string()]);
    assert!(
        run.stdout.contains("DuplicateDeclaration"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_syntax_error_is_reported_with_its_position() {
    let (_dir, path) =
        fixture("const A: Component = { label: \"a\" }\nconst R Role = { label: \"r\" }\n");
    let run = infracle(&["check", &path]);
    assert!(has(&run.stdout, 2, 9, "error", "Syntax"), "{}", run.stdout);
    assert_eq!(run.stdout.matches("error[").count(), 1, "{}", run.stdout);
    assert_eq!(run.code, 1);
}

#[test]
fn an_earlier_declaration_form_is_one_error_that_shows_the_new_form() {
    let (_dir, path) = fixture("component A \"a\" type vm  in D\n");
    let run = infracle(&["check", &path]);
    assert!(has(&run.stdout, 1, 1, "error", "OldForm"), "{}", run.stdout);
    assert!(
        run.stdout
            .contains("const A: Component = { label: \"...\", ... }"),
        "{}",
        run.stdout
    );
    assert_eq!(run.stdout.matches("error[").count(), 1, "{}", run.stdout);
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

#[cfg(unix)]
#[test]
fn a_model_directory_follows_symbolic_links_and_stops_at_a_loop() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let (model, shared) = (tmp.path().join("m"), tmp.path().join("shared"));
    std::fs::create_dir_all(&model).unwrap();
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(model.join("MODEL"), "").unwrap();
    std::fs::write(
        model.join("a.infra"),
        "const S: Service = { label: \"s\", slo: 90, window: 30d, requires: [R] }\n",
    )
    .unwrap();
    // The other half of the model lives outside it, reached through a link to a directory.
    std::fs::write(
        shared.join("b.infra"),
        "const C: Component = { label: \"c\", type: \"vm\", scope: \"global\", estimate: 99, fulfils: R }\nconst R: Role = { label: \"r\", needs: 1 }\n",
    )
    .unwrap();
    symlink(&shared, model.join("shared")).unwrap();
    // A link to a file already read through the other link, and a link back up to the model.
    symlink(shared.join("b.infra"), model.join("again.infra")).unwrap();
    symlink(&model, shared.join("back")).unwrap();
    symlink("..", model.join("up")).unwrap();
    let run = infracle(&["avail", &model.display().to_string()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.contains("availability (exact):    99.00000%"),
        "{}",
        run.stdout
    );
    let run = infracle(&["check", &model.display().to_string()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

/// The audit's A3: a service with no hard `requires` is up 100% and meets every check, which
/// follows from the rules; the silence was the defect. Each such service is a warning at its
/// name, and the verdicts and the exit code stay as they were.
#[test]
fn a_service_with_no_hard_requirement_is_a_warning() {
    let text = r#"const A: Component = { label: "a", mtbf: 100h, mttr: 8h, scope: "global", fulfils: Ra }
const Ra: Role = { label: "ra", needs: 1 }
const S: Service = { label: "s", slo: 99.99, requires: [soft(Ra)] }
const T: Service = { label: "t", slo: 99.99 }
const U: Service = { label: "u", slo: 99.99, requires: [] }
const G: Service = { label: "g", requires: [soft(Ra, 1h)] }
const H: Service = { label: "h", requires: [soft(Ra), Rb] }
const B: Component = { label: "b", mtbf: 100h, mttr: 8h, scope: "global", fulfils: Rb }
const Rb: Role = { label: "rb", needs: 1 }
const LoseA: Scenario = { label: "la", fails: [A] }
survives(S, LoseA)
tolerates(T, 3)
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    // `G` has only a grace: with a `maxRepair` within it, `G` would be 100% too. `H` has a
    // hard entry, `Rb`.
    for line in [3, 4, 5, 6] {
        assert!(
            has(&run.stdout, line, 7, "warning", "NoHardRequirement"),
            "line {line}: {}",
            run.stdout
        );
    }
    assert_eq!(
        run.stdout.matches("NoHardRequirement").count(),
        4,
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("service `T` has no hard requirement"),
        "{}",
        run.stdout
    );
    let verify = infracle(&["verify", &path]);
    assert_eq!(verify.code, 0, "{}", verify.stdout);
    assert!(
        verify
            .stdout
            .contains("survives(S, LoseA): met  [degraded]")
            && verify.stdout.contains("tolerates(T, 3): met"),
        "{}",
        verify.stdout
    );
}

/// The audit's A2 made `switchover` and `primary(...)` on a role without `mode: "failover"`
/// the warning `NotFailover`. Since P33 (audit E1, E2) a role with `switchover` and two members
/// switches: the same role reads as the failover role does (docs/transitions.md). What is still
/// not read stays a warning: `primary` on a role with no `switchover`, and `switchover` on a
/// role with one member. Marking some members `primary`, but not as many as the role needs,
/// is `PrimaryCountNotNeeds`.
#[test]
fn switchover_without_failover_switches_and_what_is_not_read_warns() {
    let text = r#"const A: Component = { label: "a", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: primary(Ra) }
const B: Component = { label: "b", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Ra }
const Ra: Role = { label: "ra", needs: 1, switchover: 10m }
const S: Service = { label: "s", slo: 99.99, requires: [Ra] }
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("warning["), "{}", run.stdout);
    let plain = infracle(&["avail", &path]);
    let failover = text.edit(
        "needs: 1, switchover",
        "needs: 1, mode: \"failover\", switchover",
    );
    let (_dir2, failover_path) = fixture(&failover);
    let run = infracle(&["check", &failover_path]);
    assert!(!run.stdout.contains("warning["), "{}", run.stdout);
    let with_mode = infracle(&["avail", &failover_path]);
    assert!(
        plain.stdout.contains("switchover term:         0.01663%"),
        "{}",
        plain.stdout
    );
    assert_eq!(
        plain.stdout.replace(&path, "m"),
        with_mode.stdout.replace(&failover_path, "m")
    );
    let diagram = infracle(&["diagram", "--view", "placement", &path]);
    assert!(diagram.stdout.contains("(primary)"), "{}", diagram.stdout);

    // `primary` with no `switchover`, and `switchover` with one member, are not read.
    let unread = r#"const A: Component = { label: "a", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: [primary(Ra), Rb] }
const B: Component = { label: "b", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Ra }
const Ra: Role = { label: "ra", needs: 1 }
const Rb: Role = { label: "rb", needs: 1, switchover: 10m }
const S: Service = { label: "s", slo: 99.99, requires: [Ra, Rb] }
"#;
    let (_dir3, path) = fixture(unread);
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(
        has(&run.stdout, 1, 94, "warning", "NotFailover")
            && has(&run.stdout, 4, 7, "warning", "NotFailover"),
        "{}",
        run.stdout
    );
    assert_eq!(
        run.stdout.matches("NotFailover").count(),
        2,
        "{}",
        run.stdout
    );

    // Two serving members marked where the role needs one.
    let count = text.edit("fulfils: Ra }", "fulfils: primary(Ra) }");
    let (_dir4, path) = fixture(&count);
    let run = infracle(&["check", &path]);
    assert!(
        has(&run.stdout, 3, 7, "error", "PrimaryCountNotNeeds"),
        "{}",
        run.stdout
    );
}
