//! The forms of `cannot` of docs/permission-questions.md (P52a), through the binary: a pattern as
//! the subject with `.except`, `both(...)`, `.besides`, who reaches a target, and
//! `compromise --who`. The random comparison with explicit fixpoints is
//! `prototype/permissions/language/oracle.py`.

mod common;
use common::*;
use std::collections::BTreeSet;
use std::fs;

const BASE: &str = r#"const Internet: Network = { label: "internet" }
const Lan: Network = { label: "lan" }
const Data: Role = { label: "data" }
const Db: Component = { label: "db", type: "rdbms", scope: "global", fulfils: [Data] }
const Log: Component = { label: "log", type: "rdbms", scope: "global", fulfils: [Data] }
"#;

fn run(command: &str, text: &str) -> Run {
    let (_dir, path) = fixture(&format!("{BASE}{text}\n"));
    infracle(&[command, &path])
}

/// Each `cannot` of the output with its lines, joined by ` / `.
fn verdicts(text: &str) -> Vec<String> {
    let run = run("verify", text);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let mut out: Vec<String> = Vec::new();
    let mut inside = false;
    for line in run.stdout.lines() {
        if line.starts_with("cannot(") {
            out.push(line.to_string());
            inside = true;
        } else if inside && line.starts_with("  ") {
            *out.last_mut().unwrap() += &format!(" / {}", line.trim());
        } else {
            inside = false;
        }
    }
    out
}

fn verdict(text: &str) -> String {
    let all = verdicts(text);
    assert_eq!(all.len(), 1, "{all:?}");
    all.into_iter().next().unwrap()
}

/// The errors and warnings of `check`, as `code: message`.
fn diagnostics(text: &str) -> Vec<String> {
    let run = run("check", text);
    let lines = run.stdout.lines();
    lines
        .filter_map(|l| {
            let at = l.find("error[").or_else(|| l.find("warning["))?;
            let (code, message) = l[at..].split_once("]: ")?;
            Some(format!("{}: {message}", code.split_once('[')?.1))
        })
        .filter(|l| !l.starts_with("OrphanComponent") && !l.starts_with("UnmatchedReference"))
        .collect()
}

// ---- a pattern as the subject, and `.except` --------------------------------------------------

const TEAM: &str = r#"const Admin: PermissionSet = { label: "a", allow: [delete(Db)], trusts: [Ci] }
const Ci: PermissionSet = { label: "c", trusts: [] }
const Dev: PermissionSet = { label: "d", allow: [read(Db)], trusts: [] }
"#;

#[test]
fn a_pattern_asks_about_each_set_and_lists_all_that_reach_it() {
    assert_eq!(
        verdict(&format!("{TEAM}cannot(\"*\", \"delete\", Db)")),
        "cannot(\"*\", \"delete\", Db): unmet / reached by Admin, Ci / Admin deletes Db"
    );
}

#[test]
fn except_takes_out_a_subject_and_no_way_through_it() {
    assert_eq!(
        verdict(&format!(
            "{TEAM}cannot(\"*\", \"delete\", Db).except(Admin)"
        )),
        "cannot(\"*\", \"delete\", Db) except Admin: unmet / reached by Ci / Ci assumes Admin / Admin deletes Db"
    );
    for except in ["Admin, Ci", "\"A*\", \"C?\"", "Admin, \"C*\""] {
        let got = verdict(&format!(
            "{TEAM}cannot(\"*\", \"delete\", Db).except({except})"
        ));
        assert_eq!(
            got,
            format!("cannot(\"*\", \"delete\", Db) except {except}: met")
        );
    }
}

#[test]
fn a_component_that_runs_as_several_sets_is_a_subject_unless_one_is_left_out() {
    let wall = r#"const Wall: Guardrail = { label: "w", deny: [delete(Db)], bounds: ["*"] }
const VLift: PermissionSet = { label: "l", allow: [revoke(Wall)], trusts: [] }
const VHold: PermissionSet = { label: "h", allow: [delete(Db)], trusts: [] }
const Other: PermissionSet = { label: "o", trusts: [] }
"#;
    let vm = |runs: &str| {
        format!("const Vm: Component = {{ label: \"v\", type: \"vm\", scope: \"global\", runsAs: [{runs}] }}\n")
    };
    let ask = |runs: &str, check: &str| verdict(&format!("{wall}{}{check}", vm(runs)));
    // Each alone does not reach it, and the two in one machine do.
    assert_eq!(
        ask("VLift, VHold", "cannot(\"V*\", \"delete\", Db)"),
        "cannot(\"V*\", \"delete\", Db): unmet / reached by Vm / Vm runs as VHold, VLift / VLift revokes Wall / VHold deletes Db"
    );
    // One that is excepted, or that does not match, takes the component out.
    for (runs, check) in [
        (
            "VLift, VHold",
            "cannot(\"V*\", \"delete\", Db).except(VHold)",
        ),
        (
            "VLift, VHold",
            "cannot(\"*\", \"delete\", Db).except(\"*Lift\")",
        ),
        ("VLift, VHold, Other", "cannot(\"V*\", \"delete\", Db)"),
        ("VHold", "cannot(\"V*\", \"delete\", Db)"),
    ] {
        let got = ask(runs, check);
        assert!(got.ends_with(": met"), "{runs}: {got}");
    }
}

#[test]
fn a_created_set_is_no_subject_and_an_anyone_set_is_one() {
    let text = r#"const Maker: PermissionSet = { label: "m", allow: [assume(NewRole)], trusts: [] }
const NewRole: PermissionSet = { label: "n", allow: [delete(Db)], createdBy: [Maker], trusts: [Maker] }
const Public: PermissionSet = { label: "p", allow: [read(Log)], anyone: true, trusts: [] }
"#;
    assert_eq!(
        verdict(&format!("{text}cannot(\"*\", \"delete\", Db)")),
        "cannot(\"*\", \"delete\", Db): unmet / reached by Maker / Maker creates NewRole / Maker assumes NewRole / NewRole deletes Db"
    );
    // Everybody holds an `anyone` set, so leaving it out leaves nobody else out.
    assert_eq!(
        verdict(&format!(
            "{text}cannot(\"*\", \"read\", Log).except(Public)"
        )),
        "cannot(\"*\", \"read\", Log) except Public: unmet / reached by Maker / Public reads Log"
    );
}

/// `cannot(Vm, ...)` is unmet for each of these machines, so a pattern that covers their sets must
/// not say `met`: no other subject stands for a created set.
#[test]
fn a_component_that_runs_as_a_created_set_is_a_subject() {
    let sets = r#"const Maker: PermissionSet = { label: "m", trusts: [] }
const Made: PermissionSet = { label: "n", allow: [delete(Db)], createdBy: [Maker], trusts: [] }
"#;
    let vm = |runs: &str| {
        format!("const Vm: Component = {{ label: \"v\", type: \"vm\", scope: \"global\", runsAs: [{runs}] }}\n")
    };
    let ask = |runs: &str, check: &str| verdict(&format!("{sets}{}{check}", vm(runs)));
    for runs in ["Maker, Made", "Made"] {
        for (subject, except) in [("*", ""), ("M*", ""), ("*", ".except(\"Zz*\")")] {
            let got = ask(
                runs,
                &format!("cannot(\"{subject}\", \"delete\", Db){except}"),
            );
            assert!(
                got.contains(": unmet / reached by Vm / Maker creates Made / Vm runs as Made"),
                "{runs}: {got}"
            );
        }
        // Its created set is matched and excepted by name, as any other set of a component is.
        for (subject, except) in [
            ("*", ".except(Made)"),
            ("*", ".except(\"Mad*\")"),
            ("Mak*", ""),
        ] {
            let got = ask(
                runs,
                &format!("cannot(\"{subject}\", \"delete\", Db){except}"),
            );
            assert!(got.ends_with(": met"), "{runs}: {got}");
        }
        let (_dir, path) = fixture(&format!("{BASE}{sets}{}", vm(runs)));
        let who = infracle(&["compromise", &path, "--who", "Db"]).stdout;
        assert!(who.contains("  delete: Vm\n"), "{runs}: {who}");
    }
    // The pattern matches the created set, and the machine stands for it: nothing to warn about.
    let text = format!("{sets}{}cannot(\"Made\", \"delete\", Db)", vm("Made"));
    assert_eq!(diagnostics(&text), Vec::<String>::new());
    assert!(verdict(&text).contains("reached by Vm"));
}

#[test]
fn a_pattern_whose_subjects_are_all_left_out_is_a_warning() {
    let vacuous = |check: &str| {
        let got = diagnostics(&format!("{TEAM}{check}"));
        assert!(verdict(&format!("{TEAM}{check}")).ends_with(": met"));
        got.len() == 1 && got[0].starts_with("VacuousSubject: ")
    };
    assert!(vacuous("cannot(\"*\", \"delete\", Db).except(\"*\")"));
    assert!(vacuous("cannot(\"Admin\", \"delete\", Db).except(Admin)"));
    // One subject is left, and a pattern that matches nothing has its own warning.
    for check in [
        "cannot(\"*\", \"delete\", Db).except(Admin)",
        "cannot(\"Zz*\", \"delete\", Db)",
    ] {
        let got = diagnostics(&format!("{TEAM}{check}"));
        assert!(!got.iter().any(|d| d.starts_with("Vacuous")), "{got:?}");
    }
}

#[test]
fn a_pattern_keeps_from_roles_and_patterns_as_the_target() {
    let text = r#"const Office: PermissionSet = { label: "o", allow: [write(Log).from(Lan)], trusts: [] }
const Home: PermissionSet = { label: "h", allow: [write(Db).notFrom(Lan)], trusts: [] }
cannot("*", "write", Data)
cannot("*", "write", Data).from(Lan)
cannot("*", "any", "L*").from(Internet)
cannot("O*", "hold", "H*")
"#;
    assert_eq!(
        verdicts(text),
        [
            "cannot(\"*\", \"write\", Data): unmet / reached by Home, Office / Home writes Db from elsewhere",
            "cannot(\"*\", \"write\", Data) from Lan: unmet / reached by Office / Office writes Log from Lan",
            "cannot(\"*\", \"any\", \"L*\") from Internet: met",
            "cannot(\"O*\", \"hold\", \"H*\"): met",
        ]
    );
}

/// What a subject holds from the start is its own: `B` is a finding for `A`, and not for `B`.
#[test]
fn a_hold_with_a_pattern_leaves_out_what_each_subject_starts_with() {
    let text = r#"const A: PermissionSet = { label: "a", trusts: [] }
const B: PermissionSet = { label: "b", trusts: [A] }
"#;
    assert_eq!(
        verdict(&format!("{text}cannot(\"*\", \"hold\", \"*\")")),
        "cannot(\"*\", \"hold\", \"*\"): unmet / reached by A / A assumes B"
    );
    assert_eq!(
        verdict(&format!("{text}cannot(\"*\", \"hold\", \"*\").except(A)")),
        "cannot(\"*\", \"hold\", \"*\") except A: met"
    );
}

// ---- `both` and `.besides` --------------------------------------------------------------------

#[test]
fn both_is_unmet_when_one_attacker_reaches_each_deed() {
    let text = r#"const Dev: PermissionSet = { label: "d", allow: [write(Db)], trusts: [] }
const Rel: PermissionSet = { label: "r", allow: [write(Log)], trusts: [Dev] }
"#;
    assert_eq!(
        verdict(&format!("{text}cannot(Dev, both(write(Db), write(Log)))")),
        "cannot(Dev, both(write(Db), write(Log))): unmet / Dev assumes Rel / Dev writes Db / Rel writes Log"
    );
    assert_eq!(
        verdict(&format!("{text}cannot(Rel, both(write(Db), write(Log)))")),
        "cannot(Rel, both(write(Db), write(Log))): met"
    );
    // The third deed counts as well, and a line that two deeds share is printed once.
    assert_eq!(
        verdict(&format!(
            "{text}cannot(\"*\", both(write(Db), any(\"D*\"), hold(Rel)))"
        )),
        "cannot(\"*\", both(write(Db), any(\"D*\"), hold(Rel))): unmet / reached by Dev / Dev assumes Rel / Dev writes Db"
    );
    assert_eq!(
        verdict(&format!(
            "{text}cannot(Dev, both(write(Db), write(Log), delete(Log)))"
        )),
        "cannot(Dev, both(write(Db), write(Log), delete(Log))): met"
    );
}

/// The two deeds may be done from two places: each request picks its own.
#[test]
fn both_lets_each_deed_be_done_from_its_own_place() {
    let text = r#"const S: PermissionSet = { label: "s", allow: [write(Db).from(Lan), write(Log).from(Internet)], trusts: [] }
cannot(S, both(write(Db), write(Log)))
cannot(S, both(write(Db), write(Log))).from(Lan)
"#;
    assert_eq!(
        verdicts(text),
        [
            "cannot(S, both(write(Db), write(Log))): unmet / S writes Db from Lan / S writes Log from Internet",
            "cannot(S, both(write(Db), write(Log))) from Lan: met",
        ]
    );
}

#[test]
fn besides_narrows_the_target_and_not_the_ways() {
    let text = r#"const Ops: PermissionSet = { label: "o", trusts: [] }
const Glass: PermissionSet = { label: "g", allow: [pass(Root)], trusts: [Ops] }
const Root: PermissionSet = { label: "r", trusts: [] }
"#;
    let ask = |check: &str| verdict(&format!("{text}{check}"));
    assert_eq!(
        ask("cannot(Ops, \"hold\", \"*\").besides(Glass)"),
        "cannot(Ops, \"hold\", \"*\") besides Glass: unmet / Ops assumes Glass / Glass passes Root"
    );
    assert_eq!(
        ask("cannot(Ops, \"hold\", \"*\").besides(Glass, Root)"),
        "cannot(Ops, \"hold\", \"*\") besides Glass, Root: met"
    );
    // In a `both` it narrows each `hold` with a pattern, and no named one. The methods are printed
    // in one order.
    assert_eq!(
        ask("cannot(\"*\", both(hold(\"*\"), hold(Root))).from(Lan).besides(Root).except(Root)"),
        "cannot(\"*\", both(hold(\"*\"), hold(Root))) except Root besides Root from Lan: unmet / reached by Ops / Ops assumes Glass / Glass passes Root"
    );
}

// ---- diagnostics ------------------------------------------------------------------------------

#[test]
fn each_form_written_wrongly_is_one_error() {
    let two = "`both` takes two deeds or more";
    let cases = [
        ("cannot(S, both(read(Db)))", "InvalidClause", two),
        ("cannot(S, both())", "InvalidClause", two),
        ("cannot(S, both(Db, read(Db)))", "InvalidClause", two),
        ("cannot(S, both(read(Db), \"read\"))", "InvalidClause", two),
        (
            "cannot(S, both(read(Db), assume(S)))",
            "InvalidClause",
            "`assume` is no deed",
        ),
        (
            "cannot(S, both(read(Db), both(read(Db), read(Log))))",
            "InvalidClause",
            "`both` is no deed",
        ),
        (
            "cannot(S, both(read(Db).from(Lan), read(Log)))",
            "InvalidClause",
            "write `.from` after the whole check",
        ),
        (
            "cannot(S, both(read(Db), read(Log)).from(Lan))",
            "InvalidClause",
            "`both` takes no method",
        ),
        (
            "cannot(S, both(read(Db, Log), read(Log)))",
            "BadArity",
            "`read` takes 1 argument(s), found 2",
        ),
        (
            "cannot(S, both(read(Db), hold(Db)))",
            "WrongKind",
            "`Db` is a component, expected a permission set",
        ),
        (
            "cannot(S, both(read(Db), read(S)))",
            "WrongKind",
            "`S` is a permission set",
        ),
        (
            "cannot(S, both(read(Db), read(Log)), Db)",
            "BadArity",
            "`cannot` takes 2 argument(s), found 3",
        ),
        (
            "cannot(S, delete(Db))",
            "InvalidClause",
            "one deed is written `cannot(App, \"delete\", Orders)`",
        ),
        (
            "cannot(S, either(Db, Log))",
            "InvalidClause",
            "`either` is no form of a `cannot`",
        ),
        (
            "cannot(S, \"read\", Db).except(S)",
            "InvalidClause",
            "this check has one subject",
        ),
        (
            "cannot(\"*\", \"read\", Db).except()",
            "InvalidClause",
            "`.except` names at least one",
        ),
        (
            "cannot(\"*\", \"read\", Db).except(Db)",
            "WrongKind",
            "`Db` is a component, expected a permission set",
        ),
        (
            "cannot(\"*\", \"read\", Db).except(S).except(S)",
            "InvalidClause",
            "`.except` is given twice",
        ),
        (
            "cannot(S, \"read\", \"*\").besides(S)",
            "InvalidClause",
            "`.besides` takes sets out of a \"hold\" with a pattern",
        ),
        (
            "cannot(S, \"hold\", S).besides(S)",
            "InvalidClause",
            "`.besides` takes sets out of a \"hold\" with a pattern",
        ),
        (
            "cannot(S, both(read(\"*\"), hold(S))).besides(S)",
            "InvalidClause",
            "`.besides` takes sets out of a \"hold\" with a pattern",
        ),
        (
            "cannot(S, \"hold\", \"*\").besides()",
            "InvalidClause",
            "`.besides` names at least one permission set",
        ),
        (
            "cannot(S, \"hold\", \"*\").besides(\"A*\")",
            "WrongKind",
            "expected a name",
        ),
        (
            "cannot(S, \"hold\", \"*\").besides(S).besides(S)",
            "InvalidClause",
            "`.besides` is given twice",
        ),
        (
            "cannot(\"*\", \"read\", Nope)",
            "UnknownReference",
            "`Nope` is not declared",
        ),
        (
            "cannot(\"*\", \"read\", Db).withFootholds(\"one\")",
            "WrongKind",
            "`.withFootholds` takes a whole number",
        ),
        // Only a `cannot` takes a call as an argument.
        (
            "survives(both(read(Db), read(Log)), Db)",
            "Syntax",
            "expected `)` or `,`",
        ),
    ];
    for (check, code, words) in cases {
        let got = diagnostics(&format!(
            "const S: PermissionSet = {{ label: \"s\", trusts: [] }}\n{check}"
        ));
        assert_eq!(got.len(), 1, "{check}: {got:?}");
        assert!(
            got[0].starts_with(&format!("{code}: ")) && got[0].contains(words),
            "{check}: {got:?}"
        );
    }
}

#[test]
fn a_pattern_of_a_subject_or_an_exception_that_matches_nothing_is_a_warning() {
    let sets = r#"const Maker: PermissionSet = { label: "m", trusts: [] }
const NewRole: PermissionSet = { label: "n", createdBy: [Maker], trusts: [Maker] }
"#;
    let ask = |check: &str| diagnostics(&format!("{sets}{check}"));
    let none = |p: &str| format!("UnmatchedPattern: pattern \"{p}\" matches no permission set");
    assert_eq!(ask("cannot(\"Zz*\", \"read\", Db)"), [none("Zz*")]);
    assert!(
        verdict(&format!("{sets}cannot(\"Zz*\", \"read\", Db)")).ends_with(": met"),
        "as with a target pattern"
    );
    // A created set is no subject, so a pattern that matches it alone asks about nobody.
    assert_eq!(ask("cannot(\"New*\", \"read\", Db)"), [none("New*")]);
    assert_eq!(
        ask("cannot(\"*\", \"read\", Db).except(\"Qq*\", \"M*\", Maker)"),
        [
            "VacuousSubject: no subject of \"*\" is left; the check is met and asks about nobody"
                .to_string(),
            none("Qq*")
        ]
    );
    assert_eq!(
        ask("cannot(Maker, both(read(\"Qq*\"), hold(\"Zz*\")))"),
        [
            "UnmatchedPattern: pattern \"Qq*\" matches no component".to_string(),
            none("Zz*")
        ]
    );
}

#[test]
fn a_named_set_that_a_subject_of_the_pattern_starts_with_is_a_warning() {
    let ask = |check: &str| diagnostics(&format!("{TEAM}{check}"));
    let got = ask("cannot(\"*\", \"hold\", Admin)");
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].starts_with(
            "HeldFromStart: set `Admin` is held from the start by `Admin`, a subject of \"*\""
        ),
        "{got:?}"
    );
    for check in [
        "cannot(\"*\", \"hold\", Admin).except(Admin)",
        "cannot(\"*\", \"hold\", \"*\")",
        // The other deed decides.
        "cannot(Admin, both(hold(Admin), write(Db)))",
    ] {
        assert_eq!(ask(check), Vec::<String>::new(), "{check}");
    }
}

/// A data store that only a deed of a `both` names fulfils no role on purpose, as one that a
/// `cannot` names does.
#[test]
fn a_store_that_a_both_names_is_no_orphan() {
    let text = r#"const Bucket: Component = { label: "b", type: "s3", scope: "global" }
const S: PermissionSet = { label: "s", trusts: [] }
"#;
    let orphans = |check: &str| {
        let run = run("check", &format!("{text}{check}"));
        run.stdout.matches("OrphanComponent").count()
    };
    assert_eq!(orphans(""), 1);
    assert_eq!(orphans("cannot(S, both(read(Db), read(Bucket)))"), 0);
    assert_eq!(orphans("cannot(S, both(read(Db), read(Log)))"), 1);
}

// ---- variants ---------------------------------------------------------------------------------

#[test]
fn a_variant_deletes_a_check_by_its_text_and_may_delete_a_name_it_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let base = format!(
        "{BASE}{TEAM}cannot(\"*\", both(read(Db), hold(Dev))).except(Admin)\ncannot(Ci, \"read\", Log)\n"
    );
    fs::write(dir.path().join("base.infra"), base).unwrap();
    let variant = dir.path().join("variant.infra");
    let of = |text: &str| {
        fs::write(&variant, format!("extends \"./base.infra\"\n{text}")).unwrap();
        infracle(&["check", &variant.display().to_string()]).stdout
    };
    let kept = of("delete Dev\n");
    assert!(kept.contains("error[DeletedInUse]"), "{kept}");
    let gone = of("delete Dev\ndelete cannot(\"*\", both( read(Db), hold(Dev) )).except(Admin)\n");
    assert!(gone.contains("\nok\n"), "{gone}");
}

// ---- `compromise`, `--who` and `--smt2` ---------------------------------------------------------

#[test]
fn the_duties_sample_prints_who_reaches_each_target() {
    let sample = sample("permissions/duties.infra");
    let run = infracle(&["compromise", &sample]);
    let checks = &run.stdout[run.stdout.find("\ncannot(").unwrap()..];
    assert_eq!(
        checks,
        r#"
cannot("*", "delete", Ledger): unmet
  reached by Admin, CiDeploy, Console
  Admin deletes Ledger

cannot("*", "delete", Ledger) except Admin: unmet
  reached by CiDeploy, Console
  CiDeploy assumes Admin
  Admin deletes Ledger

cannot("*", "delete", Ledger) except Admin, "Ci*", Console: met

cannot("*", both(write(Repo), write(Prod))) except Admin: unmet
  reached by CiDeploy, Console, Runner
  CiDeploy assumes Admin
  Admin writes Repo
  CiDeploy writes Prod

cannot(Dev, both(write(Repo), write(Prod))): met

cannot(Operator, "hold", "*") besides Viewer: met

cannot(Operator, "read", Ledger) from Internet: met
"#
    );
    assert_eq!(run.code, 1);
}

#[test]
fn who_prints_only_who_reaches_the_target_and_judges_no_check() {
    let sample = sample("permissions/duties.infra");
    let of = |name: &str| infracle(&["compromise", &sample, "--who", name]);
    let bounds = "bounds: permissions: every escalation, conditions on the source network only\n";
    for (name, want) in [
        (
            "Ledger",
            "who reaches Ledger \"ledger\"\n  read: Admin, CiDeploy, Console, Operator, Viewer\n  write: Admin, CiDeploy, Console\n  delete: Admin, CiDeploy, Console\n",
        ),
        (
            "Data",
            "who reaches a member of Data \"data\"\n  read: Admin, CiDeploy, CiTest, Console, Dev, Operator, Viewer, Runner\n  write: Admin, CiDeploy, Console, Dev, Release, Runner\n  delete: Admin, CiDeploy, Console\n",
        ),
        (
            "Viewer",
            "who comes to hold Viewer \"viewer\"\n  hold: Admin, CiDeploy, Console, Operator, Viewer\n",
        ),
    ] {
        let run = of(name);
        assert_eq!(run.stdout, format!("{bounds}\n{want}"), "{name}");
        assert_eq!(run.code, 0, "{name}");
    }
    for (name, words) in [
        ("Nope", "`Nope` is not declared"),
        ("Office", "takes a component, a role or a permission set"),
    ] {
        let run = of(name);
        assert_eq!(run.code, 1, "{name}");
        assert!(run.stderr.contains(words), "{}", run.stderr);
    }
    let (_dir, path) = fixture(BASE);
    let run = infracle(&["compromise", &path, "--who", "Db"]);
    assert!(
        run.stdout
            .ends_with("  read: none\n  write: none\n  delete: none\n"),
        "{}",
        run.stdout
    );
}

/// The answers of each subject are in the file that its check names: the block of a set when it is
/// read from anywhere, and a file of its own for a component and for a place.
#[test]
fn smt2_writes_the_formula_that_answered_for_each_subject() {
    let text = r#"const One: PermissionSet = { label: "o", allow: [read(Db).from(Lan)], trusts: [] }
const Two: PermissionSet = { label: "t", trusts: [] }
const Vm: Component = { label: "v", type: "vm", scope: "global", runsAs: [One, Two] }
cannot("*", "read", Db)
cannot("*", "read", Db).from(Internet)
cannot("*", "read", Log).from(Internet)
"#;
    let (_dir, path) = fixture(&format!("{BASE}{text}"));
    let out = tempfile::tempdir().unwrap();
    let dir = out.path().join("smt");
    let run = infracle(&["compromise", &path, "--smt2", &dir.display().to_string()]);
    assert_eq!(run.code, 1, "{}{}", run.stdout, run.stderr);
    let files: BTreeSet<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    let want = [
        "One-from-Internet.smt2",
        "One.smt2",
        "Two-from-Internet.smt2",
        "Two.smt2",
        "Vm-from-Internet.smt2",
        "Vm.smt2",
        "cannot-1.smt2",
        "cannot-2.smt2",
        "cannot-3.smt2",
    ];
    assert_eq!(files.iter().collect::<Vec<_>>(), want);
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
    let first = read("cannot-1.smt2");
    for line in [
        "; One reaches the goal: One.smt2\n",
        "; Two does not reach the goal: Two.smt2\n",
        "; Vm reaches the goal: Vm.smt2\n",
        "; the formula of One, whose chain is printed\n",
        "(check-sat)",
    ] {
        assert!(first.contains(line), "{line}\n{first}");
    }
    // The two checks from one place share the formula of each subject, which answers both.
    let shared = read("Vm-from-Internet.smt2");
    assert!(shared.contains("read Db") && shared.contains("read Log"));
    for met in ["cannot-2.smt2", "cannot-3.smt2"] {
        let text = read(met);
        assert!(text.contains("; Vm does not reach the goal: Vm-from-Internet.smt2\n"));
        assert!(!text.contains("(check-sat)"), "{text}");
    }
}
