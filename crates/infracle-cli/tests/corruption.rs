//! Logical corruption and backup retention (docs/corruption.md): the clauses it needs, the
//! eight rows of the table of checked values, and the output lines.

mod common;
use common::*;

// ---- a small model for the diagnostics ----------------------------------------------------

/// `Db1` is the primary of `Db`, `Db2` its standby, and `Snap` stores backups of `Db`.
/// `snap` is the rest of the `Snap` clauses and `extra` more declarations.
fn model(snap: &str, extra: &str) -> String {
    format!(
        r#"domain Reg "r" level region
component Db1 "d1" type db
component Db2 "d2" type db
component Snap "s" type s3 backup_interval "24h" {snap}
placed(Db1, Reg)
placed(Db2, Reg)
placed(Snap, Reg)
role Db "db" needs 1 mode failover switchover "60s" replication sync
fulfils(Db1, Db).primary()
fulfils(Db2, Db)
backs_up(Snap, Db)
service Shop "shop" rpo "5m" rto "15m"
requires(Shop, Db)
{extra}"#
    )
}

const BAD: &str = "scenario Bad \"bad\" max_detection \"6h\"\ncorrupts(Bad, Db)\n";

fn check(text: &str) -> Run {
    let (_dir, path) = fixture(text);
    infracle(&["check", &path])
}

fn error_of(text: &str) -> String {
    let run = check(text);
    assert_eq!(run.code, 1, "{}", run.stdout);
    run.stdout
}

// ---- the diagnostics ----------------------------------------------------------------------

#[test]
fn a_model_with_retention_and_detection_checks_clean() {
    let run = check(&model("retention \"7d\"", BAD));
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("UnusedBackupClause"), "{}", run.stdout);
}

#[test]
fn corrupts_without_max_detection_is_an_error() {
    let text = model(
        "retention \"7d\"",
        "scenario Bad \"bad\"\ncorrupts(Bad, Db)\n",
    );
    let out = error_of(&text);
    assert!(
        out.contains(
            "error[DetectionMissing]: scenario `Bad` corrupts a role but has no `max_detection`"
        ),
        "{out}"
    );
}

#[test]
fn a_backup_of_a_corrupted_role_without_retention_is_an_error() {
    let out = error_of(&model("", BAD));
    assert!(
        out.contains("error[RetentionMissing]: component `Snap` backs up role `Db`, which scenario `Bad` corrupts, but has no `retention`"),
        "{out}"
    );
    // One error per component, however many scenarios corrupt the role.
    let twice = format!("{BAD}scenario Worse \"w\" max_detection \"1h\"\ncorrupts(Worse, Db)\n");
    let out = error_of(&model("", &twice));
    assert_eq!(out.matches("RetentionMissing").count(), 1, "{out}");
}

#[test]
fn a_backup_without_retention_is_fine_when_no_scenario_corrupts_its_role() {
    let run = check(&model("", ""));
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn corrupts_on_a_role_without_replication_is_an_invalid_clause() {
    let extra = format!(
        "{BAD}role Cache \"c\" needs 1\ncomponent C1 \"c\" type cache\nplaced(C1, Reg)\nfulfils(C1, Cache)\ncorrupts(Bad, Cache)\n"
    );
    let out = error_of(&model("retention \"7d\"", &extra));
    assert!(
        out.contains("error[InvalidClause]")
            && out.contains("`corrupts` needs role `Cache` to have a `replication` clause"),
        "{out}"
    );
}

#[test]
fn max_detection_on_a_scenario_that_corrupts_nothing_is_an_invalid_clause() {
    let text = model(
        "retention \"7d\"",
        "scenario Idle \"i\" max_detection \"6h\"\nfails(Idle, Db1)\n",
    );
    let out = error_of(&text);
    assert!(
        out.contains(
            "error[InvalidClause]: scenario `Idle` has `max_detection` but corrupts no role"
        ),
        "{out}"
    );
}

#[test]
fn retention_on_a_component_that_backs_up_nothing_is_a_warning() {
    let text = format!(
        "{}component Spare \"x\" type s3 backup_interval \"1h\" retention \"7d\"\nplaced(Spare, Reg)\n",
        model("", "")
    );
    let out = check(&text).stdout;
    assert!(
        out.contains(
            "warning[UnusedBackupClause]: component `Spare` has `retention` but backs up no role"
        ),
        "{out}"
    );
    assert!(!out.contains("component `Snap` has"), "{out}");
}

#[test]
fn retention_and_max_detection_take_a_duration_of_zero_or_more() {
    for bad in ["retention \"-1h\"", "retention 7"] {
        let out = error_of(&model(bad, ""));
        assert!(
            out.contains("`retention` takes a duration string"),
            "{bad}: {out}"
        );
    }
    let run = check(&model(
        "retention \"0s\"",
        "scenario Bad \"bad\" max_detection \"0s\"\ncorrupts(Bad, Db)\n",
    ));
    assert_eq!(run.code, 0, "{}", run.stdout);
}
