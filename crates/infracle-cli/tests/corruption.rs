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
    assert!(!run.stdout.contains("warning"), "{}", run.stdout);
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

// ---- the loss -----------------------------------------------------------------------------

fn verdict_line(out: &str, head: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{head}: ")))
        .unwrap_or_else(|| panic!("no {head} in:\n{out}"))
        .to_string()
}

fn verify(text: &str) -> String {
    let (_dir, path) = fixture(text);
    infracle(&["verify", &path]).stdout
}

#[test]
fn a_corrupted_role_rolls_back_to_a_backup_and_loses_interval_plus_detection() {
    let text = model("retention \"7d\"", &format!("{BAD}meets_rpo(Shop, Bad)\n"));
    assert_eq!(
        verdict_line(&verify(&text), "meets_rpo(Shop, Bad)"),
        "unmet  (loss 30h: Db rolls back to Snap, backup_interval 24h + max_detection 6h; objective 5m)"
    );
}

#[test]
fn a_backup_kept_for_less_than_interval_plus_detection_is_not_usable() {
    // 29h is one hour short of 24h + 6h; 30h is exactly enough.
    let line = |retention: &str| {
        let text = model(
            &format!("retention \"{retention}\""),
            &format!("{BAD}meets_rpo(Shop, Bad)\n"),
        );
        verdict_line(&verify(&text), "meets_rpo(Shop, Bad)")
    };
    assert_eq!(
        line("30h"),
        "unmet  (loss 30h: Db rolls back to Snap, backup_interval 24h + max_detection 6h; objective 5m)"
    );
    assert_eq!(
        line("29h"),
        "unmet  (loss unbounded: Db corrupted and no backup outlives detection; objective 5m)"
    );
}

#[test]
fn a_destroyed_backup_is_not_usable() {
    let extra = format!("{BAD}destroys(Bad, Snap)\nmeets_rpo(Shop, Bad)\n");
    assert_eq!(
        verdict_line(
            &verify(&model("retention \"7d\"", &extra)),
            "meets_rpo(Shop, Bad)"
        ),
        "unmet  (loss unbounded: Db corrupted and no backup outlives detection; objective 5m)"
    );
}

#[test]
fn replication_does_not_shield_a_corrupted_role() {
    for replication in ["sync", "async max_lag \"5s\"", "none"] {
        let text = model("retention \"7d\"", &format!("{BAD}meets_rpo(Shop, Bad)\n"))
            .replace("replication sync", &format!("replication {replication}"));
        assert_eq!(
            verdict_line(&verify(&text), "meets_rpo(Shop, Bad)"),
            "unmet  (loss 30h: Db rolls back to Snap, backup_interval 24h + max_detection 6h; objective 5m)",
            "{replication}"
        );
    }
}

#[test]
fn a_role_the_scenario_does_not_corrupt_keeps_the_ordinary_loss() {
    let text = model(
        "retention \"7d\"",
        "scenario Other \"o\" max_detection \"6h\"\ncorrupts(Other, Db)\nrole Aux \"a\" needs 1 mode failover switchover \"60s\" replication sync\ncomponent A1 \"a\" type db\ncomponent A2 \"a\" type db\nplaced(A1, Reg)\nplaced(A2, Reg)\nfulfils(A1, Aux).primary()\nfulfils(A2, Aux)\nservice Side \"s\" rpo \"5m\"\nrequires(Side, Aux)\nmeets_rpo(Side, Other)\n",
    );
    assert_eq!(
        verdict_line(&verify(&text), "meets_rpo(Side, Other)"),
        "met  (loss 0s: Aux keeps its primary; objective 5m)"
    );
}

// ---- the recovery time --------------------------------------------------------------------

#[test]
fn a_corrupted_role_is_back_after_a_restore_from_a_usable_backup() {
    let text = model(
        "retention \"7d\" max_restore \"10m\"",
        &format!("{BAD}meets_rto(Shop, Bad)\n"),
    );
    assert_eq!(
        verdict_line(&verify(&text), "meets_rto(Shop, Bad)"),
        "met  (recovers at 10m by restore of Db from Snap via Db; objective 15m)"
    );
}

#[test]
fn detection_time_is_not_part_of_the_recovery_time() {
    let at = |detection: &str| {
        let extra = format!(
            "scenario Bad \"bad\" max_detection \"{detection}\"\ncorrupts(Bad, Db)\nmeets_rto(Shop, Bad)\n"
        );
        verdict_line(
            &verify(&model("retention \"7d\" max_restore \"10m\"", &extra)),
            "meets_rto(Shop, Bad)",
        )
    };
    assert_eq!(at("0s"), at("6h"));
}

#[test]
fn a_corrupted_role_with_no_usable_backup_never_comes_back() {
    let text = model(
        "retention \"29h\" max_restore \"10m\"",
        &format!("{BAD}meets_rto(Shop, Bad)\n"),
    );
    assert_eq!(
        verdict_line(&verify(&text), "meets_rto(Shop, Bad)"),
        "unmet  (recovers at never via Db; objective 15m)"
    );
}

#[test]
fn a_usable_backup_that_is_down_delays_the_restore_until_it_is_repaired() {
    let extra = format!("{BAD}fails(Bad, Snap)\nmeets_rto(Shop, Bad)\n");
    let text = model(
        "retention \"7d\" max_restore \"10m\" max_repair \"1h\"",
        &extra,
    );
    assert_eq!(
        verdict_line(&verify(&text), "meets_rto(Shop, Bad)"),
        "unmet  (recovers at 70m by repair of Snap via Db -> Db1 (restore 10m); objective 15m)"
    );
}

#[test]
fn a_usable_backup_without_max_restore_leaves_the_verdict_waiting() {
    let text = model("retention \"7d\"", &format!("{BAD}meets_rto(Shop, Bad)\n"));
    assert_eq!(
        verdict_line(&verify(&text), "meets_rto(Shop, Bad)"),
        "not decided (RepairUnbounded: Snap)"
    );
}

#[test]
fn a_backup_that_is_not_usable_does_not_make_the_verdict_wait() {
    // 12h is shorter than the 24h interval: the backup is never usable, so its missing
    // max_restore decides nothing.
    let text = model("retention \"12h\"", &format!("{BAD}meets_rto(Shop, Bad)\n"));
    assert_eq!(
        verdict_line(&verify(&text), "meets_rto(Shop, Bad)"),
        "unmet  (recovers at never via Db; objective 15m)"
    );
}

// ---- survives and VacuousScenario ---------------------------------------------------------

#[test]
fn the_members_that_hold_the_data_of_a_corrupted_role_are_stopped_for_survives() {
    let text = model("retention \"7d\"", &format!("{BAD}survives(Shop, Bad)\n"));
    let out = verify(&text);
    assert_eq!(
        verdict_line(&out, "survives(Shop, Bad)"),
        "unmet  [down]",
        "{out}"
    );
}

#[test]
fn under_replication_none_only_the_primary_holds_the_data() {
    let text = model(
        "retention \"7d\" max_restore \"10m\"",
        &format!("{BAD}survives(Shop, Bad)\nmeets_rto(Shop, Bad)\n"),
    )
    .replace("replication sync", "replication none");
    let out = verify(&text);
    // Db2 holds no data, so it is not stopped and takes over from the stopped primary.
    assert_eq!(
        verdict_line(&out, "survives(Shop, Bad)"),
        "met  [up]",
        "{out}"
    );
    // meets_rto still waits for the restore, as it does for a destroyed `none` primary: a
    // difference between the two checks that destroys already has (docs/metrics.md, P11).
    assert_eq!(
        verdict_line(&out, "meets_rto(Shop, Bad)"),
        "met  (recovers at 10m by restore of Db from Snap via Db; objective 15m)",
        "{out}"
    );
}

#[test]
fn a_scenario_that_only_corrupts_is_not_vacuous() {
    let out = verify(&model("retention \"7d\"", BAD));
    assert!(!out.contains("VacuousScenario"), "{out}");
}

#[test]
fn a_scenario_that_corrupts_a_role_no_service_depends_on_is_vacuous() {
    let extra = "scenario Idle \"i\" max_detection \"6h\"\ncorrupts(Idle, Spare)\nrole Spare \"s\" needs 1 mode failover switchover \"60s\" replication sync\ncomponent S1 \"s\" type db\ncomponent S2 \"s\" type db\nplaced(S1, Reg)\nplaced(S2, Reg)\nfulfils(S1, Spare).primary()\nfulfils(S2, Spare)\n";
    let out = verify(&model("retention \"7d\"", extra));
    assert!(
        out.contains(
            "warning[VacuousScenario]: scenario `Idle` fails nothing any service depends on"
        ),
        "{out}"
    );
}

// ---- the table "例で確かめる値", one test per row -----------------------------------------

const ROLLBACK_30H: &str =
    "unmet  (loss 30h: Database rolls back to Snap, backup_interval 24h + max_detection 6h; objective 5m)";
const NO_BACKUP: &str =
    "unmet  (loss unbounded: Database corrupted and no backup outlives detection; objective 5m)";
const RESTORE_10M: &str =
    "met  (recovers at 10m by restore of Database from Snap via Database; objective 15m)";
const NEVER: &str = "unmet  (recovers at never via Database; objective 15m)";

/// The `meets_rpo`, `meets_rto` and `survives` lines of `scenario` in a sample.
fn row(file: &str, scenario: &str) -> [String; 3] {
    let run = infracle(&["verify", &sample(&format!("rpo/{file}.infra"))]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert!(!run.stdout.contains("warning"), "{}", run.stdout);
    ["meets_rpo", "meets_rto", "survives"]
        .map(|check| verdict_line(&run.stdout, &format!("{check}(Checkout, {scenario})")))
}

fn assert_row(file: &str, scenario: &str, rpo: &str, rto: &str) {
    assert_eq!(
        row(file, scenario),
        [rpo, rto, "unmet  [down]"],
        "{file} {scenario}"
    );
}

#[test]
fn row_1_a_backup_kept_a_week_rolls_back_30h() {
    assert_row(
        "checkout-corruption",
        "BadMigration",
        ROLLBACK_30H,
        RESTORE_10M,
    );
}

#[test]
fn row_2_retention_equal_to_interval_plus_detection_is_usable() {
    assert_row(
        "checkout-corruption-edge",
        "BadMigration",
        ROLLBACK_30H,
        RESTORE_10M,
    );
}

#[test]
fn row_3_an_hour_short_of_interval_plus_detection_is_not_usable() {
    assert_row(
        "checkout-corruption-short",
        "BadMigration",
        NO_BACKUP,
        NEVER,
    );
}

#[test]
fn row_4_a_destroyed_backup_is_not_usable() {
    assert_row(
        "checkout-corruption",
        "BadMigrationAndSnap",
        NO_BACKUP,
        NEVER,
    );
}

#[test]
fn row_5_loss_and_recovery_pick_different_backups() {
    assert_row(
        "checkout-corruption-pitr",
        "BadMigration",
        "unmet  (loss 365m: Database rolls back to Pitr, backup_interval 5m + max_detection 6h; objective 5m)",
        RESTORE_10M,
    );
}

#[test]
fn row_6_noticing_at_once_leaves_only_the_interval() {
    assert_row(
        "checkout-corruption-pitr",
        "BadMigrationInstant",
        "met  (loss 5m: Database rolls back to Pitr, backup_interval 5m + max_detection 0s; objective 5m)",
        RESTORE_10M,
    );
}

#[test]
fn row_7_a_surviving_standby_does_not_lower_the_loss() {
    assert_row(
        "checkout-corruption-async",
        "BadMigration",
        ROLLBACK_30H,
        RESTORE_10M,
    );
    let run = infracle(&["verify", &sample("rpo/checkout-corruption-async.infra")]);
    assert_eq!(
        verdict_line(&run.stdout, "meets_rpo(Checkout, LoseDb1)"),
        "met  (loss 5s: Database fails over to Db2, replication async, max_lag 5s; objective 5m)"
    );
}

#[test]
fn row_8_a_backup_kept_for_less_than_its_interval_is_never_usable() {
    assert_row(
        "checkout-corruption-below-interval",
        "BadMigrationInstant",
        NO_BACKUP,
        NEVER,
    );
}
