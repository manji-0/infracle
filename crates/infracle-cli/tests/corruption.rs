//! Logical corruption and backup retention (docs/corruption.md): the clauses it needs, the
//! eight rows of the table of checked values, and the output lines.

mod common;
use common::*;

// ---- a small model for the diagnostics ----------------------------------------------------

/// `Db1` is the primary of `Db`, `Db2` its standby, and `Snap` stores backups of `Db`.
/// `snap` is the rest of the `Snap` fields and `extra` more declarations.
fn model(snap: &str, extra: &str) -> String {
    format!(
        r#"const Reg: Region = {{ label: "r" }}
const Db1: Component = {{ label: "d1", type: "db", in: Reg, fulfils: primary(Db) }}
const Db2: Component = {{ label: "d2", type: "db", in: Reg, fulfils: Db }}
const Snap: Component = {{ label: "s", type: "s3", backupInterval: 24h, in: Reg, backsUp: Db, {snap} }}
const Db: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s, replication: "sync" }}
const Shop: Service = {{ label: "shop", rpo: 5m, rto: 15m, requires: [Db] }}
{extra}"#
    )
}

const BAD: &str = "const Bad: Scenario = { label: \"bad\", maxDetection: 6h, corrupts: [Db] }\n";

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
    let run = check(&model("retention: 7d", BAD));
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("warning"), "{}", run.stdout);
}

#[test]
fn corrupts_without_max_detection_is_an_error() {
    let text = model(
        "retention: 7d",
        "const Bad: Scenario = { label: \"bad\", corrupts: [Db] }\n",
    );
    let out = error_of(&text);
    assert!(
        out.contains(
            "error[DetectionMissing]: scenario `Bad` corrupts a role but has no `maxDetection`"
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
    let twice = format!(
        "{BAD}const Worse: Scenario = {{ label: \"w\", maxDetection: 1h, corrupts: [Db] }}\n"
    );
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
    let extra =
        "const Cache: Role = { label: \"c\", needs: 1 }\nconst C1: Component = { label: \"c\", type: \"cache\", in: Reg, fulfils: Cache }\nconst Bad: Scenario = { label: \"bad\", maxDetection: 6h, corrupts: [Db, Cache] }\n";
    let out = error_of(&model("retention: 7d", extra));
    assert!(
        out.contains("error[InvalidClause]")
            && out.contains("`corrupts` needs role `Cache` to have a `replication` field"),
        "{out}"
    );
}

#[test]
fn max_detection_on_a_scenario_that_corrupts_nothing_is_an_invalid_clause() {
    let text = model(
        "retention: 7d",
        "const Idle: Scenario = { label: \"i\", maxDetection: 6h, fails: [Db1] }\n",
    );
    let out = error_of(&text);
    assert!(
        out.contains(
            "error[InvalidClause]: scenario `Idle` has `maxDetection` but corrupts no role"
        ),
        "{out}"
    );
}

#[test]
fn retention_on_a_component_that_backs_up_nothing_is_a_warning() {
    let text = format!(
        "{}const Spare: Component = {{ label: \"x\", type: \"s3\", backupInterval: 1h, retention: 7d, in: Reg }}\n",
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
    for bad in ["retention: 7", "retention: \"7d\""] {
        let out = error_of(&model(bad, ""));
        assert!(
            out.contains("`retention` takes a duration such as"),
            "{bad}: {out}"
        );
    }
    let run = check(&model(
        "retention: 0s",
        "const Bad: Scenario = { label: \"bad\", maxDetection: 0s, corrupts: [Db] }\n",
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
    let text = model("retention: 7d", &format!("{BAD}meetsRpo(Shop, Bad)\n"));
    assert_eq!(
        verdict_line(&verify(&text), "meetsRpo(Shop, Bad)"),
        "unmet  (loss 30h: Db rolls back to Snap, backupInterval 24h + maxDetection 6h; objective 5m)"
    );
}

#[test]
fn a_backup_kept_for_less_than_interval_plus_detection_is_not_usable() {
    // 29h is one hour short of 24h + 6h; 30h is exactly enough.
    let line = |retention: &str| {
        let text = model(
            &format!("retention: {retention}"),
            &format!("{BAD}meetsRpo(Shop, Bad)\n"),
        );
        verdict_line(&verify(&text), "meetsRpo(Shop, Bad)")
    };
    assert_eq!(
        line("30h"),
        "unmet  (loss 30h: Db rolls back to Snap, backupInterval 24h + maxDetection 6h; objective 5m)"
    );
    assert_eq!(
        line("29h"),
        "unmet  (loss unbounded: Db corrupted and no backup outlives detection; objective 5m)"
    );
}

#[test]
fn a_destroyed_backup_is_not_usable() {
    let extra =
        "const Bad: Scenario = { label: \"bad\", maxDetection: 6h, corrupts: [Db], destroys: [Snap] }\nmeetsRpo(Shop, Bad)\n";
    assert_eq!(
        verdict_line(
            &verify(&model("retention: 7d", extra)),
            "meetsRpo(Shop, Bad)"
        ),
        "unmet  (loss unbounded: Db corrupted and no backup outlives detection; objective 5m)"
    );
}

#[test]
fn replication_does_not_shield_a_corrupted_role() {
    for replication in [
        r#"replication: "sync""#,
        r#"replication: "async", maxLag: 5s"#,
        r#"replication: "none""#,
    ] {
        let text = model("retention: 7d", &format!("{BAD}meetsRpo(Shop, Bad)\n"))
            .edit(r#"replication: "sync""#, replication);
        assert_eq!(
            verdict_line(&verify(&text), "meetsRpo(Shop, Bad)"),
            "unmet  (loss 30h: Db rolls back to Snap, backupInterval 24h + maxDetection 6h; objective 5m)",
            "{replication}"
        );
    }
}

#[test]
fn a_role_the_scenario_does_not_corrupt_keeps_the_ordinary_loss() {
    let text = model(
        "retention: 7d",
        "const Other: Scenario = { label: \"o\", maxDetection: 6h, corrupts: [Db] }\nconst Aux: Role = { label: \"a\", needs: 1, mode: \"failover\", switchover: 60s, replication: \"sync\" }\nconst A1: Component = { label: \"a\", type: \"db\", in: Reg, fulfils: primary(Aux) }\nconst A2: Component = { label: \"a\", type: \"db\", in: Reg, fulfils: Aux }\nconst Side: Service = { label: \"s\", rpo: 5m, requires: [Aux] }\nmeetsRpo(Side, Other)\n",
    );
    assert_eq!(
        verdict_line(&verify(&text), "meetsRpo(Side, Other)"),
        "met  (loss 0s: Aux keeps its primary; objective 5m)"
    );
}

// ---- the recovery time --------------------------------------------------------------------

#[test]
fn a_corrupted_role_is_back_after_a_restore_from_a_usable_backup() {
    let text = model(
        "retention: 7d, maxRestore: 10m",
        &format!("{BAD}meetsRto(Shop, Bad)\n"),
    );
    assert_eq!(
        verdict_line(&verify(&text), "meetsRto(Shop, Bad)"),
        "met  (recovers at 10m by restore of Db from Snap via Db; objective 15m)"
    );
}

#[test]
fn detection_time_is_not_part_of_the_recovery_time() {
    let at = |detection: &str| {
        let extra = format!(
            "const Bad: Scenario = {{ label: \"bad\", maxDetection: {detection}, corrupts: [Db] }}\nmeetsRto(Shop, Bad)\n"
        );
        verdict_line(
            &verify(&model("retention: 7d, maxRestore: 10m", &extra)),
            "meetsRto(Shop, Bad)",
        )
    };
    assert_eq!(at("0s"), at("6h"));
}

#[test]
fn a_corrupted_role_with_no_usable_backup_never_comes_back() {
    let text = model(
        "retention: 29h, maxRestore: 10m",
        &format!("{BAD}meetsRto(Shop, Bad)\n"),
    );
    assert_eq!(
        verdict_line(&verify(&text), "meetsRto(Shop, Bad)"),
        "unmet  (recovers at never via Db; objective 15m)"
    );
}

#[test]
fn a_usable_backup_that_is_down_delays_the_restore_until_it_is_repaired() {
    let extra =
        "const Bad: Scenario = { label: \"bad\", maxDetection: 6h, corrupts: [Db], fails: [Snap] }\nmeetsRto(Shop, Bad)\n";
    let text = model("retention: 7d, maxRestore: 10m, maxRepair: 1h", extra);
    assert_eq!(
        verdict_line(&verify(&text), "meetsRto(Shop, Bad)"),
        "unmet  (recovers at 70m by repair of Snap via Db -> Db1 (restore of Db from Snap, 10m); objective 15m)"
    );
}

#[test]
fn a_usable_backup_without_max_restore_leaves_the_verdict_waiting() {
    let text = model("retention: 7d", &format!("{BAD}meetsRto(Shop, Bad)\n"));
    assert_eq!(
        verdict_line(&verify(&text), "meetsRto(Shop, Bad)"),
        "not decided (RepairUnbounded: Snap)"
    );
}

#[test]
fn a_backup_that_is_not_usable_does_not_make_the_verdict_wait() {
    // 12h is shorter than the 24h interval: the backup is never usable, so its missing
    // maxRestore decides nothing.
    let text = model("retention: 12h", &format!("{BAD}meetsRto(Shop, Bad)\n"));
    assert_eq!(
        verdict_line(&verify(&text), "meetsRto(Shop, Bad)"),
        "unmet  (recovers at never via Db; objective 15m)"
    );
}

// ---- survives and VacuousScenario ---------------------------------------------------------

#[test]
fn the_members_that_hold_the_data_of_a_corrupted_role_are_stopped_for_survives() {
    let text = model("retention: 7d", &format!("{BAD}survives(Shop, Bad)\n"));
    let out = verify(&text);
    assert_eq!(
        verdict_line(&out, "survives(Shop, Bad)"),
        "unmet  [down]",
        "{out}"
    );
}

#[test]
fn under_replication_none_the_standby_cannot_serve_the_corrupted_data() {
    let text = model(
        "retention: 7d, maxRestore: 10m",
        &format!("{BAD}survives(Shop, Bad)\nmeetsRto(Shop, Bad)\n"),
    )
    .edit(r#"replication: "sync""#, r#"replication: "none""#);
    let out = verify(&text);
    // Db2 holds no data to serve instead, so it stops with the primary, and both checks
    // agree that the role is down until the restore.
    assert_eq!(
        verdict_line(&out, "survives(Shop, Bad)"),
        "unmet  [down]",
        "{out}"
    );
    assert_eq!(
        verdict_line(&out, "meetsRto(Shop, Bad)"),
        "met  (recovers at 10m by restore of Db from Snap via Db; objective 15m)",
        "{out}"
    );
}

#[test]
fn a_scenario_that_only_corrupts_is_not_vacuous() {
    let out = verify(&model("retention: 7d", BAD));
    assert!(!out.contains("VacuousScenario"), "{out}");
}

#[test]
fn a_scenario_that_corrupts_a_role_no_service_depends_on_is_vacuous() {
    let extra = "const Idle: Scenario = { label: \"i\", maxDetection: 6h, corrupts: [Spare] }\nconst Spare: Role = { label: \"s\", needs: 1, mode: \"failover\", switchover: 60s, replication: \"sync\" }\nconst S1: Component = { label: \"s\", type: \"db\", in: Reg, fulfils: primary(Spare) }\nconst S2: Component = { label: \"s\", type: \"db\", in: Reg, fulfils: Spare }\n";
    let out = verify(&model("retention: 7d", extra));
    assert!(
        out.contains(
            "warning[VacuousScenario]: scenario `Idle` fails nothing any service depends on"
        ),
        "{out}"
    );
}

// ---- the table "Values checked by example", one test per row -----------------------------------------

const ROLLBACK_30H: &str =
    "unmet  (loss 30h: Database rolls back to Snap, backupInterval 24h + maxDetection 6h; objective 5m)";
const NO_BACKUP: &str =
    "unmet  (loss unbounded: Database corrupted and no backup outlives detection; objective 5m)";
const RESTORE_10M: &str =
    "met  (recovers at 10m by restore of Database from Snap via Database; objective 15m)";
const NEVER: &str = "unmet  (recovers at never via Database; objective 15m)";

/// The `meetsRpo`, `meetsRto` and `survives` lines of `scenario` in a sample.
fn row(file: &str, scenario: &str) -> [String; 3] {
    let run = infracle(&["verify", &sample(&format!("rpo/{file}.infra"))]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    // The samples bound an RDS node's repair at 5m under a 1h mean, which is the warning
    // `MaxRepairBelowMttr`; any other warning is a mistake in the sample.
    assert!(
        run.stdout
            .lines()
            .filter(|l| l.contains("warning["))
            .all(|l| l.contains("warning[MaxRepairBelowMttr]")),
        "{}",
        run.stdout
    );
    ["meetsRpo", "meetsRto", "survives"]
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
        "unmet  (loss 365m: Database rolls back to Pitr, backupInterval 5m + maxDetection 6h; objective 5m)",
        RESTORE_10M,
    );
}

#[test]
fn row_6_noticing_at_once_leaves_only_the_interval() {
    assert_row(
        "checkout-corruption-pitr",
        "BadMigrationInstant",
        "met  (loss 5m: Database rolls back to Pitr, backupInterval 5m + maxDetection 0s; objective 5m)",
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
        verdict_line(&run.stdout, "meetsRpo(Checkout, LoseDb1)"),
        "met  (loss 5s: Database fails over to Db2, replication async, maxLag 5s; objective 5m)"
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
