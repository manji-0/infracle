//! `meets_rpo` (docs/rpo.md): each row of the table of checked values, the clauses it needs,
//! and `destroys` standing for `fails` everywhere else.

mod common;
use common::*;

fn rpo_line(out: &str, head: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("meets_rpo({head}): ")))
        .unwrap_or_else(|| panic!("no meets_rpo({head}) in:\n{out}"))
        .to_string()
}

fn verify_sample(name: &str) -> String {
    let run = infracle(&["verify", &sample(name)]);
    assert!(run.code <= 1, "{}", run.stdout);
    run.stdout
}

// ---- the table "例で確かめる値", one test per row ----------------------------------------

#[test]
fn row_1_a_stopped_primary_with_a_sync_standby_loses_nothing() {
    let out = verify_sample("rpo/checkout-rpo.infra");
    assert_eq!(
        rpo_line(&out, "Checkout, LoseAz1"),
        "met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)"
    );
}

#[test]
fn row_2_an_async_standby_loses_max_lag() {
    let out = verify_sample("rpo/checkout-rpo-async.infra");
    assert_eq!(
        rpo_line(&out, "Checkout, LoseAz1"),
        "met  (loss 5s: Database fails over to Db2, replication async, max_lag 5s; objective 5m)"
    );
}

#[test]
fn row_3_a_destroyed_primary_with_a_live_standby_loses_nothing() {
    let out = verify_sample("rpo/checkout-rpo.infra");
    assert_eq!(
        rpo_line(&out, "Checkout, LoseDb1"),
        "met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)"
    );
}

#[test]
fn row_4_both_members_lost_restores_from_the_backup() {
    let out = verify_sample("rpo/checkout-rpo.infra");
    assert_eq!(
        rpo_line(&out, "Checkout, LoseBothAzs"),
        "unmet  (loss 24h: Database restores from Snap, backup_interval 24h; objective 5m)"
    );
}

#[test]
fn row_5_losing_the_members_and_the_backup_is_unbounded() {
    let out = verify_sample("rpo/checkout-rpo.infra");
    assert_eq!(
        rpo_line(&out, "Checkout, LoseTokyo"),
        "unmet  (loss unbounded: Database lost Db1, Db2 and its backups Snap)"
    );
}

#[test]
fn row_6_a_backup_in_another_region_survives_the_region() {
    let out = verify_sample("rpo/checkout-rpo-osaka.infra");
    assert_eq!(
        rpo_line(&out, "Checkout, LoseTokyo"),
        "unmet  (loss 24h: Database restores from Snap, backup_interval 24h; objective 5m)"
    );
}

#[test]
fn an_unmet_loss_exits_1_and_names_the_assertion() {
    let run = infracle(&["verify", &sample("rpo/checkout-rpo.infra")]);
    assert_eq!(run.code, 1);
    assert!(run.stdout.contains("  asserted at "), "{}", run.stdout);
}

// ---- a model of its own for the remaining cases -------------------------------------------

/// `Db1` is the primary of `Db`, `Db2` its standby, in two zones of one region.
fn model(role_clause: &str, extra: &str) -> String {
    // `backs_up` is an error on a role without `replication`.
    let backup = if role_clause.contains("replication") {
        "backs_up(Snap, Db)\n"
    } else {
        ""
    };
    format!(
        r#"domain Reg "r" level region
domain Z1 "z1" level zone
domain Z2 "z2" level zone
within(Z1, Reg)
within(Z2, Reg)
component Db1 "d1" type db
component Db2 "d2" type db
component Snap "s" type s3 backup_interval "1h"
placed(Db1, Z1)
placed(Db2, Z2)
placed(Snap, Reg)
role Db "db" needs 1 mode failover switchover "60s" {role_clause}
fulfils(Db1, Db).primary()
fulfils(Db2, Db)
{backup}service Shop "shop" rpo "5m"
requires(Shop, Db)
scenario Zone1 "zone 1"
destroys(Zone1, Z1)
scenario Zone1Down "zone 1 stops"
fails(Zone1Down, Z1)
{extra}"#
    )
}

fn verify(text: &str) -> String {
    let (_dir, path) = fixture(text);
    infracle(&["verify", &path]).stdout
}

fn error_of(text: &str) -> String {
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    run.stdout
}

#[test]
fn a_standby_that_is_down_but_not_destroyed_still_counts() {
    // Zone 1 stops and its data stays; Db2 takes over with nothing lost.
    let out = verify(&model("replication sync", "meets_rpo(Shop, Zone1Down)\n"));
    assert_eq!(
        rpo_line(&out, "Shop, Zone1Down"),
        "met  (loss 0s: Db fails over to Db2, replication sync; objective 5m)"
    );
}

#[test]
fn a_lone_surviving_primary_waits_for_its_repair_without_loss() {
    let text = model("replication async max_lag \"20m\"", "").replace(
        "scenario Zone1 \"zone 1\"\ndestroys(Zone1, Z1)\n",
        "scenario Zone1 \"zone 1\"\ndestroys(Zone1, Z2)\nfails(Zone1, Z1)\n",
    );
    // Db2 is destroyed, Db1 is down but keeps its data: nothing to promote, nothing lost.
    let out = verify(&format!("{text}meets_rpo(Shop, Zone1)\n"));
    assert_eq!(
        rpo_line(&out, "Shop, Zone1"),
        "met  (loss 0s: Db waits for the repair of its only copy; objective 5m)"
    );
}

#[test]
fn an_async_loss_above_the_objective_is_unmet() {
    let out = verify(&model(
        "replication async max_lag \"20m\"",
        "meets_rpo(Shop, Zone1)\n",
    ));
    assert_eq!(
        rpo_line(&out, "Shop, Zone1"),
        "unmet  (loss 20m: Db fails over to Db2, replication async, max_lag 20m; objective 5m)"
    );
}

#[test]
fn a_service_without_a_data_role_is_not_decided() {
    let out = verify(&model("", "meets_rpo(Shop, Zone1)\n"));
    assert_eq!(rpo_line(&out, "Shop, Zone1"), "not decided (NoDataRole)");
}

#[test]
fn a_soft_dependency_is_outside_the_promise() {
    let text = model("replication sync", "meets_rpo(Shop, Zone1)\n")
        .replace("requires(Shop, Db)", "requires(Shop, Db).soft()");
    let out = verify(&text);
    assert!(
        rpo_line(&out, "Shop, Zone1") == "not decided (NoDataRole)",
        "{out}"
    );
}

// ---- the errors ---------------------------------------------------------------------------

#[test]
fn async_without_max_lag_is_an_error() {
    let out = error_of(&model("replication async", ""));
    assert!(out.contains("error[MaxLagMissing]"), "{out}");
}

#[test]
fn backs_up_without_a_backup_interval_is_an_error() {
    let text = model("replication sync", "").replace(" backup_interval \"1h\"", "");
    let out = error_of(&text);
    assert!(out.contains("error[BackupIntervalMissing]"), "{out}");
}

#[test]
fn backs_up_a_role_without_replication_is_an_invalid_clause() {
    let text = model("replication sync", "").replace(" replication sync", "");
    let text = format!("{text}backs_up(Snap, Db)\n");
    let out = error_of(&text);
    assert!(
        out.contains("error[InvalidClause]")
            && out.contains("`backs_up` needs role `Db` to have a `replication` clause"),
        "{out}"
    );
}

#[test]
fn max_lag_on_a_role_whose_replication_is_not_async_is_an_invalid_clause() {
    for clause in ["replication sync", "replication none", ""] {
        let text = model(&format!("{clause} max_lag \"5s\""), "");
        let out = error_of(&text);
        assert!(
            out.contains("error[InvalidClause]")
                && out.contains("`max_lag` applies to a role with `replication async`"),
            "{clause}: {out}"
        );
    }
    let ok = model("replication async max_lag \"5s\"", "");
    let (_dir, path) = fixture(&ok);
    assert_eq!(infracle(&["check", &path]).code, 0);
}

#[test]
fn replication_needs_a_failover_role_or_a_single_member() {
    let text = model("", "")
        .replace(
            " mode failover switchover \"60s\" ",
            " needs 1 replication sync ",
        )
        .replace("needs 1 needs 1", "needs 1");
    let out = error_of(&text);
    assert!(
        out.contains("error[InvalidClause]") && out.contains("mode failover or a single member"),
        "{out}"
    );
}

#[test]
fn a_single_member_role_takes_only_replication_none() {
    let single =
        "domain Z \"z\"\ncomponent A \"a\" type db\nplaced(A, Z)\nrole R \"r\" needs 1 replication";
    let rest = "\nfulfils(A, R)\nservice S \"s\" rpo \"5m\"\nrequires(S, R)\n";
    let out = error_of(&format!("{single} sync{rest}"));
    assert!(
        out.contains("error[InvalidClause]") && out.contains("only `replication none` fits"),
        "{out}"
    );
    let (_dir, path) = fixture(&format!("{single} none{rest}"));
    assert_eq!(infracle(&["check", &path]).code, 0);
}

#[test]
fn meets_rpo_needs_an_rpo_on_the_service() {
    let text = model("replication sync", "meets_rpo(Shop, Zone1)\n").replace(" rpo \"5m\"", "");
    let (_dir, path) = fixture(&text);
    for command in ["check", "verify"] {
        let run = infracle(&[command, &path]);
        assert!(
            run.stdout.contains("error[InvalidClause]")
                && run.stdout.contains("`meets_rpo` needs service `Shop`"),
            "{command}: {}",
            run.stdout
        );
        assert_eq!(run.code, 1, "{command}");
    }
}

// ---- destroys implies fails ---------------------------------------------------------------

/// The lines of every verdict a scenario takes part in, with the scenario name removed.
fn lines_of(out: &str, scenario: &str, other: &str) -> Vec<String> {
    out.lines()
        .filter(|l| {
            l.starts_with("survives(") || l.starts_with("meets_rto(") || l.starts_with("meets_rpo(")
        })
        .filter(|l| l.contains(scenario))
        .map(|l| l.replace(scenario, other))
        .collect()
}

#[test]
fn a_destroyed_event_is_down_for_survives_and_meets_rto() {
    let text = model(
        "",
        "service Web \"w\" rto \"1h\"\nrequires(Web, Db)\nsurvives(Web, Zone1)\nsurvives(Web, Zone1Down)\nmeets_rto(Web, Zone1)\nmeets_rto(Web, Zone1Down)\n",
    );
    let out = verify(&text);
    let destroyed = lines_of(&out, "Zone1)", "X)");
    let stopped = lines_of(&out, "Zone1Down)", "X)");
    assert_eq!(destroyed.len(), 2, "{out}");
    assert_eq!(destroyed, stopped);
}

#[test]
fn a_scenario_that_only_destroys_is_not_vacuous() {
    let out = verify(&model("", ""));
    assert!(!out.contains("VacuousScenario"), "{out}");
    let text = model("", "component Far \"f\" type vm\nplaced(Far, Z1)\nscenario Idle \"idle\"\ndestroys(Idle, Far)\n");
    assert!(verify(&text).contains("warning[VacuousScenario]"));
}

#[test]
fn naming_an_event_with_both_fails_and_destroys_counts_it_once() {
    let text = model("", "survives(Shop, Both)\n").replace(
        "scenario Zone1 ",
        "scenario Both \"both\"\nfails(Both, Z1)\ndestroys(Both, Z1)\nscenario Zone1 ",
    );
    let out = verify(&text);
    assert!(out.contains("survives(Shop, Both)"), "{out}");
}

#[test]
fn backup_clauses_on_a_component_that_backs_up_nothing_are_a_warning() {
    let text = format!(
        "{}component Spare \"x\" type s3 backup_interval \"1h\" max_restore \"10m\"\nplaced(Spare, Reg)\n",
        model("replication sync", "")
    );
    let (_dir, path) = fixture(&text);
    let out = infracle(&["check", &path]).stdout;
    for clause in ["backup_interval", "max_restore"] {
        assert!(
            out.contains(&format!(
                "warning[UnusedBackupClause]: component `Spare` has `{clause}` but backs up no role"
            )),
            "{out}"
        );
    }
    assert!(!out.contains("component `Snap` has"), "{out}");
}
