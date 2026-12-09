//! `meetsRpo` (docs/rpo.md): each row of the table of checked values, the clauses it needs,
//! and `destroys` standing for `fails` everywhere else.

mod common;
use common::*;

fn rpo_line(out: &str, head: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("meetsRpo({head}): ")))
        .unwrap_or_else(|| panic!("no meetsRpo({head}) in:\n{out}"))
        .to_string()
}

fn verify_sample(name: &str) -> String {
    let run = infracle(&["verify", &sample(name)]);
    assert!(run.code <= 1, "{}", run.stdout);
    run.stdout
}

// ---- the table "Values checked by example", one test per row ----------------------------------------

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
        "met  (loss 5s: Database fails over to Db2, replication async, maxLag 5s; objective 5m)"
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
        "unmet  (loss 24h: Database restores from Snap, backupInterval 24h; objective 5m)"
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
        "unmet  (loss 24h: Database restores from Snap, backupInterval 24h; objective 5m)"
    );
}

#[test]
fn an_unmet_loss_exits_1_and_names_the_assertion() {
    let run = infracle(&["verify", &sample("rpo/checkout-rpo.infra")]);
    assert_eq!(run.code, 1);
    assert!(run.stdout.contains("  asserted at "), "{}", run.stdout);
}

// ---- a model of its own for the remaining cases -------------------------------------------

/// `Db1` is the primary of `Db`, `Db2` its standby, in two zones of one region. `role_fields` is
/// the rest of the fields of `Db`.
fn model(role_fields: &str, extra: &str) -> String {
    // `backsUp` is an error on a role without `replication`.
    let backup = if role_fields.contains("replication") {
        ", backsUp: Db"
    } else {
        ""
    };
    format!(
        r#"const Reg: Region = {{ label: "r" }}
const Z1: Zone = {{ label: "z1", in: Reg }}
const Z2: Zone = {{ label: "z2", in: Reg }}
const Db1: Component = {{ label: "d1", type: "db", in: Z1, fulfils: primary(Db) }}
const Db2: Component = {{ label: "d2", type: "db", in: Z2, fulfils: Db }}
const Snap: Component = {{ label: "s", type: "s3", backupInterval: 1h, in: Reg{backup} }}
const Db: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s, {role_fields} }}
const Shop: Service = {{ label: "shop", rpo: 5m, requires: [Db] }}
const Zone1: Scenario = {{ label: "zone 1", destroys: [Z1] }}
const Zone1Down: Scenario = {{ label: "zone 1 stops", fails: [Z1] }}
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
    let out = verify(&model(
        r#"replication: "sync""#,
        "meetsRpo(Shop, Zone1Down)\n",
    ));
    assert_eq!(
        rpo_line(&out, "Shop, Zone1Down"),
        "met  (loss 0s: Db fails over to Db2, replication sync; objective 5m)"
    );
}

#[test]
fn a_lone_surviving_primary_waits_for_its_repair_without_loss() {
    let text = model(r#"replication: "async", maxLag: 20m"#, "").edit(
        "const Zone1: Scenario = { label: \"zone 1\", destroys: [Z1] }\n",
        "const Zone1: Scenario = { label: \"zone 1\", destroys: [Z2], fails: [Z1] }\n",
    );
    // Db2 is destroyed, Db1 is down but keeps its data: nothing to promote, nothing lost.
    let out = verify(&format!("{text}meetsRpo(Shop, Zone1)\n"));
    assert_eq!(
        rpo_line(&out, "Shop, Zone1"),
        "met  (loss 0s: Db waits for the repair of its only copy; objective 5m)"
    );
}

#[test]
fn an_async_loss_above_the_objective_is_unmet() {
    let out = verify(&model(
        r#"replication: "async", maxLag: 20m"#,
        "meetsRpo(Shop, Zone1)\n",
    ));
    assert_eq!(
        rpo_line(&out, "Shop, Zone1"),
        "unmet  (loss 20m: Db fails over to Db2, replication async, maxLag 20m; objective 5m)"
    );
}

#[test]
fn a_service_without_a_data_role_is_not_decided() {
    let out = verify(&model("", "meetsRpo(Shop, Zone1)\n"));
    assert_eq!(rpo_line(&out, "Shop, Zone1"), "not decided (NoDataRole)");
}

#[test]
fn a_soft_dependency_is_outside_the_promise() {
    let text = model(r#"replication: "sync""#, "meetsRpo(Shop, Zone1)\n")
        .edit("rpo: 5m, requires: [Db]", "rpo: 5m, requires: [soft(Db)]");
    let out = verify(&text);
    assert!(
        rpo_line(&out, "Shop, Zone1") == "not decided (NoDataRole)",
        "{out}"
    );
}

// ---- the errors ---------------------------------------------------------------------------

/// `async` with no `maxLag` checks: a failover to the standby loses an amount nobody declared,
/// so that `meetsRpo` alone is not decided (docs/rpo.md).
#[test]
fn async_without_max_lag_checks_and_a_failover_to_it_is_not_decided() {
    let text = model(r#"replication: "async""#, "meetsRpo(Shop, Zone1)\n");
    let (_dir, path) = fixture(&text);
    assert_eq!(infracle(&["check", &path]).code, 0);
    assert_eq!(
        rpo_line(&verify(&text), "Shop, Zone1"),
        "not decided (MaxLagMissing: Db fails over to Db2, replication async with no maxLag)"
    );
}

#[test]
fn async_without_max_lag_is_decided_where_no_failover_reads_it() {
    // Zone 2 holds the standby: the primary stays up and nothing is lost.
    let text = model(
        r#"replication: "async""#,
        "const Zone2: Scenario = { label: \"zone 2\", destroys: [Z2] }\nmeetsRpo(Shop, Zone2)\n",
    );
    assert_eq!(
        rpo_line(&verify(&text), "Shop, Zone2"),
        "met  (loss 0s: Db keeps its primary; objective 5m)"
    );
}

#[test]
fn a_known_loss_over_the_objective_is_unmet_whatever_the_unknown_lag() {
    // Zone 1 loses both primaries: `Orders` fails over with no `maxLag`, `Db` with 20 minutes,
    // and the known loss alone is over the objective.
    let text = model(r#"replication: "async", maxLag: 20m"#, "").edit(
        "const Shop: Service = { label: \"shop\", rpo: 5m, requires: [Db] }",
        "const Orders: Role = { label: \"orders\", needs: 1, mode: \"failover\", switchover: 60s, \
         replication: \"async\" }
const Ord1: Component = { label: \"o1\", type: \"db\", in: Z1, fulfils: primary(Orders) }
const Ord2: Component = { label: \"o2\", type: \"db\", in: Z2, fulfils: Orders }
const Shop: Service = { label: \"shop\", rpo: 5m, requires: [Db, Orders] }",
    );
    assert_eq!(
        rpo_line(
            &verify(&format!("{text}meetsRpo(Shop, Zone1)\n")),
            "Shop, Zone1"
        ),
        "unmet  (loss 20m: Db fails over to Db2, replication async, maxLag 20m; objective 5m)"
    );
}

#[test]
fn backs_up_without_a_backup_interval_is_an_error() {
    let text = model(r#"replication: "sync""#, "").edit("backupInterval: 1h, ", "");
    let out = error_of(&text);
    assert!(out.contains("error[BackupIntervalMissing]"), "{out}");
}

#[test]
fn backs_up_a_role_without_replication_is_an_invalid_clause() {
    let text = model(r#"replication: "sync""#, "").edit(", replication: \"sync\"", "");
    let out = error_of(&text);
    assert!(
        out.contains("error[InvalidClause]")
            && out.contains("`backsUp` needs role `Db` to have a `replication` field"),
        "{out}"
    );
}

#[test]
fn max_lag_on_a_role_whose_replication_is_not_async_is_an_unused_warning() {
    // A warning, so that an intent written for a replicated store still resolves once the
    // generated store has lost its replicas (docs/terraform.md, T5).
    for clause in [r#"replication: "sync", "#, r#"replication: "none", "#, ""] {
        let text = model(&format!("{clause}maxLag: 5s"), "");
        let (_dir, path) = fixture(&text);
        let run = infracle(&["check", &path]);
        assert_eq!(run.code, 0, "{clause}: {}", run.stdout);
        assert!(
            run.stdout.contains("warning[UnusedMaxLag]")
                && run.stdout.contains("`maxLag` has no effect: role `Db`"),
            "{clause}: {}",
            run.stdout
        );
    }
    let ok = model(r#"replication: "async", maxLag: 5s"#, "");
    let (_dir, path) = fixture(&ok);
    assert_eq!(infracle(&["check", &path]).code, 0);
}

#[test]
fn replication_needs_a_failover_role_or_a_single_member() {
    let text = model("", "").edit(
        r#"mode: "failover", switchover: 60s,"#,
        r#"replication: "sync","#,
    );
    let out = error_of(&text);
    assert!(
        out.contains("error[InvalidClause]") && out.contains("mode failover or a single member"),
        "{out}"
    );
}

#[test]
fn a_single_member_role_takes_only_replication_none() {
    let single = |replication: &str| {
        format!(
            r#"const Z: Zone = {{ label: "z" }}
const A: Component = {{ label: "a", type: "db", in: Z, fulfils: R }}
const R: Role = {{ label: "r", needs: 1, replication: "{replication}" }}
const S: Service = {{ label: "s", rpo: 5m, requires: [R] }}
"#
        )
    };
    let out = error_of(&single("sync"));
    assert!(
        out.contains("error[InvalidClause]") && out.contains("only `replication none` fits"),
        "{out}"
    );
    let (_dir, path) = fixture(&single("none"));
    assert_eq!(infracle(&["check", &path]).code, 0);
}

#[test]
fn meets_rpo_needs_an_rpo_on_the_service() {
    let text = model(r#"replication: "sync""#, "meetsRpo(Shop, Zone1)\n").edit("rpo: 5m, ", "");
    let (_dir, path) = fixture(&text);
    for command in ["check", "verify"] {
        let run = infracle(&[command, &path]);
        assert!(
            run.stdout.contains("error[InvalidClause]")
                && run.stdout.contains("`meetsRpo` needs service `Shop`"),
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
            l.starts_with("survives(") || l.starts_with("meetsRto(") || l.starts_with("meetsRpo(")
        })
        .filter(|l| l.contains(scenario))
        .map(|l| l.replace(scenario, other))
        .collect()
}

#[test]
fn a_destroyed_event_is_down_for_survives_and_meets_rto() {
    let text = model(
        "",
        "const Web: Service = { label: \"w\", rto: 1h, requires: [Db] }\nsurvives(Web, Zone1)\nsurvives(Web, Zone1Down)\nmeetsRto(Web, Zone1)\nmeetsRto(Web, Zone1Down)\n",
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
    let text = model(
        "",
        "const Far: Component = { label: \"f\", type: \"vm\", in: Z1 }\nconst Idle: Scenario = { label: \"idle\", destroys: [Far] }\n",
    );
    assert!(verify(&text).contains("warning[VacuousScenario]"));
}

#[test]
fn naming_an_event_with_both_fails_and_destroys_counts_it_once() {
    let text = model("", "survives(Shop, Both)\n").edit(
        "const Zone1: Scenario",
        "const Both: Scenario = { label: \"both\", fails: [Z1], destroys: [Z1] }\nconst Zone1: Scenario",
    );
    let out = verify(&text);
    assert!(out.contains("survives(Shop, Both)"), "{out}");
}

#[test]
fn backup_clauses_on_a_component_that_backs_up_nothing_are_a_warning() {
    let text = format!(
        "{}const Spare: Component = {{ label: \"x\", type: \"s3\", backupInterval: 1h, maxRestore: 10m, in: Reg }}\n",
        model(r#"replication: "sync""#, "")
    );
    let (_dir, path) = fixture(&text);
    let out = infracle(&["check", &path]).stdout;
    for clause in ["backupInterval", "maxRestore"] {
        assert!(
            out.contains(&format!(
                "warning[UnusedBackupClause]: component `Spare` has `{clause}` but backs up no role"
            )),
            "{out}"
        );
    }
    assert!(!out.contains("component `Snap` has"), "{out}");
}
