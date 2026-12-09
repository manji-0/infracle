//! Dependencies that hurt only after a grace (docs/delayed.md): `soft(X, g)` reads like
//! `soft(X)` when every outage of `X` ends within `g`, like `X` when none has a bound, and the
//! forms the design refuses are refused. The samples' `// expect:` headers pin the verdicts
//! (tests/samples.rs).

mod common;
use common::*;

const SAMPLE: &str = "delayed/compactor.infra";

/// `verify` on the sample with each `from` replaced by its `to`.
fn verify_edited(edits: &[(&str, &str)]) -> String {
    let text = edits
        .iter()
        .fold(sample_text(SAMPLE), |t, (from, to)| t.edit(from, to));
    let (_dir, path) = fixture(&text);
    infracle(&["verify", &path]).stdout
}

/// The lines of one service's block: availability, objectives, cut sets, importance.
fn service_block(out: &str, service: &str) -> String {
    out.split("\nservice ")
        .find(|b| b.starts_with(&format!("{service} ")))
        .unwrap_or_else(|| panic!("no service {service} in:\n{out}"))
        .lines()
        .take_while(|l| !l.starts_with("blast radius"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_grace_every_outage_ends_within_reads_like_soft() {
    // The compactor is back within 10m, before the queriers' 1h.
    let graced = verify_edited(&[]);
    let soft = verify_edited(&[("soft(Compaction, 1h)", "soft(Compaction)")]);
    let hard = verify_edited(&[("soft(Compaction, 1h)", "Compaction")]);
    assert_eq!(
        service_block(&graced, "Query"),
        service_block(&soft, "Query")
    );
    assert!(
        service_block(&hard, "Query").contains("    {Compactor}\n"),
        "the hard form makes the compactor a cut set:\n{hard}"
    );
    assert!(!graced.contains("{Compactor}"), "{graced}");
}

#[test]
fn a_grace_on_a_target_with_no_repair_bound_reads_like_hard() {
    // The bucket has no `maxRepair`: every outage counts as one past the 2h.
    let graced = verify_edited(&[]);
    let hard = verify_edited(&[("soft(Store, 2h)", "Store")]);
    assert_eq!(
        service_block(&graced, "Ingest"),
        service_block(&hard, "Ingest")
    );
    assert!(graced.contains("survives(Ingest, LoseBucket): unmet  [down]"));
}

#[test]
fn an_outage_that_ends_at_the_grace_does_not_stop() {
    // Down for exactly the grace is not longer than it.
    let bucket = "mtbf: 4380h, mttr: 20m, fulfils: Store";
    let at = verify_edited(&[(
        bucket,
        "mtbf: 4380h, mttr: 20m, maxRepair: 2h, fulfils: Store",
    )]);
    assert!(
        at.contains("survives(Ingest, LoseBucket): met  [degraded]"),
        "{at}"
    );
    let past = verify_edited(&[(
        bucket,
        "mtbf: 4380h, mttr: 20m, maxRepair: 121m, fulfils: Store",
    )]);
    assert!(
        past.contains("survives(Ingest, LoseBucket): unmet  [down]"),
        "{past}"
    );
    assert!(
        past.contains("meetsRto(Ingest, LoseBucket): unmet  (recovers at 121m by repair of Bucket"),
        "{past}"
    );
}

/// The diagnostics `check` prints for the sample with `from` replaced by `to`.
fn check_edited(from: &str, to: &str) -> String {
    let text = sample_text(SAMPLE).edit(from, to);
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    format!("{}{}", run.stdout, run.stderr)
}

#[test]
fn a_grace_must_be_one_duration_above_zero() {
    let refused = "error[InvalidClause]: `soft` takes a name and at most one duration greater than 0, as in `soft(Name, 1h)`";
    for bad in [
        "soft(Store, 0s)",
        "soft(Store, \"2h\")",
        "soft(Store, 2)",
        "soft(Store, 2h, 3h)",
    ] {
        let out = check_edited(
            "requires: soft(Store, 2h) }\nconst IngesterB",
            &format!("requires: {bad} }}\nconst IngesterB"),
        );
        assert!(out.contains(refused), "{bad}:\n{out}");
    }
}

#[test]
fn only_soft_takes_a_grace() {
    let out = check_edited(
        "fulfils: Compaction, requires: Store }",
        "fulfils: primary(Compaction, 1h), requires: Store }",
    );
    assert!(
        out.contains("error[InvalidClause]: `primary` takes one name, as in `primary(Name)`"),
        "{out}"
    );
}

/// A primary database behind a failover role with a 1m switchover, required by an app with
/// `GRACE`, and by the service through `SERVICE`.
const FAILOVER: &str = r#"const Z1: Zone = { label: "z1", mtbf: 8760h, mttr: 2h }
const Z2: Zone = { label: "z2", mtbf: 8760h, mttr: 2h }
const Db1: Component = { label: "db1", in: Z1, mtbf: 720h, mttr: 1h, fulfils: primary(Db) }
const Db2: Component = { label: "db2", in: Z2, mtbf: 720h, mttr: 1h, fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 1m, fencing: true }
const App: Component = { label: "app", scope: "global", mtbf: 8760h, mttr: 5m, fulfils: Apps, requires: GRACE }
const Apps: Role = { label: "apps", needs: 1 }
const S: Service = { label: "s", slo: 99.9, requires: SERVICE }
"#;

fn switchover_term(grace: &str, service: &str) -> String {
    let (_dir, path) = fixture(&FAILOVER.replace("GRACE", grace).replace("SERVICE", service));
    let out = infracle(&["avail", &path]).stdout;
    out.lines()
        .find_map(|l| l.trim_start().strip_prefix("switchover term:"))
        .unwrap_or_else(|| panic!("{out}"))
        .trim()
        .to_string()
}

#[test]
fn a_switchover_within_the_grace_never_reaches_the_dependant() {
    let hard = switchover_term("Db", "Apps");
    assert_ne!(hard, "0.00000%");
    assert_eq!(switchover_term("soft(Db, 1h)", "Apps"), "0.00000%");
    // Longer than the grace: each switchover counts whole, as a hard dependency's does.
    assert_eq!(switchover_term("soft(Db, 30s)", "Apps"), hard);
    // Required hard as well: counted once.
    assert_eq!(switchover_term("soft(Db, 1h)", "[Apps, Db]"), hard);
}

#[test]
fn data_behind_a_grace_counts_like_data_behind_a_hard_dependency() {
    // After the grace the target's data is the service's data (docs/delayed.md).
    let model = r#"const Z1: Zone = { label: "z1" }
const D1: Component = { label: "d1", in: Z1, maxRepair: 10m, fulfils: Data }
const Data: Role = { label: "data", needs: 1, replication: "none" }
const B: Component = { label: "backup", scope: "global", backupInterval: 1h, backsUp: Data }
const S: Service = { label: "s", rpo: 0s, requires: DEP }
const Kill: Scenario = { label: "k", destroys: D1 }
meetsRpo(S, Kill)
"#;
    let rpo = |dep: &str| {
        let (_dir, path) = fixture(&model.replace("DEP", dep));
        let out = infracle(&["verify", &path]).stdout;
        out.lines()
            .find(|l| l.starts_with("meetsRpo("))
            .unwrap_or_else(|| panic!("{out}"))
            .to_string()
    };
    assert!(rpo("Data").contains("unmet  (loss 60m"), "{}", rpo("Data"));
    assert_eq!(rpo("soft(Data, 1h)"), rpo("Data"));
    assert!(rpo("soft(Data)").contains("not decided (NoDataRole)"));
}

/// A contract covers a component's zone as well, which its `maxRepair` does not bound: under
/// `--basis sla` the grace must not hide the zone.
const SLA: &str = r#"const R: Region = { label: "r", mtbf: 87600h, mttr: 4h }
const Za: Zone = { label: "a", mtbf: 8760h, mttr: 2h, in: R }
const C: Component = { label: "c", type: "vm", mtbf: 720h, mttr: 5m, maxRepair: 10m, sla: 99.9, in: Za, fulfils: X }
const X: Role = { label: "x", needs: 1 }
const Q: Service = { label: "q", slo: 99.0, requires: soft(X, 1h) }
const LoseZa: Scenario = { label: "lose a", fails: Za }
survives(Q, LoseZa)
tolerates(Q, 1).over("zone")
"#;

#[test]
fn under_a_contract_a_grace_reads_like_hard() {
    let verify = |text: &str| {
        let (_dir, path) = fixture(text);
        let out = infracle(&["verify", "--basis", "sla", &path]).stdout;
        out.lines()
            .filter(|l| l.contains("availability (exact)") || l.starts_with("tolerates("))
            .map(String::from)
            .collect::<Vec<_>>()
    };
    let graced = verify(SLA);
    assert_eq!(graced, verify(&SLA.replace("soft(X, 1h)", "X")));
    assert!(
        graced
            .iter()
            .any(|l| l.contains("VacuousUnderSla: Za absorbed by C")),
        "{graced:?}"
    );
}

/// One failover role reached hard by `Front` and through a grace by `Reports`: its switchover
/// is longer than the grace, so it reaches the service both ways, once.
const TWO_WAYS: &str = r#"const R: Region = { label: "r", mtbf: 87600h, mttr: 4h }
const Za: Zone = { label: "a", mtbf: 8760h, mttr: 2h, in: R }
const Zb: Zone = { label: "b", mtbf: 8760h, mttr: 2h, in: R }
const Db1: Component = { label: "db1", type: "rdbms", mtbf: 2000h, mttr: 20m, maxRepair: 30m, in: Za, fulfils: primary(Db) }
const Db2: Component = { label: "db2", type: "rdbms", mtbf: 2000h, mttr: 20m, maxRepair: 30m, in: Zb, fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 2h, fencing: true, replication: "sync" }
const F1: Component = { label: "front", type: "vm", mtbf: 8760h, mttr: 10m, scope: "global", fulfils: Front, requires: [Db] }
const Front: Role = { label: "front", needs: 1 }
const Rp1: Component = { label: "reports", type: "vm", mtbf: 8760h, mttr: 10m, scope: "global", fulfils: Reports, requires: [REPORTS] }
const Reports: Role = { label: "reports", needs: 1 }
const Svc: Service = { label: "svc", slo: 99.9, requires: [Front, Reports] }
"#;

#[test]
fn a_role_reached_hard_and_through_a_grace_switches_over_once() {
    let avail = |reports: &str| {
        let (_dir, path) = fixture(&TWO_WAYS.replace("REPORTS", reports));
        let out = infracle(&["avail", &path]).stdout;
        out.lines()
            .filter(|l| l.contains("switchover term") || l.contains("outages:"))
            .map(String::from)
            .collect::<Vec<_>>()
    };
    let hard = avail("Db");
    assert!(!hard.is_empty());
    assert_eq!(avail("soft(Db, 1h)"), hard);
    assert_eq!(avail("soft(Db)"), hard);
}

#[test]
fn a_max_repair_below_the_mean_repair_is_a_warning() {
    // The audit's A1: an 8h mean repair bounded by 10m makes the index vanish behind a 1h
    // grace. The figures contradict each other, and `check` says so without failing.
    let text = r#"const Idx: Component = { label: "index", mtbf: 100h, mttr: 8h, maxRepair: 10m, scope: "global", fulfils: Index }
const Q1: Component = { label: "q1", mtbf: 10000h, mttr: 1h, scope: "global", fulfils: Query, requires: [soft(Index, 1h)] }
const Index: Role = { label: "index", needs: 1 }
const Query: Role = { label: "query", needs: 1 }
const S: Service = { label: "s", slo: 99.9, requires: [Query] }
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(
        run.stdout.contains(&format!(
            "{path}:1:64: warning[MaxRepairBelowMttr]: `maxRepair` 10m is below `mttr` 8h"
        )),
        "{}",
        run.stdout
    );
    let (_dir, path) = fixture(&text.edit("maxRepair: 10m", "maxRepair: 12h"));
    let run = infracle(&["check", &path]);
    assert!(!run.stdout.contains("MaxRepairBelowMttr"), "{}", run.stdout);
}
