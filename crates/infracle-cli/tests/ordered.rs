//! Failures at different times in one scenario (docs/ordered-failures.md, audit F3): `after(X, d)`
//! in `fails` and `destroys`, and `withoutStandby` on a sync failover role.
//! `prototype/ordered/oracle.py` checks the loss and the longest outage on random pairs; these
//! are the design's acceptance cases on the audit's `c1s.infra`.

mod common;
use common::*;

/// The audit's `c1s.infra`: a sync failover pair, the standby `Db2` back within 5m, a 60s
/// switchover, `rpo: 5m` and `rto: 15m`. `scenario` replaces its `Both` scenario's lists.
fn c1s(without: &str, scenario: &str) -> String {
    let role = if without.is_empty() {
        String::new()
    } else {
        format!(r#", withoutStandby: "{without}""#)
    };
    format!(
        r#"const Db1: Component = {{ label: "db1", mtbf: 2000h, mttr: 1h, maxRepair: 5m, scope: "global", fulfils: primary(Database) }}
const Db2: Component = {{ label: "db2", mtbf: 2000h, mttr: 1h, maxRepair: 5m, scope: "global", fulfils: Database }}
const Database: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s, replication: "sync"{role} }}
const Svc: Service = {{ label: "svc", slo: 99.9, rto: 15m, rpo: 5m, requires: [Database] }}
const Both: Scenario = {{ label: "both", {scenario} }}
meetsRpo(Svc, Both)
meetsRto(Svc, Both)
"#
    )
}

fn verify(text: &str) -> String {
    let (_dir, path) = fixture(text);
    infracle(&["verify", &path]).stdout
}

fn has(out: &str, line: &str) {
    assert!(out.contains(line), "missing {line:?} in\n{out}");
}

#[test]
fn without_after_a_scenario_reads_as_before() {
    for without in ["", "async"] {
        let out = verify(&c1s(without, "fails: [Db2], destroys: [Db1]"));
        has(&out, "meetsRpo(Svc, Both): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)");
        has(&out, "meetsRto(Svc, Both): met  (recovers at 6m by repair of Db2 via Database (switchover 60s); objective 15m)");
    }
}

#[test]
fn a_standby_still_down_when_the_primary_is_lost_missed_the_writes_since_it_stopped() {
    let out = verify(&c1s("", "fails: [Db2], destroys: [after(Db1, 4m)]"));
    has(&out, "meetsRpo(Svc, Both): met  (loss 4m: Database fails over to Db2, replication sync, down for 4m before the primary stopped; objective 5m)");
    // The outage starts when the primary is lost.
    has(&out, "meetsRto(Svc, Both): met  (down from 4m, recovers at 6m by repair of Db2 via Database (switchover 60s); objective 15m)");
}

#[test]
fn a_standby_back_before_the_primary_is_lost_caught_up() {
    let out = verify(&c1s("", "fails: [Db2], destroys: [after(Db1, 10m)]"));
    has(&out, "meetsRpo(Svc, Both): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)");
    has(&out, "meetsRto(Svc, Both): met  (down from 10m, recovers at 11m by repair of Db2 via Database (switchover 60s); objective 15m)");
}

#[test]
fn a_standby_with_no_repair_bound_misses_everything_since_it_stopped() {
    let text = c1s("", "fails: [Db2], destroys: [after(Db1, 10m)]").replace(
        "maxRepair: 5m, scope: \"global\", fulfils: Database",
        "scope: \"global\", fulfils: Database",
    );
    let out = verify(&text);
    has(&out, "meetsRpo(Svc, Both): unmet  (loss 10m: Database fails over to Db2, replication sync, down for 10m before the primary stopped; objective 5m)");
    has(
        &out,
        "meetsRto(Svc, Both): not decided (RepairUnbounded: Db2",
    );
}

#[test]
fn block_loses_nothing_and_waits_for_a_second_member() {
    // Writes wait while the standby is down, and again after the takeover until the old
    // primary is back to be the standby.
    let out = verify(&c1s("block", "fails: [Db2], destroys: [after(Db1, 4m)]"));
    has(&out, "meetsRpo(Svc, Both): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)");
    has(
        &out,
        "meetsRto(Svc, Both): met  (recovers at 9m by repair of Db1 via Database; objective 15m)",
    );
    // Two outages of 5m, 0 to 5m and 10m to 15m: the first is reported.
    let out = verify(&c1s("block", "fails: [Db2], destroys: [after(Db1, 10m)]"));
    has(
        &out,
        "meetsRto(Svc, Both): met  (recovers at 5m by repair of Db2 via Database; objective 15m)",
    );
    let out = verify(&c1s("block", "fails: [Db2], destroys: [Db1]"));
    has(&out, "meetsRto(Svc, Both): met  (recovers at 6m by repair of Db2 via Database (switchover 60s); objective 15m)");
}

#[test]
fn block_needs_two_members_up_for_availability() {
    let avail = |without: &str| {
        let (_dir, path) = fixture(&c1s(without, "fails: [Db2]"));
        let out = infracle(&["avail", &path]).stdout;
        out.lines()
            .find(|l| l.contains("availability (exact)"))
            .unwrap()
            .to_string()
    };
    // One member up: 1 - (1/2001)^2.
    assert!(avail("async").ends_with("99.99998%"), "{}", avail("async"));
    // Both members up: (1 - 1/2001)^2.
    assert!(avail("block").ends_with("99.90007%"), "{}", avail("block"));
}

#[test]
fn an_event_happens_at_one_time() {
    let check = |text: &str| {
        let (_dir, path) = fixture(text);
        infracle(&["check", &path]).stdout
    };
    let out = check(&c1s("", "fails: [Db1], destroys: [after(Db1, 4m)]"));
    has(
        &out,
        "error[InvalidClause]: `Db1` happens once in a scenario",
    );
    let out = check(&c1s("", "fails: [after(Db1)]"));
    has(
        &out,
        "error[InvalidClause]: `after` takes a name and a duration, as in `after(Name, 4m)`",
    );
}

#[test]
fn without_standby_applies_to_a_sync_failover_role_only() {
    let text = c1s("block", "fails: [Db2]").replace(
        r#"replication: "sync""#,
        r#"replication: "async", maxLag: 1m"#,
    );
    let (_dir, path) = fixture(&text);
    let out = infracle(&["check", &path]).stdout;
    has(&out, "error[InvalidClause]: `withoutStandby` applies to a role with `mode: \"failover\"` and `replication: \"sync\"`, not to role `Database`");
}

#[test]
fn a_ring_warns_that_it_reads_no_order() {
    let text = r#"const A: Component = { label: "a", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Ring }
const B: Component = { label: "b", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Ring }
const C: Component = { label: "c", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Ring }
const Ring: Role = { label: "ring", replicas: 3, needs: 2, replication: "sync" }
const S: Service = { label: "s", rpo: 1m, requires: [Ring] }
const X: Scenario = { label: "x", fails: [A, after(B, 4m)] }
meetsRpo(S, X)
"#;
    let (_dir, path) = fixture(text);
    let out = infracle(&["check", &path]).stdout;
    has(&out, "warning[OrderNotRead]: scenario `X` times its events with `after`, but `Ring` read every event as happening at the start");
}
