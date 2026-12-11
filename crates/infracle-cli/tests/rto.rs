//! `meetsRto`: the three verdicts, the clauses it needs, and what each line says.

mod common;
use common::*;

/// Two data-centre racks. `Db` fails over from `Db1` to `Db2` in 60s. `Web` runs on two VMs
/// that the operator repairs in at most 20m and 50m. A zone has no repair bound.
fn model(extra: &str) -> String {
    format!(
        r#"const Z1: Zone = {{ label: "z1" }}
const Z2: Zone = {{ label: "z2" }}
const Web1: Component = {{ label: "w1", type: "vm", maxRepair: 20m, in: Z1, fulfils: Web }}
const Web2: Component = {{ label: "w2", type: "vm", maxRepair: 50m, in: Z2, fulfils: Web }}
const Db1: Component = {{ label: "d1", type: "db", in: Z1, fulfils: primary(Db) }}
const Db2: Component = {{ label: "d2", type: "db", in: Z2, fulfils: Db }}
const Web: Role = {{ label: "web", needs: 2 }}
const Db: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s }}
const Shop: Service = {{ label: "shop", rto: 30m, requires: [Web, Db] }}
const Vms: Scenario = {{ label: "both vms", fails: [Web1, Web2] }}
const Zone1: Scenario = {{ label: "zone 1", fails: [Z1] }}
const Primary: Scenario = {{ label: "primary", fails: [Db1] }}
const Both: Scenario = {{ label: "both dbs", fails: [Db1, Db2] }}
{extra}"#
    )
}

fn verify(text: &str) -> (Run, String) {
    let (_dir, path) = fixture(text);
    let run = infracle(&["verify", &path]);
    let out = run.stdout.clone();
    (run, out)
}

fn rto_line<'a>(out: &'a str, head: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("meetsRto({head}): ")))
        .unwrap_or_else(|| panic!("no meetsRto({head}) in:\n{out}"))
}

#[test]
fn met_names_the_switchover_that_set_the_time() {
    let (_, out) = verify(&model("meetsRto(Shop, Primary)\n"));
    // Db2 is up, so the role is back one switchover after the primary failed. The primary has
    // no maxRepair, so 60s is the latest, not the exact time.
    assert_eq!(
        rto_line(&out, "Shop, Primary"),
        "met  (recovers within 60s by switchover of Db; objective 30m)"
    );
}

#[test]
fn unmet_names_the_repair_and_the_nodes_on_the_way() {
    // The 2-of-2 role waits for the slower VM: 50m, longer than the 30m objective.
    let (run, out) = verify(&model("meetsRto(Shop, Vms)\n"));
    let line = rto_line(&out, "Shop, Vms");
    assert_eq!(
        line,
        "unmet  (recovers at 50m by repair of Web2 via Web; objective 30m)"
    );
    assert!(out.contains("asserted at"), "{out}");
    assert_eq!(run.code, 1, "{out}");
}

#[test]
fn a_k_of_n_role_takes_the_kth_smallest_member() {
    let text = model("meetsRto(Shop, Vms)\n").edit(
        "const Web: Role = { label: \"web\", needs: 2 }",
        "const Web: Role = { label: \"web\", needs: 1 }",
    );
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Vms"),
        "met  (recovers at 20m by repair of Web1 via Web; objective 30m)"
    );
}

#[test]
fn an_event_without_max_repair_that_the_verdict_waits_on_is_named() {
    // Z1 hosts Web1 and Db1. Web needs both VMs, so it waits for Z1 and for nothing else.
    let (run, out) = verify(&model("meetsRto(Shop, Zone1)\n"));
    assert_eq!(
        rto_line(&out, "Shop, Zone1"),
        "not decided (RepairUnbounded: Z1)"
    );
    assert_eq!(run.code, 2, "{out}");
}

#[test]
fn not_decided_adds_the_mean_recovery_when_mttr_gives_one() {
    let text = model("meetsRto(Shop, Zone1)\n").edit(
        "const Z1: Zone = { label: \"z1\" }",
        "const Z1: Zone = { label: \"z1\", mttr: 3h }",
    );
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Zone1"),
        "not decided (RepairUnbounded: Z1; mean recovery 3h from mttr)"
    );
}

#[test]
fn repair_unbounded_lists_every_event_waited_on_by_name() {
    let text = model("meetsRto(Shop, Both)\n").edit(
        "const Db1: Component = { label: \"d1\", type: \"db\",",
        "const Db1: Component = { label: \"d1\", type: \"db\", mttr: 5m,",
    );
    let (_, out) = verify(&text);
    // Both databases are down, neither has maxRepair, and the role needs one of them.
    // Repairing either alone is enough, so the verdict waits on both, in name order. The mean
    // counts Db1 at its mttr and Db2 as never, which already brings the role back.
    assert_eq!(
        rto_line(&out, "Shop, Both"),
        "not decided (RepairUnbounded: Db1, Db2; mean recovery 5m from mttr)"
    );
}

#[test]
fn an_unbounded_event_the_service_does_not_wait_on_is_left_out() {
    // Db1 is unbounded too, but Db2 is up: the switchover covers it.
    let text =
        model("meetsRto(Shop, Vms)\n").edit("fails: [Web1, Web2]", "fails: [Web1, Web2, Db1]");
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Vms"),
        "unmet  (recovers at 50m by repair of Web2 via Web; objective 30m)"
    );
}

#[test]
fn an_unmet_time_is_a_lower_bound_when_an_unbounded_event_could_add_to_it() {
    // Web2 takes 50m even if Z1 is repaired at once, so the verdict is unmet; Z1 itself has
    // no bound, so 50m is only the earliest.
    let text =
        model("meetsRto(Shop, Vms)\n").edit("fails: [Web1, Web2]", "fails: [Web1, Web2, Z1]");
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Vms"),
        "unmet  (recovers no earlier than 50m by repair of Web2 via Web; objective 30m)"
    );
}

#[test]
fn a_service_without_rto_cannot_be_asserted() {
    let text = model("meetsRto(Shop, Primary)\n").edit("rto: 30m, ", "");
    let (_dir, path) = fixture(&text);
    for command in ["check", "verify"] {
        let run = infracle(&[command, &path]);
        assert!(
            run.stdout.contains("error[InvalidClause]")
                && run.stdout.contains("`meetsRto` needs service `Shop`"),
            "{command}: {}",
            run.stdout
        );
        assert_eq!(run.code, 1, "{command}");
        assert!(!run.stdout.contains("meetsRto(Shop"), "{}", run.stdout);
    }
}

#[test]
fn max_repair_belongs_to_domains_and_components_only() {
    let text = model("").edit(
        "const Web: Role = { label: \"web\", needs: 2 }",
        "const Web: Role = { label: \"web\", needs: 2, maxRepair: 1h }",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout.contains("error[UnknownClause]"),
        "{}",
        run.stdout
    );
    let text = model("").edit(
        "const Web: Role = { label: \"web\", needs: 2 }",
        "const Web: Role = { label: \"web\", needs: 2, rto: 1h }",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout.contains("error[UnknownClause]"),
        "{}",
        run.stdout
    );
}

#[test]
fn soft_dependencies_do_not_delay_recovery() {
    let text = model("meetsRto(Shop, Cached)\n")
        .edit("requires: [Web, Db]", "requires: [Web, Db, soft(Cache)]")
        .edit(
            "const Shop: Service",
            "const Cx: Component = { label: \"c\", type: \"cache\", in: Z1, fulfils: Cache }\nconst Cache: Role = { label: \"cache\", needs: 1 }\nconst Cached: Scenario = { label: \"cache\", fails: [Cx] }\nconst Shop: Service",
        );
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Cached"),
        "met  (recovers at 0s; objective 30m)"
    );
}

#[test]
fn the_basis_does_not_change_the_recovery_verdicts() {
    let path = format!("{}.infra", sample("checkout/checkout"));
    let rto_lines = |out: &str| {
        out.lines()
            .filter(|l| l.starts_with("meetsRto("))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let estimate = infracle(&["verify", &path]);
    let sla = infracle(&["verify", &path, "--basis", "sla"]);
    assert_eq!(rto_lines(&sla.stdout), rto_lines(&estimate.stdout));
    assert_eq!(rto_lines(&sla.stdout).len(), 3);
}

// ---- destroyed data waits for a restore (docs/rto.md) ----------------------------------

/// checkout-rpo with a repair bound on both databases and a scenario that destroys them.
/// Without `maxRestore` on `Snap`, the restore has no bound.
fn restore_model(snap_clause: &str, extra: &str) -> String {
    let text = sample_text("rpo/checkout-rpo.infra")
        .edit(
            "mtbf: 2000h, mttr: 1h, in: Az1",
            "mtbf: 2000h, mttr: 1h, maxRepair: 5m, in: Az1",
        )
        .edit(
            "mtbf: 2000h, mttr: 1h, in: Az2",
            "mtbf: 2000h, mttr: 1h, maxRepair: 5m, in: Az2",
        )
        .edit(
            "backupInterval: 24h",
            &format!("backupInterval: 24h{snap_clause}"),
        );
    assert_eq!(text.matches("maxRepair: 5m").count(), 2);
    format!(
        "{text}\nconst LoseDbs: Scenario = {{ label: \"both databases destroyed\", destroys: [Db1, Db2] }}\n{extra}"
    )
}

#[test]
fn a_restore_without_max_restore_is_not_decided_even_when_repair_is_bounded() {
    let (_, out) = verify(&restore_model("", "meetsRto(Checkout, LoseDbs)\n"));
    assert_eq!(
        rto_line(&out, "Checkout, LoseDbs"),
        "not decided (RepairUnbounded: Snap)"
    );
}

/// The restore onto a member starts once the member is up: 5m of repair, then 10m of restore
/// (audit D3).
#[test]
fn a_restore_within_the_objective_is_met_and_names_the_backup() {
    let text = restore_model(", maxRestore: 10m", "meetsRto(Checkout, LoseDbs)\n");
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Checkout, LoseDbs"),
        "met  (recovers at 15m by repair of Db1, then restore of Database from Snap via Database; objective 15m)"
    );
}

#[test]
fn a_restore_beyond_the_objective_is_unmet() {
    let text = restore_model(", maxRestore: 30m", "meetsRto(Checkout, LoseDbs)\n");
    let (run, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Checkout, LoseDbs"),
        "unmet  (recovers at 35m by repair of Db1, then restore of Database from Snap via Database; objective 15m)"
    );
    assert_eq!(run.code, 1);
}

#[test]
fn a_surviving_member_keeps_the_old_behaviour() {
    // The sample's LoseDb1 destroys Db1 only. Db2 keeps its data, so Db2 takes over.
    let (_, out) = verify(&restore_model("", "meetsRto(Checkout, LoseDb1)\n"));
    assert_eq!(
        rto_line(&out, "Checkout, LoseDb1"),
        "met  (recovers at 60s by switchover of Database; objective 15m)"
    );
}

#[test]
fn losing_every_backup_too_means_the_service_never_recovers() {
    let text = restore_model(
        ", maxRestore: 10m",
        "const LoseAll: Scenario = { label: \"dbs and snapshot destroyed\", destroys: [Db1, Db2, Snap] }\nmeetsRto(Checkout, LoseAll)\n",
    );
    let (_, out) = verify(&text);
    assert!(
        rto_line(&out, "Checkout, LoseAll").starts_with("unmet  (recovers at never"),
        "{out}"
    );
}

#[test]
fn a_stopped_but_intact_backup_delays_the_restore_by_its_own_repair() {
    // Snap stops for 8m (maxRepair on Snap), longer than the members' 5m, then the restore
    // takes 10m.
    let text = restore_model(
        ", maxRepair: 8m, maxRestore: 10m",
        "const LoseDbsStopSnap: Scenario = { label: \"dbs destroyed, snapshot store down\",\n  destroys: [Db1, Db2], fails: [Snap] }\nmeetsRto(Checkout, LoseDbsStopSnap)\n",
    );
    let (_, out) = verify(&text);
    let line = rto_line(&out, "Checkout, LoseDbsStopSnap");
    assert_eq!(
        line,
        "unmet  (recovers at 18m by repair of Snap via Database -> Db1 (restore of Database from Snap, 10m); objective 15m)"
    );
}

#[test]
fn a_backup_that_needs_the_role_it_restores_never_comes_back() {
    // Snap hard-requires Database, and Database waits for Snap: a deadlock, not a crash.
    let text = restore_model(
        ", maxRestore: 10m, requires: [Database]",
        "meetsRto(Checkout, LoseDbs)\n",
    );
    let (_, out) = verify(&text);
    assert!(
        rto_line(&out, "Checkout, LoseDbs").starts_with("unmet  (recovers at never"),
        "{out}"
    );
}

#[test]
fn a_restore_that_waits_on_a_member_of_its_role_gets_a_verdict() {
    // C2 is a member of R0 and a standby of R3. B0 backs up R3 but requires R0, and both
    // members of R0 are back at 1h. `verify` used to follow that chain forever.
    let text = r#"const Reg: Region = { label: "r" }
const Z: Zone = { label: "z", in: Reg }
const C2: Component = { label: "c", type: "vm", maxRepair: 20s, in: Z, fulfils: [R0, R3] }
const C3: Component = { label: "c", type: "vm", in: Z, fulfils: [primary(R3)] }
const C4: Component = { label: "c", type: "vm", maxRepair: 1h, in: Z, fulfils: [R0] }
const B0: Component = { label: "b", type: "s3", maxRestore: 0s, backupInterval: 3h, retention: 7h, requires: [R0], in: Z, backsUp: R3 }
const R0: Role = { label: "r", needs: 1 }
const R3: Role = { label: "r", needs: 1, mode: "failover", switchover: 1m, replication: "none" }
const S: Service = { label: "s", requires: [R0], rto: 2h }
const Corrupt: Scenario = { label: "c", maxDetection: 0s, corrupts: [R3], fails: [C2, C4] }
meetsRto(S, Corrupt)
"#;
    let (_dir, path) = fixture(text);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(["verify", &path])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("infracle runs");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while child.try_wait().expect("wait").is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().expect("kill");
            panic!("verify did not return within 10s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = String::from_utf8(child.wait_with_output().expect("output").stdout).unwrap();
    assert_eq!(
        rto_line(&out, "S, Corrupt"),
        "met  (recovers at 60m by repair of C4 via R0; objective 2h)"
    );
}

/// A member that came back empty has nothing to serve while another member kept its copy: the
/// role waits for that member, as `meetsRpo` does (audit D2).
#[test]
fn a_member_back_empty_does_not_serve_while_another_kept_the_data() {
    let text = r#"const Db1: Component = { label: "db1", type: "rdbms", maxRepair: 5m, scope: "global", fulfils: primary(Database) }
const Db2: Component = { label: "db2", type: "rdbms", maxRepair: 5m, scope: "global", fulfils: Database }
const Db3: Component = { label: "db3", type: "rdbms", maxRepair: 3h, scope: "global", fulfils: Database }
const Database: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, replication: "async", maxLag: 5s }
const Svc: Service = { label: "svc", rto: 15m, rpo: 5m, requires: [Database] }
const S: Scenario = { label: "s", destroys: [Db1, Db2], fails: [Db3] }
const P: Scenario = { label: "p", destroys: [Db1] }
meetsRto(Svc, S)
meetsRpo(Svc, S)
meetsRto(Svc, P)
"#;
    let (_, out) = verify(text);
    assert_eq!(
        rto_line(&out, "Svc, S"),
        "unmet  (recovers at 181m by repair of Db3 via Database (switchover 60s); objective 15m)"
    );
    assert!(
        out.contains("meetsRpo(Svc, S): met  (loss 5s: Database fails over to Db3"),
        "{out}"
    );
    // A standby that kept its copy is promoted while the destroyed primary comes back empty.
    assert_eq!(
        rto_line(&out, "Svc, P"),
        "met  (recovers at 60s by switchover of Database; objective 15m)"
    );
}

/// A member that waits for its zone takes the restore after the zone is back, and the path
/// goes on from the member to the zone (audit D3).
#[test]
fn a_restore_onto_a_member_waits_for_the_zone_it_is_in() {
    let text = r#"const Az1: Zone = { label: "a", maxRepair: 20m }
const Db1: Component = { label: "db1", type: "rdbms", maxRepair: 5m, in: Az1, fulfils: Database }
const Snap: Component = { label: "snap", type: "s3", scope: "global", backupInterval: 1h, maxRestore: 10m, backsUp: Database }
const Database: Role = { label: "db", needs: 1, replication: "none" }
const Svc: Service = { label: "svc", rto: 1h, requires: [Database] }
const LoseAz: Scenario = { label: "zone a destroyed", destroys: [Az1] }
meetsRto(Svc, LoseAz)
"#;
    let (_, out) = verify(text);
    assert_eq!(
        rto_line(&out, "Svc, LoseAz"),
        "met  (recovers at 30m by repair of Az1 via Database -> Db1 (restore of Database from Snap, 10m); objective 60m)"
    );
}

/// The restore onto a member is the earliest over every backup, each started once both are up:
/// the member is back at 1h; B1 is up at 0 and takes 30m, B2 is up at 50m and takes 10m. B1
/// alone is earlier (30m against 60m), but onto the member B2 is (1h10m against 1h30m).
#[test]
fn the_restore_onto_a_member_picks_the_backup_that_ends_first_after_it() {
    let text = r#"const Db1: Component = { label: "db1", type: "rdbms", maxRepair: 1h, scope: "global", fulfils: Database }
const B1: Component = { label: "b1", type: "s3", scope: "global", backupInterval: 1h, maxRestore: 30m, backsUp: Database }
const B2: Component = { label: "b2", type: "s3", scope: "global", maxRepair: 50m, backupInterval: 1h, maxRestore: 10m, backsUp: Database }
const Database: Role = { label: "db", needs: 1, replication: "none" }
const Svc: Service = { label: "svc", rto: 2h, requires: [Database] }
const S: Scenario = { label: "s", destroys: [Db1], fails: [B2] }
meetsRto(Svc, S)
"#;
    let (_, out) = verify(text);
    assert_eq!(
        rto_line(&out, "Svc, S"),
        "met  (recovers at 70m by repair of Db1, then restore of Database from B2 via Database; objective 2h)"
    );
}

/// A member of two roles that lost their data waits for both restores; the path names the one
/// that set the time, not only its duration (review of P32).
#[test]
fn the_path_names_the_restore_a_member_waited_for() {
    let text = r#"const Az1: Zone = { label: "a", maxRepair: 20m }
const Db1: Component = { label: "db1", type: "rdbms", maxRepair: 5m, in: Az1, fulfils: [Database, Cache] }
const Database: Role = { label: "db", needs: 1, replication: "none" }
const Cache: Role = { label: "cache", needs: 1, replication: "none" }
const Snap: Component = { label: "snap", type: "s3", scope: "global", backupInterval: 1h, maxRestore: 5m, backsUp: Database }
const Snap2: Component = { label: "snap2", type: "s3", scope: "global", backupInterval: 1h, maxRestore: 7m, backsUp: Cache }
const Svc: Service = { label: "svc", rto: 30m, requires: [Database] }
const ZoneDown: Scenario = { label: "db1 destroyed, zone a down", destroys: [Db1], fails: [Az1] }
meetsRto(Svc, ZoneDown)
"#;
    let (_, out) = verify(text);
    assert_eq!(
        rto_line(&out, "Svc, ZoneDown"),
        "met  (recovers at 27m by repair of Az1 via Database -> Db1 (restore of Cache from Snap2, 7m); objective 30m)"
    );
}

#[test]
fn a_standby_without_a_copy_is_not_promoted_while_the_primary_keeps_it() {
    // With `replication: "none"` only Db1 holds the data, so Db2 cannot take over: every
    // check waits for Db1's repair, as `meetsRpo` does (audit D1).
    let text = r#"const Z1: Zone = { label: "z1" }
const Z2: Zone = { label: "z2" }
const Db1: Component = { label: "d1", type: "db", maxRepair: 2h, in: Z1, fulfils: primary(Db) }
const Db2: Component = { label: "d2", type: "db", maxRepair: 5m, in: Z2, fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, replication: "none" }
const Shop: Service = { label: "shop", rto: 30m, rpo: 5m, requires: [Db] }
const Primary: Scenario = { label: "primary", fails: [Db1] }
meetsRto(Shop, Primary)
meetsRpo(Shop, Primary)
survives(Shop, Primary)
"#;
    let (_, out) = verify(text);
    assert_eq!(
        rto_line(&out, "Shop, Primary"),
        "unmet  (recovers at 2h by repair of Db1 via Db; objective 30m)"
    );
    assert!(
        out.contains("meetsRpo(Shop, Primary): met  (loss 0s: Db waits for the repair of its only copy; objective 5m)"),
        "{out}"
    );
    assert!(
        out.contains("survives(Shop, Primary): unmet  [down]"),
        "{out}"
    );
}

#[test]
fn a_standby_without_a_copy_is_promoted_after_a_restore() {
    // Once Db1's copy is lost every member waits for the restore. Db2 is up first, takes the
    // restore at 30m and is promoted `switchover` after it, before Db1 is back at 10h. So
    // `switchover` is still read on a `"none"` role.
    let text = r#"const Z1: Zone = { label: "z1" }
const Z2: Zone = { label: "z2" }
const Db1: Component = { label: "d1", type: "db", maxRepair: 10h, in: Z1, fulfils: primary(Db) }
const Db2: Component = { label: "d2", type: "db", maxRepair: 5m, in: Z2, fulfils: Db }
const Snap: Component = { label: "snap", type: "s3", backupInterval: 24h, maxRestore: 30m, backsUp: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 3h, replication: "none" }
const Shop: Service = { label: "shop", rto: 30m, rpo: 5m, requires: [Db] }
const Lost: Scenario = { label: "lost", destroys: [Db1] }
meetsRto(Shop, Lost)
"#;
    let (_, out) = verify(text);
    assert_eq!(
        rto_line(&out, "Shop, Lost"),
        "unmet  (recovers at 210m by restore of Db from Snap via Db (switchover 3h); objective 30m)"
    );
}

#[test]
fn a_contract_does_not_promote_a_standby_without_a_copy() {
    // Under `--basis sla` the contract covers the members but not what they require. With
    // `replication: "none"` only Db1's `requires` counts, since Db2 cannot take over (audit D1).
    let text = r#"const Z1: Zone = { label: "z1" }
const Z2: Zone = { label: "z2" }
const K1: Component = { label: "k1", type: "vm", estimate: 99.9, in: Z1, fulfils: Keys1 }
const K2: Component = { label: "k2", type: "vm", estimate: 99.9, in: Z2, fulfils: Keys2 }
const Keys1: Role = { label: "keys1", needs: 1 }
const Keys2: Role = { label: "keys2", needs: 1 }
const Db1: Component = { label: "d1", type: "db", maxRepair: 2h, in: Z1, fulfils: primary(Db), requires: [Keys1] }
const Db2: Component = { label: "d2", type: "db", maxRepair: 5m, in: Z2, fulfils: Db, requires: [Keys2] }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, replication: "none", sla: 99.95 }
const Shop: Service = { label: "shop", slo: 99.9, requires: [Db] }
const LoseK1: Scenario = { label: "k1", fails: [K1] }
survives(Shop, LoseK1)
"#;
    let (_dir, path) = fixture(text);
    for basis in ["estimate", "sla"] {
        let run = infracle(&["verify", "--basis", basis, &path]);
        assert!(
            run.stdout.contains("survives(Shop, LoseK1): unmet  [down]"),
            "{basis}: {}",
            run.stdout
        );
    }
}
