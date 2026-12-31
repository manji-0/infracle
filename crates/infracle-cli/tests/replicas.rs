//! Rings that keep each piece of data on several members (docs/replicas.md): `replicas` and
//! `spreadOver` give what the long hand-written form gave, and the forms the design refuses
//! are refused. The sample's `// expect:` header pins the verdicts (tests/samples.rs).

mod common;
use common::*;

/// The parts only `ring-hand.infra` has.
const HAND_PARTS: [&str; 6] = [
    "CopyA", "CopyB", "CopyC", "IngZoneA", "IngZoneB", "IngZoneC",
];

/// `verify` output with what only the hand-written form can have taken out: lines that name
/// its invented parts (cut sets, importance, blast radius), the event lists and cut set
/// counts those parts lengthen, the outage line they leave without a rate, and the path a
/// recovery explanation takes through them.
fn comparable(out: &str) -> Vec<String> {
    out.lines()
        .filter(|l| !HAND_PARTS.iter().any(|p| l.contains(p)) || l.starts_with("meetsRto("))
        .filter(|l| {
            let l = l.trim_start();
            !(l.starts_with("basic events:")
                || l.starts_with("outages:")
                || l.starts_with("minimal cut sets"))
        })
        .map(|l| match l.split_once(" via ") {
            Some((head, tail)) if l.starts_with("meetsRto(") => {
                format!("{head}; {}", tail.split_once("; ").unwrap().1)
            }
            _ => l.to_string(),
        })
        .collect()
}

#[test]
fn the_replicas_form_gives_what_the_hand_written_form_gives() {
    // Canonical paths, so the locations of ring.infra read the same when reached by `extends`.
    let path = |name: &str| {
        std::fs::canonicalize(sample(name))
            .unwrap()
            .display()
            .to_string()
    };
    let short = infracle(&["verify", &path("replicas/ring.infra")]);
    let long = infracle(&["verify", &path("replicas/ring-hand.infra")]);
    assert_eq!(short.code, long.code);
    let (short, long) = (comparable(&short.stdout), comparable(&long.stdout));
    assert!(short
        .iter()
        .any(|l| l.contains("availability (exact):    99.99537%")));
    assert!(short
        .iter()
        .any(|l| l.starts_with("survives(Ingest, LoseIngA1C1): unmet")));
    assert_eq!(short, long);
}

#[test]
fn without_replicas_the_same_ring_reads_two_of_six_members() {
    // The form the experiments found optimistic: still accepted, still `met`.
    let text = sample_text("replicas/ring.infra").edit(
        "replicas: 3, needs: 2, degradedBelow: 3,\n  spreadOver: \"zone\"",
        "needs: 2",
    );
    let (_dir, path) = fixture(&text);
    let out = infracle(&["verify", &path]).stdout;
    assert!(
        out.contains("survives(Ingest, LoseIngA1C1): met  [up]"),
        "{out}"
    );
    // The verdict is what the text says, so a warning says what else it may mean.
    assert!(
        out.contains("warning[QuorumUnstated]: role `Ingesters` is up with any 2 of its 6 members"),
        "{out}"
    );
}

#[test]
fn a_role_that_serves_without_two_members_is_asked_what_they_hold() {
    let warns = |role: &str| check_edited(ROW_STORE, role).contains("[QuorumUnstated]");
    // `Nodes` has 5 members.
    assert!(warns("needs: 2 }"));
    // A majority, and a ring of 3 copies that needs 2 stands the loss of one node only.
    assert!(warns("needs: 3 }"));
    for says in [
        "needs: 1 }",                        // any one of them: nobody writes a store so
        "needs: 4 }",                        // it stands the loss of one
        "needs: 2, interchangeable: true }", // workers
        "needs: 2, switchover: 1m }",        // load moves between them
        "replicas: 3, needs: 2 }",
        "needs: 3, mode: \"consensus\", replication: \"sync\" }",
    ] {
        assert!(!warns(says), "{says}");
    }
    // Only a majority may be a vote.
    let vote = "if they vote and a majority decides";
    assert!(check_edited(ROW_STORE, "needs: 3 }").contains(vote));
    assert!(!check_edited(ROW_STORE, "needs: 2 }").contains(vote));
    let four = |needs: u32| {
        let text = sample_text("replicas/ring.infra")
            .edit(ROW_STORE, &format!("needs: {needs} }}"))
            .edit(
                "const Node5: Pod = { label: \"node 5\", in: ZoneB, fulfils: [Nodes] }\n",
                "",
            );
        let (_dir, path) = fixture(&text);
        let run = infracle(&["check", &path]);
        format!("{}{}", run.stdout, run.stderr).contains("[QuorumUnstated]")
    };
    assert!(four(2) && !four(3));
}

#[test]
fn interchangeable_goes_with_nothing_that_says_what_a_member_holds() {
    for (field, role) in [
        ("replicas", "replicas: 3, needs: 2, interchangeable: true }"),
        (
            "mode",
            "needs: 3, mode: \"consensus\", replication: \"sync\", interchangeable: true }",
        ),
    ] {
        let out = check_edited(ROW_STORE, role);
        assert!(
            out.contains(&format!(
                "error[InvalidClause]: `interchangeable` does not go with `{field}`"
            )),
            "{out}"
        );
    }
}

/// Cassandra with write `ONE` and read `QUORUM`: a read needs 2 of 3 copies, and a write is on 1.
#[test]
fn acks_says_where_a_write_is_and_needs_says_what_serves() {
    let verdicts = |role: &str| {
        let text = sample_text("replicas/ring.infra")
            .edit(ROW_STORE, role)
            .edit("label: \"query\", slo: 99.9,", "label: \"query\", slo: 99.9, rpo: 0s,")
            + "\nconst Disk1: Scenario = { label: \"the disk of node 1\", destroys: [Node1] }\nmeetsRpo(Query, Disk1)\n";
        let (_dir, path) = fixture(&text);
        let out = infracle(&["verify", &path]).stdout;
        let of = |check: &str| {
            let line = out.lines().find(|l| l.starts_with(check)).expect(check);
            line[check.len() + 2..]
                .split_whitespace()
                .next()
                .unwrap()
                .to_string()
        };
        (
            of("meetsRpo(Query, Disk1)"),
            of("survives(Query, LoseNodes12)"),
            out,
        )
    };
    let ring = |rest: &str| format!("replicas: 3, needs: {rest}, replication: \"sync\" }}");
    let (loss, up, out) = verdicts(&ring("2, acks: 1"));
    assert_eq!((loss.as_str(), up.as_str()), ("unmet", "unmet"), "{out}");
    assert!(out.contains("all 1 copies of some write"), "{out}");
    // Neither number alone gives both.
    let (loss, up, _) = verdicts(&ring("2"));
    assert_eq!((loss.as_str(), up.as_str()), ("met", "unmet"));
    let (loss, up, _) = verdicts(&ring("1"));
    assert_eq!((loss.as_str(), up.as_str()), ("unmet", "met"));
}

#[test]
fn acks_is_refused_where_it_says_nothing_or_too_much() {
    for (role, says) in [
        (
            "needs: 3, acks: 1 }",
            "`acks` applies to a role with `replicas`",
        ),
        (
            "replicas: 3, needs: 2, acks: 1 }",
            "`acks` says where a write is",
        ),
        (
            "replicas: 3, needs: 1, acks: 2, replication: \"sync\" }",
            "`acks` is 2 but `needs` is 1",
        ),
        (
            "replicas: 3, needs: 2, acks: 0, replication: \"sync\" }",
            "acks",
        ),
    ] {
        let out = check_edited(ROW_STORE, role);
        assert_eq!(
            out.matches("error[InvalidClause]").count(),
            1,
            "{role}: {out}"
        );
        assert!(out.contains(says), "{role}: {out}");
    }
}

/// The diagnostics `check` prints for the sample with `from` replaced by `to`.
fn check_edited(from: &str, to: &str) -> String {
    let text = sample_text("replicas/ring.infra").edit(from, to);
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    format!("{}{}", run.stdout, run.stderr)
}

const ROW_STORE: &str = "replicas: 3, needs: 2, degradedBelow: 3 }";

#[test]
fn a_ring_that_needs_more_copies_than_it_keeps_is_underfilled() {
    let out = check_edited(ROW_STORE, "replicas: 3, needs: 4 }");
    assert!(
        out.contains("error[RoleUnderfilled]: role `Nodes` needs 4 of its 3 replicas"),
        "{out}"
    );
}

#[test]
fn a_ring_with_fewer_units_than_copies_is_underfilled() {
    let out = check_edited(ROW_STORE, "replicas: 3, needs: 2, spreadOver: \"region\" }");
    assert!(
        out.contains(
            "error[RoleUnderfilled]: role `Nodes` keeps 3 replicas but has 1 domain(s) of level \"region\" to hold them"
        ),
        "{out}"
    );
    let out = check_edited(ROW_STORE, "replicas: 6, needs: 2 }");
    assert!(
        out.contains("role `Nodes` keeps 6 replicas but has 5 member(s) to hold them"),
        "{out}"
    );
}

#[test]
fn degraded_below_over_the_copies_is_unreachable() {
    let out = check_edited(ROW_STORE, "replicas: 3, needs: 2, degradedBelow: 4 }");
    assert!(
        out.contains(
            "warning[DegradedBelowUnreachable]: role `Nodes` has degradedBelow 4 but 3 replicas; it is never up"
        ),
        "{out}"
    );
}

#[test]
fn a_member_outside_the_spread_level_is_refused() {
    let out = check_edited(
        "const Node5: Pod = { label: \"node 5\", in: ZoneB, fulfils: [Nodes] }",
        "const Node5: Pod = { label: \"node 5\", in: Region1, fulfils: [Nodes] }",
    );
    // Without `spreadOver` the placement does not matter.
    assert!(!out.contains("SpreadUnplaced"), "{out}");
    let out = check_edited(
        "const Ingesters: Role",
        "const Stray: Pod = { label: \"stray\", in: [ZoneA, ZoneB], fulfils: [Ingesters] }\nconst Ingesters: Role",
    );
    assert!(
        out.contains(
            "error[SpreadUnplaced]: `Stray` is a member of role `Ingesters`, which spreads over \"zone\", but is in `ZoneA`, `ZoneB` of that level; it needs exactly one"
        ),
        "{out}"
    );
    let out = check_edited(
        "const Ingesters: Role",
        "const Loose: Pod = { label: \"loose\", in: Region1, fulfils: [Ingesters] }\nconst Ingesters: Role",
    );
    assert!(
        out.contains("error[SpreadUnplaced]: `Loose` is a member of role `Ingesters`, which spreads over \"zone\", but is in none of that level"),
        "{out}"
    );
    // A level no domain has, as a misspelt one: one error at the role, not one per member.
    let out = check_edited(ROW_STORE, "replicas: 3, needs: 2, spreadOver: \"rack\" }");
    assert_eq!(out.matches("error[").count(), 1, "{out}");
    assert!(
        out.contains("error[SpreadUnplaced]: role `Nodes` spreads over \"rack\", but no domain has that level"),
        "{out}"
    );
}

#[test]
fn spread_over_needs_replicas_and_a_ring_takes_no_failover_and_only_sync_replication() {
    let out = check_edited(ROW_STORE, "needs: 2, spreadOver: \"zone\" }");
    assert!(
        out.contains("error[InvalidClause]: `spreadOver` applies to a role with `replicas`"),
        "{out}"
    );
    let out = check_edited(
        ROW_STORE,
        "replicas: 3, needs: 1, mode: \"failover\", switchover: 1m }",
    );
    assert!(
        out.contains("error[InvalidClause]: `replicas` does not go with `mode`"),
        "{out}"
    );
    // A ring holds data only as `sync`: a write is on `needs` copies when acknowledged.
    for mode in [
        "replication: \"async\", maxLag: 5s",
        "replication: \"none\"",
    ] {
        let out = check_edited(ROW_STORE, &format!("replicas: 3, needs: 2, {mode} }}"));
        assert_eq!(out.matches("error[").count(), 1, "{out}");
        assert!(
            out.contains("error[InvalidClause]: role `Nodes`: a role with `replicas` acknowledges a write on `needs` copies; only `replication sync` fits"),
            "{out}"
        );
    }
    let out = check_edited(ROW_STORE, "replicas: 3, needs: 2, replication: \"sync\" }");
    assert!(!out.contains("error["), "{out}");
}

#[test]
fn the_architecture_view_says_how_many_copies_a_ring_needs() {
    let out = infracle(&[
        "diagram",
        "--view",
        "architecture",
        &sample("replicas/ring.infra"),
    ])
    .stdout;
    assert!(out.contains("2 of 3 replicas, one per zone"), "{out}");
    assert!(out.contains("2 of 3 replicas\""), "{out}");
}

#[test]
fn a_ring_loses_the_writes_whose_acknowledged_copies_all_went() {
    let out = infracle(&["verify", &sample("replicas/ring-rpo.infra")]).stdout;
    for line in [
        "meetsRpo(Ingest, DestroyIngA1A2): met  (loss 0s: Ingesters keeps a copy of every write it holds: data lost on 1 of its units, a write is on 2; objective 0s)",
        "meetsRpo(Ingest, DestroyIngA1C1): unmet  (loss 2h: Ingesters lost data on 2 of its units, all 2 copies of some write; Bucket keeps the rest, backupInterval 2h; objective 0s)",
        "meetsRpo(Ingest, DestroyRegion): unmet  (loss unbounded: Ingesters lost data on 3 of its units, all 2 copies of some write, and no backup remains)",
        // Lost writes are not restored: the ring is back with its pods.
        "meetsRto(Ingest, DestroyIngA1C1): met  (recovers at 10m by repair of IngA1 via Ingesters; objective 15m)",
        // A corrupted ring is restored, as any data role.
        "meetsRto(Ingest, BadWrite): unmet  (recovers at 30m by restore of Ingesters from Bucket via Ingesters; objective 15m)",
    ] {
        assert!(out.contains(line), "{line}\n{out}");
    }
}

#[test]
fn a_ring_waits_for_the_units_that_kept_their_data() {
    // A1 is back empty at 5m and B1 stops for 3h. A write acknowledged on zones a and b is
    // only on B1 now, so the ring waits for B1, as `meetsRpo` keeps that write. Once two
    // units lost their data, the ring has lost writes and serves without them when its pods
    // are back (audit D5).
    let text = r#"const ZA: Zone = { label: "a" }
const ZB: Zone = { label: "b" }
const ZC: Zone = { label: "c" }
const A1: Component = { label: "a1", type: "pod", maxRepair: 5m, in: ZA, fulfils: Ring }
const B1: Component = { label: "b1", type: "pod", maxRepair: 3h, in: ZB, fulfils: Ring }
const C1: Component = { label: "c1", type: "pod", maxRepair: 3h, in: ZC, fulfils: Ring }
const Ring: Role = { label: "ring", replicas: 3, needs: 2, spreadOver: "zone", replication: "sync" }
const Bucket: Component = { label: "bucket", type: "s3", backupInterval: 2h, backsUp: Ring }
const Svc: Service = { label: "svc", rto: 15m, rpo: 0s, requires: [Ring] }
const Kept: Scenario = { label: "a1 lost, b1 stopped", destroys: [A1], fails: [B1] }
const Gone: Scenario = { label: "a1 and b1 lost", destroys: [A1, B1] }
meetsRto(Svc, Kept)
meetsRpo(Svc, Kept)
meetsRto(Svc, Gone)
"#;
    let (_dir, path) = fixture(text);
    let out = infracle(&["verify", &path]).stdout;
    for line in [
        "meetsRto(Svc, Kept): unmet  (recovers at 3h by repair of B1 via Ring; objective 15m)",
        "meetsRpo(Svc, Kept): met  (loss 0s: Ring keeps a copy of every write it holds: data lost on 1 of its units, a write is on 2; objective 0s)",
        "meetsRto(Svc, Gone): met  (recovers at 5m by repair of A1 via Ring; objective 15m)",
    ] {
        assert!(out.contains(line), "{line}\n{out}");
    }
}

/// Three copies, a write on 2, and the bucket they are flushed to or copied to.
fn ring_with_bucket(role: &str, bucket: &str, more: &str) -> String {
    format!(
        r#"module t.flush
const Reg: Region = {{ label: "r", estimate: 100 }}
const P1: Component = {{ label: "p1", estimate: 99, in: Reg, fulfils: {first} }}
const P2: Component = {{ label: "p2", estimate: 99, in: Reg, fulfils: Data }}
const P3: Component = {{ label: "p3", estimate: 99, in: Reg, fulfils: Data }}
const Data: Role = {{ label: "data", {role} }}
const Bucket: Component = {{ label: "bucket", type: "s3", estimate: 99, in: Reg, backupInterval: 2h, backsUp: Data{bucket} }}
const Logs: Service = {{ label: "logs", rpo: 2h, requires: [Data] }}
const LoseBucket: Scenario = {{ label: "the bucket's data", destroys: [Bucket] }}
const StopBucket: Scenario = {{ label: "the bucket stops", fails: [Bucket] }}
const LoseTwo: Scenario = {{ label: "two disks", destroys: [P1, P2] }}
const LoseBoth: Scenario = {{ label: "a disk and the bucket", destroys: [P1, Bucket] }}
meetsRpo(Logs, LoseBucket)
meetsRpo(Logs, StopBucket)
meetsRpo(Logs, LoseTwo)
meetsRpo(Logs, LoseBoth)
{more}"#,
        first = if role.contains("failover") {
            "primary(Data)"
        } else {
            "Data"
        },
    )
}

const RING: &str = r#"replicas: 3, needs: 2, replication: "sync""#;

fn losses(text: &str) -> (Vec<String>, String) {
    let (_dir, path) = fixture(text);
    let run = infracle(&["verify", &path]);
    let out = format!("{}{}", run.stdout, run.stderr);
    let lines = run
        .stdout
        .lines()
        .filter_map(|l| l.strip_prefix("meetsRpo(Logs, "))
        .map(String::from)
        .collect();
    (lines, out)
}

#[test]
fn what_was_flushed_is_lost_with_the_bucket() {
    let (got, out) = losses(&ring_with_bucket(RING, ", flushes: true", ""));
    assert_eq!(
        got,
        [
            "LoseBucket): unmet  (loss unbounded: Bucket lost its data, and what Data flushed there is on no member)",
            "StopBucket): met  (loss 0s: Data keeps a copy of every write it holds: data lost on 0 of its units, a write is on 2; objective 2h)",
            "LoseTwo): met  (loss 2h: Data lost data on 2 of its units, all 2 copies of some write; Bucket keeps the rest, backupInterval 2h; objective 2h)",
            "LoseBoth): unmet  (loss unbounded: Bucket lost its data, and what Data flushed there is on no member)",
        ],
        "{out}"
    );
    assert!(!out.contains("FlushUnstated"), "{out}");
}

#[test]
fn a_copy_costs_nothing_while_the_ring_has_the_data() {
    let (copy, out) = losses(&ring_with_bucket(RING, ", flushes: false", ""));
    assert!(copy[0].starts_with("LoseBucket): met  (loss 0s"), "{out}");
    assert!(!out.contains("FlushUnstated"), "{out}");
    // Not written: the same verdicts, and a warning that says what they rest on.
    let (unstated, out) = losses(&ring_with_bucket(RING, "", ""));
    assert_eq!(unstated, copy);
    assert_eq!(
        out.matches("warning[FlushUnstated]: component `Bucket` backs up role `Data`")
            .count(),
        1,
        "{out}"
    );
}

/// A snapshot has what the ring held when it was taken, not what had left for the bucket. A second
/// bucket may have the other half of the flushes.
#[test]
fn no_other_backup_is_known_to_have_what_was_flushed() {
    for flushes in ["false", "true"] {
        let other = format!("const Other: Component = {{ label: \"other\", type: \"s3\", estimate: 99, in: Reg, backupInterval: 1h, backsUp: Data, flushes: {flushes} }}\n");
        let (got, out) = losses(&ring_with_bucket(RING, ", flushes: true", &other));
        assert_eq!(
            got[0],
            "LoseBucket): unmet  (loss unbounded: Bucket lost its data, and what Data flushed there is on no member)",
            "{out}"
        );
        // With the bucket there, the newest of the two bounds what the disks take.
        assert!(got[2].starts_with("LoseTwo): met  (loss 60m"), "{out}");
    }
}

/// Only a ring is asked: what `backsUp` means on another role is a copy, unless it says otherwise.
#[test]
fn a_role_without_replicas_is_not_asked_and_may_flush() {
    for role in [
        r#"needs: 1, mode: "failover", switchover: 1m, replication: "sync""#,
        r#"needs: 2, mode: "consensus", replication: "sync""#,
        // The lag of the standby is not known, and the loss of the bucket is.
        r#"needs: 1, mode: "failover", switchover: 1m, replication: "async""#,
    ] {
        let (plain, out) = losses(&ring_with_bucket(role, "", ""));
        assert!(plain[0].starts_with("LoseBucket): met"), "{out}");
        assert!(!out.contains("FlushUnstated"), "{out}");
        let (flushed, out) = losses(&ring_with_bucket(role, ", flushes: true", ""));
        for lost in [&flushed[0], &flushed[3]] {
            assert!(
                lost.contains("unmet  (loss unbounded: Bucket lost"),
                "{out}"
            );
        }
    }
}

#[test]
fn flushes_on_a_component_that_backs_up_nothing_is_read_by_no_check() {
    let text = ring_with_bucket(RING, ", flushes: false", "").edit(", backsUp: Data", "");
    let (_, out) = losses(&text);
    assert!(
        out.contains(
            "warning[UnusedBackupClause]: component `Bucket` has `flushes` but backs up no role"
        ),
        "{out}"
    );
}
