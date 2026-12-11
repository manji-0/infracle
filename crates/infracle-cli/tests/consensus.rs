//! `mode: "consensus"` (docs/consensus.md): a store whose members vote, such as etcd. While a
//! majority kept its data a member back empty does not count; once fewer did, every member is
//! restored from one backup (audit D4).

mod common;
use common::*;

/// Three voters over two zones, a snapshot bucket that restores in 2h.
fn model(extra: &str) -> String {
    format!(
        r#"const ZA: Zone = {{ label: "zone a" }}
const ZB: Zone = {{ label: "zone b" }}
const N1: Component = {{ label: "etcd-1", type: "vm", in: ZA, maxRepair: 10m, fulfils: Etcd }}
const N2: Component = {{ label: "etcd-2", type: "vm", in: ZA, maxRepair: 10m, fulfils: Etcd }}
const N3: Component = {{ label: "etcd-3", type: "vm", in: ZB, maxRepair: 20m, fulfils: Etcd }}
const Snap: Component = {{ label: "snapshots", type: "s3", estimate: 99.99, backupInterval: 1h, maxRestore: 2h, backsUp: Etcd }}
const Kv: Service = {{ label: "kv", rto: 30m, rpo: 0s, requires: [Etcd] }}
const OneDisk: Scenario = {{ label: "one disk", destroys: [N1] }}
const TwoDisks: Scenario = {{ label: "two disks", destroys: [N1, N2] }}
const DiskAndStop: Scenario = {{ label: "one disk, another stops", destroys: [N1], fails: [N3] }}
{extra}"#
    )
}

const ETCD: &str =
    r#"const Etcd: Role = { label: "etcd", mode: "consensus", needs: 2, replication: "sync" }"#;

fn line<'a>(out: &'a str, head: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(head))
        .unwrap_or_else(|| panic!("no {head} in:\n{out}"))
}

#[test]
fn a_majority_that_kept_its_data_serves_without_the_empty_member() {
    let (_dir, path) = fixture(&model(&format!(
        "{ETCD}\nmeetsRto(Kv, OneDisk)\nmeetsRpo(Kv, OneDisk)\nmeetsRto(Kv, DiskAndStop)\n"
    )));
    let out = infracle(&["verify", &path]).stdout;
    assert_eq!(
        line(&out, "meetsRpo(Kv, OneDisk): "),
        "met  (loss 0s: Etcd keeps its majority: 2 of 3 members kept their data, it needs 2; objective 0s)"
    );
    assert_eq!(
        line(&out, "meetsRto(Kv, OneDisk): "),
        "met  (recovers at 0s; objective 30m)"
    );
    // N1 is back empty at 10m and does not vote, so the role waits for N3 at 20m.
    assert_eq!(
        line(&out, "meetsRto(Kv, DiskAndStop): "),
        "met  (recovers at 20m by repair of N3 via Etcd; objective 30m)"
    );
}

#[test]
fn a_lost_majority_restores_every_member_from_one_backup() {
    let (_dir, path) = fixture(&model(&format!(
        "{ETCD}\nmeetsRto(Kv, TwoDisks)\nmeetsRpo(Kv, TwoDisks)\n"
    )));
    let out = infracle(&["verify", &path]).stdout;
    assert_eq!(
        line(&out, "meetsRpo(Kv, TwoDisks): "),
        "unmet  (loss 60m: Etcd kept data on 1 of 3 members, fewer than its majority of 2; every member restores from Snap, backupInterval 60m; objective 0s)"
    );
    // N3 is restored by 2h, N1 and N2 by 10m + 2h: the second of the three.
    assert_eq!(
        line(&out, "meetsRto(Kv, TwoDisks): "),
        "unmet  (recovers at 130m by repair of N1, then restore of Etcd from Snap via Etcd; objective 30m)"
    );
}

#[test]
fn a_consensus_role_needs_a_majority_and_sync() {
    for (role, message) in [
        (
            r#"const Etcd: Role = { label: "etcd", mode: "consensus", needs: 3, replication: "sync" }"#,
            "role `Etcd`: a consensus role of 3 member(s) needs a majority, 2, not 3",
        ),
        (
            r#"const Etcd: Role = { label: "etcd", mode: "consensus", needs: 2 }"#,
            "role `Etcd`: a consensus role holds data; write `replication: \"sync\"`",
        ),
        (
            r#"const Etcd: Role = { label: "etcd", mode: "consensus", needs: 2, replication: "async", maxLag: 1s }"#,
            "role `Etcd`: a consensus role commits a write on a majority; only `replication sync` fits",
        ),
        (
            r#"const Etcd: Role = { label: "etcd", mode: "consensus", needs: 2, replicas: 3, replication: "sync" }"#,
            "role `Etcd`: a consensus role counts its members; `replicas` does not apply",
        ),
    ] {
        let (_dir, path) = fixture(&model(role));
        let run = infracle(&["check", &path]);
        let out = format!("{}{}", run.stdout, run.stderr);
        assert_eq!(run.code, 1, "{role}\n{out}");
        assert!(
            out.contains(&format!("error[InvalidClause]: {message}")),
            "{role}\n{out}"
        );
    }
}
