//! A shards role whose members are roles, and `quorum: "majority"` (docs/cluster-mode.md): the
//! shape of an ElastiCache group with cluster mode. `prototype/cluster-mode/oracle.py` checks the
//! figures, the cuts and `survives` against brute force on random models; these are the design's
//! acceptance cases.

mod common;
use common::*;

/// Shards in zones `Za` and `Zb`, each a failover pair, as `(primary zone, replica zone)`.
fn cluster(shards: &[(&str, &str)], quorum: bool) -> String {
    let q = if quorum {
        r#", quorum: "majority""#
    } else {
        ""
    };
    let mut out = format!(
        r#"const Za: Zone = {{ label: "a", mtbf: 8760h, mttr: 4h }}
const Zb: Zone = {{ label: "b", mtbf: 8760h, mttr: 4h }}
const Zc: Zone = {{ label: "c", mtbf: 8760h, mttr: 4h }}
const G: Role = {{ label: "group", mode: "shards"{q} }}
"#
    );
    for (i, (p, r)) in shards.iter().enumerate() {
        out += &format!(
            r#"const S{i}: Role = {{ label: "shard {i}", needs: 1, mode: "failover", switchover: 30s, replication: "async", maxLag: 1s, fulfils: G }}
const P{i}: Component = {{ label: "primary {i}", in: {p}, mtbf: 2000h, mttr: 1h, fulfils: primary(S{i}) }}
const R{i}: Component = {{ label: "replica {i}", in: {r}, mtbf: 2000h, mttr: 1h, fulfils: S{i} }}
"#
        );
    }
    out + "const Svc: Service = { label: \"svc\", slo: 99.9, requires: [G] }\n"
}

fn run(cmd: &str, text: &str) -> Run {
    let (_dir, path) = fixture(text);
    infracle(&[cmd, &path])
}

fn has(out: &str, line: &str) {
    assert!(out.contains(line), "missing {line:?} in\n{out}");
}

/// The table of docs/cluster-mode.md, Decision 2, as `prototype/cluster-mode/quorum.py`
/// computes it: two shards whose primaries sit in different zones.
#[test]
fn with_two_shards_the_quorum_makes_one_lost_shard_stop_everyone() {
    let two = [("Za", "Zb"), ("Zb", "Za")];
    let free = run("avail", &cluster(&two, false)).stdout;
    has(&free, "availability (exact):    99.99991%");
    has(&free, "everyone served:         99.99984%");
    let held = run("avail", &cluster(&two, true)).stdout;
    has(&held, "availability (exact):    99.99984%");
    has(&held, "everyone served:         99.99984%");
}

/// While one of two shards switches over, no majority is left: every user waits, so the
/// switchover term and the switchovers per year double. With three, the other two are a majority.
#[test]
fn with_two_shards_the_quorum_doubles_the_switchover_term_and_with_three_it_does_not() {
    let two = [("Za", "Zb"), ("Zb", "Za")];
    let three = [("Za", "Zb"), ("Zb", "Zc"), ("Zc", "Za")];
    for (shards, quorum, term, outages) in [
        (&two[..], false, "0.00051%", "5.38 per year"),
        (&two[..], true, "0.00102%", "10.76 per year"),
        (&three[..], false, "0.00051%", "5.38 per year"),
        (&three[..], true, "0.00051%", "5.38 per year"),
    ] {
        let out = run("avail", &cluster(shards, quorum)).stdout;
        has(&out, &format!("switchover term:         {term}"));
        has(&out, &format!("outages:                 {outages}"));
    }
}

#[test]
fn with_three_shards_a_set_that_stops_two_stops_everyone() {
    // Shards 0 and 1 live in zones a and b, shard 2 in zone c alone.
    let three = [("Za", "Zb"), ("Zb", "Za"), ("Zc", "Zc")];
    let held = run("cuts", &cluster(&three, true)).stdout;
    has(&held, "{Zc}  (33.3% of users)");
    // Two shards down leave no majority: shard 2's users stop too.
    has(&held, "{Za, Zb}\n");
    let free = run("cuts", &cluster(&three, false)).stdout;
    has(&free, "{Za, Zb}  (66.7% of users)");
}

#[test]
fn the_checks_of_the_worst_user_read_each_shard_through_its_role() {
    let text = cluster(&[("Za", "Zb"), ("Zb", "Za"), ("Za", "Zb")], true).replace(
        "const Svc: Service = { label: \"svc\", slo: 99.9, requires: [G] }",
        r#"const Svc: Service = { label: "svc", rto: 1m, rpo: 5s, requires: [G] }
const LoseA: Scenario = { label: "lose a", fails: [Za] }
meetsRto(Svc, LoseA)
meetsRpo(Svc, LoseA)
survives(Svc, LoseA)"#,
    );
    let out = run("verify", &text).stdout;
    has(
        &out,
        "meetsRto(Svc, LoseA): met  (recovers within 30s by switchover of S0 via G;",
    );
    has(
        &out,
        "meetsRpo(Svc, LoseA): met  (loss 1s: S0 fails over to R0",
    );
    has(&out, "survives(Svc, LoseA): met  [up]");
}

#[test]
fn a_shards_role_of_roles_with_no_component_member_has_its_members() {
    let out = run("check", &cluster(&[("Za", "Zb"), ("Zb", "Za")], true));
    assert_eq!(out.code, 0, "{}", out.stdout);
}

#[test]
fn a_role_can_be_a_member_only_of_a_shards_role() {
    let text =
        cluster(&[("Za", "Zb"), ("Zb", "Za")], false).replace(r#"mode: "shards""#, "needs: 1");
    let out = run("check", &text);
    assert_eq!(out.code, 1);
    has(
        &out.stdout,
        "error[InvalidClause]: a role can be a member only of a role with `mode: \"shards\"`; role `G` has none",
    );
}

#[test]
fn quorum_applies_only_to_a_shards_role() {
    let text = cluster(&[("Za", "Zb"), ("Zb", "Za")], true)
        .replace(r#"mode: "shards", "#, "needs: 1, ")
        .replace(", fulfils: G }", " }");
    let out = run("check", &text);
    assert_eq!(out.code, 1);
    has(
        &out.stdout,
        "error[InvalidClause]: `quorum` applies to a role with `mode: \"shards\"`; role `G` has none",
    );
}

#[test]
fn the_architecture_draws_the_service_to_each_shard() {
    let (_dir, path) = fixture(&cluster(&[("Za", "Zb"), ("Zb", "Za")], true));
    let arch = infracle(&["diagram", "--view", "architecture", &path]).stdout;
    has(&arch, "Svc --> P0");
    has(&arch, "Svc --> P1");
}

#[test]
fn the_architecture_draws_what_a_shards_role_requires_from_its_shards_nodes() {
    let text = cluster(&[("Za", "Zb"), ("Zb", "Za")], true)
        .replace(r#"mode: "shards", quorum"#, r#"mode: "shards", requires: [Net], quorum"#)
        + "const Net: Role = { label: \"net\", needs: 1 }\nconst Nat: Component = { label: \"nat\", in: Za, mtbf: 1000h, mttr: 1h, fulfils: Net }\n";
    let (_dir, path) = fixture(&text);
    let arch = infracle(&["diagram", "--view", "architecture", &path]).stdout;
    for node in ["P0", "R0", "P1", "R1"] {
        has(&arch, &format!("{node} --> Nat"));
    }
}

/// Each class of users reads every shard's switchover on one diagram, and each shard leaves
/// nodes no later one reads. Under a cap that the nodes of every shard together would pass,
/// the diagram drops them between shards, and the figures stay those of the default cap.
#[test]
fn a_cap_below_the_nodes_of_every_shard_together_still_decides_the_switchover_term() {
    let zones = ["Za", "Zb", "Zc"];
    let eight: Vec<(&str, &str)> = (0..8).map(|i| (zones[i % 3], zones[(i + 1) % 3])).collect();
    let (_dir, path) = fixture(&cluster(&eight, true));
    let small = infracle(&["verify", "--bdd-nodes", "2000", &path]).stdout;
    let default = infracle(&["verify", &path]).stdout;
    assert!(!small.contains("not decided"), "{small}");
    let body = |out: &str| out.lines().skip(1).collect::<Vec<_>>().join("\n");
    assert_eq!(body(&small), body(&default));
}

/// A shard role takes a share as a component does (docs/shares.md, P40): shard 0 of three,
/// alike in all else, holds half the users.
#[test]
fn a_shard_role_takes_its_share() {
    let three = [("Za", "Zb"), ("Za", "Zb"), ("Za", "Zb")];
    let text = cluster(&three, false).replace(
        "maxLag: 1s, fulfils: G }\nconst P0",
        "maxLag: 1s, fulfils: share(G, 2) }\nconst P0",
    );
    let out = run("verify", &text).stdout;
    has(&out, "    {P0, R0}  (50% of users)\n");
    has(&out, "    {P1, R1}  (25% of users)\n");
}
