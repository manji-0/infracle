//! A share of users (docs/shares.md, audit F2): with `mode: "shards"` each member serves its own
//! users. The figures are means over users, the checks that look for a failure read the worst
//! user. `prototype/shards/oracle.py` checks both against brute force on random models; these
//! are the design's acceptance cases.

mod common;
use common::*;

/// Four cells in two zones, as in the audit's `real/shards.infra`. `C2` fails four times as
/// often and `C4` takes four times as long to repair when `unlike`.
fn cells(unlike: bool) -> String {
    let (c2, c4) = if unlike {
        ("mtbf: 500h, mttr: 1h", "mtbf: 2000h, mttr: 4h")
    } else {
        ("mtbf: 2000h, mttr: 1h", "mtbf: 2000h, mttr: 1h")
    };
    format!(
        r#"const R: Region = {{ label: "region", mtbf: 876000h, mttr: 4h }}
const Z1: Zone = {{ label: "zone 1", in: R, mtbf: 87600h, mttr: 4h }}
const Z2: Zone = {{ label: "zone 2", in: R, mtbf: 87600h, mttr: 4h }}
const C1: Component = {{ label: "cell 1", in: Z1, mtbf: 2000h, mttr: 1h, fulfils: Cells }}
const C2: Component = {{ label: "cell 2", in: Z1, {c2}, fulfils: Cells }}
const C3: Component = {{ label: "cell 3", in: Z2, mtbf: 2000h, mttr: 1h, fulfils: Cells }}
const C4: Component = {{ label: "cell 4", in: Z2, {c4}, fulfils: Cells }}
const Cells: Role = {{ label: "cells", mode: "shards" }}
const S: Service = {{ label: "users", slo: 99.95, requires: [Cells] }}
const LoseCell: Scenario = {{ label: "cell 1", fails: [C1] }}
const LoseZ1: Scenario = {{ label: "zone 1", fails: [Z1] }}
const LoseR: Scenario = {{ label: "region", fails: [R] }}
survives(S, LoseCell)
survives(S, LoseZ1)
survives(S, LoseR)
tolerates(S, 1)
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
fn the_availability_is_the_mean_over_users_and_everyone_served_is_beside_it() {
    let out = verify(&cells(false));
    // One user's cell: the figure a request-ratio SLO measures.
    has(&out, "availability (exact):    99.94500%");
    // Every cell at once: the old `needs: 4` reading.
    has(&out, "everyone served:         99.79068%");
    has(&out, "slo 99.95% / 30d: unmet");
}

#[test]
fn unlike_cells_give_the_mean_of_their_own_figures() {
    // 99.94500%, 99.79539%, 99.94500% and 99.79539% for the cells alone.
    has(&verify(&cells(true)), "availability (exact):    99.87020%");
}

#[test]
fn a_cell_is_a_single_point_of_failure_for_its_users() {
    let out = verify(&cells(false));
    has(&out, "    {C1}  (25% of users)\n");
    has(&out, "    {Z1}  (50% of users)\n");
    has(&out, "    {R}\n");
    has(&out, "survives(S, LoseCell): unmet  [down for 25%]");
    has(&out, "survives(S, LoseZ1): unmet  [down for 50%]");
    has(&out, "survives(S, LoseR): unmet  [down]\n");
    has(&out, "tolerates(S, 1): unmet");
    has(&out, "  C1: down S (25%); degraded -");
}

#[test]
fn the_importance_of_a_cell_is_its_users_share() {
    let (_dir, path) = fixture(&cells(false));
    let out = infracle(&["impact", &path]).stdout;
    has(&out, "C1  I(e)  24.99874%");
    has(&out, "R   I(e)  99.94546%");
}

#[test]
fn recovery_and_loss_read_the_worst_user() {
    // Each cell has its own database pair; zone 2 holds `C2` and `Db2`'s primary.
    let text = r#"const Z1: Zone = { label: "z1", mtbf: 2000h, mttr: 4h, maxRepair: 30m }
const Z2: Zone = { label: "z2", mtbf: 2000h, mttr: 4h, maxRepair: 30m }
const Cells: Role = { label: "cells", mode: "shards" }
const C1: Component = { label: "c1", in: Z1, mtbf: 1000h, mttr: 1h, maxRepair: 5m, requires: [Db1], fulfils: Cells }
const C2: Component = { label: "c2", in: Z2, mtbf: 1000h, mttr: 1h, maxRepair: 10m, requires: [Db2], fulfils: Cells }
const Db1: Role = { label: "db1", mode: "failover", switchover: 60s, replication: "sync" }
const D1a: Component = { label: "d1a", in: Z1, mtbf: 1000h, mttr: 1h, maxRepair: 20m, fulfils: primary(Db1) }
const D1b: Component = { label: "d1b", in: Z2, mtbf: 1000h, mttr: 1h, maxRepair: 20m, fulfils: Db1 }
const Db2: Role = { label: "db2", mode: "failover", switchover: 60s, replication: "async", maxLag: 2m }
const D2a: Component = { label: "d2a", in: Z2, mtbf: 1000h, mttr: 1h, maxRepair: 20m, fulfils: primary(Db2) }
const D2b: Component = { label: "d2b", in: Z1, mtbf: 1000h, mttr: 1h, maxRepair: 20m, fulfils: Db2 }
const S: Service = { label: "s", rto: 15m, rpo: 1m, requires: [Cells] }
const LoseZ2: Scenario = { label: "zone 2", fails: [Z2], destroys: [Z2] }
meetsRto(S, LoseZ2)
meetsRpo(S, LoseZ2)
"#;
    let out = verify(text);
    has(
        &out,
        "meetsRto(S, LoseZ2): unmet  (recovers at 30m by repair of Z2 via Cells -> C2; objective 15m)",
    );
    has(
        &out,
        "meetsRpo(S, LoseZ2): unmet  (loss 2m: Db2 fails over to D2b, replication async, maxLag 2m; objective 60s)",
    );
}

#[test]
fn a_share_does_not_move_so_nothing_counts_or_moves_members() {
    for clause in [
        "needs: 2",
        "degradedBelow: 4",
        "switchover: 60s",
        "replication: \"sync\"",
        "sla: 99.9",
    ] {
        let text = cells(false).replace(
            r#"mode: "shards" }"#,
            &format!(r#"mode: "shards", {clause} }}"#),
        );
        let (_dir, path) = fixture(&text);
        let run = infracle(&["check", &path]);
        assert_eq!(run.code, 1, "{clause}: {}", run.stdout);
        let field = clause.split(':').next().unwrap();
        has(
            &run.stdout,
            &format!("error[InvalidClause]: `{field}` does not apply to role `Cells`"),
        );
    }
    let text = cells(false).replace(
        "fulfils: Cells }\nconst C2",
        "fulfils: primary(Cells) }\nconst C2",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    has(
        &run.stdout,
        "error[InvalidClause]: `primary` does not apply to role `Cells`",
    );
}

#[test]
fn a_model_without_shards_prints_no_everyone_line() {
    let out = verify(&cells(false).replace(r#"mode: "shards""#, "needs: 1"));
    assert!(!out.contains("everyone served"), "{out}");
    assert!(!out.contains("of users"), "{out}");
}

/// Two cells of unequal size (docs/shares.md, P40): `Big` holds three parts of the users at
/// 99.9%, `Small` one part at 99.0%.
const SIZED: &str = r#"const Cells: Role = { label: "cells", mode: "shards" }
const Big: Component = { label: "cell 1", scope: "global", mtbf: 999h, mttr: 1h, fulfils: share(Cells, 3) }
const Small: Component = { label: "cell 2", scope: "global", mtbf: 99h, mttr: 1h, fulfils: Cells }
const S: Service = { label: "users", requires: [Cells] }
const LoseSmall: Scenario = { label: "small", fails: [Small] }
survives(S, LoseSmall)
"#;

#[test]
fn a_share_weighs_each_cell_by_its_users() {
    let out = verify(SIZED);
    has(&out, "availability (exact):    99.67500%");
    // 8.76 a year for `Big` and 87.6 for `Small`, weighted 3 to 1.
    has(&out, "outages:                 28.47 per year");
    has(&out, "    {Small}  (25% of users)\n");
    has(&out, "    {Big}  (75% of users)\n");
    has(&out, "survives(S, LoseSmall): unmet  [down for 25%]");
    has(&out, "Small: down S (25%); degraded -");
    let (_dir, path) = fixture(SIZED);
    has(
        &infracle(&["impact", &path]).stdout,
        "Small  I(e)  25.00000%",
    );
    // Downtime costs per request: 0.325% of 730 h at 1,000 an hour.
    let (_dir, path) =
        fixture(&SIZED.replace(r#"label: "users""#, r#"label: "users", downtimeCost: 1000"#));
    has(
        &infracle(&["cost", &path]).stdout,
        "downtime S:     2372.50 per month  (unavailability 0.32500%",
    );
    // Equal shares, as before P40.
    let out = verify(&SIZED.replace("share(Cells, 3)", "Cells"));
    has(&out, "availability (exact):    99.45000%");
    has(&out, "    {Small}  (50% of users)\n");
}

#[test]
fn a_share_of_one_reads_as_no_share() {
    // Every line but the temporary path of the assertion.
    let text = |share: &str| -> Vec<String> {
        verify(&SIZED.replace("share(Cells, 3)", share))
            .lines()
            .filter(|l| !l.contains("asserted at"))
            .map(String::from)
            .collect()
    };
    assert_eq!(text("share(Cells, 1)"), text("Cells"));
}

/// A user is in one member of each shards role, so a class's share is the product of its
/// members' shares: `A2` and `B1` together stop all but 75% × 60% of the users.
#[test]
fn the_share_of_a_class_is_the_product_over_its_shards_roles() {
    let text = r#"const A: Role = { label: "a", mode: "shards" }
const B: Role = { label: "b", mode: "shards" }
const A1: Component = { label: "a1", scope: "global", mtbf: 999h, mttr: 1h, fulfils: share(A, 3) }
const A2: Component = { label: "a2", scope: "global", mtbf: 99h, mttr: 1h, fulfils: A }
const B1: Component = { label: "b1", scope: "global", mtbf: 999h, mttr: 1h, fulfils: B }
const B2: Component = { label: "b2", scope: "global", mtbf: 99h, mttr: 1h, fulfils: share(B, 1.5) }
const S: Service = { label: "users", requires: [A, B] }
const LoseTwo: Scenario = { label: "a2 and b1", fails: [A2, B1] }
survives(S, LoseTwo)
"#;
    let out = verify(text);
    // (75% × 99.9% + 25% × 99%) × (40% × 99.9% + 60% × 99%).
    has(&out, "availability (exact):    99.03708%");
    has(&out, "    {B1}  (40% of users)\n");
    has(&out, "survives(S, LoseTwo): unmet  [down for 55%]");
}

#[test]
fn a_share_needs_a_shards_role_and_a_weight_above_zero() {
    let check = |text: &str| {
        let (_dir, path) = fixture(text);
        infracle(&["check", &path])
    };
    for bad in ["share(Cells, 0)", "share(Cells)", "share(Cells, 2h)"] {
        let run = check(&SIZED.replace("share(Cells, 3)", bad));
        assert_eq!(run.code, 1, "{bad}: {}", run.stdout);
        has(
            &run.stdout,
            "error[InvalidClause]: `share` takes a name and a weight greater than 0, as in `share(Name, 2)`",
        );
    }
    // No number in the language is negative: a syntax error, before any clause is read.
    let run = check(&SIZED.replace("share(Cells, 3)", "share(Cells, -1)"));
    assert_eq!(run.code, 1, "{}", run.stdout);
    has(&run.stdout, "error[Syntax]: unexpected character `-`");
    let run = check(&SIZED.replace(r#"mode: "shards""#, "needs: 1"));
    assert_eq!(run.code, 1, "{}", run.stdout);
    has(
        &run.stdout,
        "error[InvalidClause]: `share` does not apply to role `Cells`: only a member of a role with `mode: \"shards\"` serves a share of the users",
    );
}

/// An imported model is edited with `override`; a share written there weighs as one written in
/// place.
#[test]
fn an_override_can_give_a_member_its_share() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.infra");
    std::fs::write(&base, SIZED.replace("share(Cells, 3)", "Cells")).unwrap();
    let intent = dir.path().join("intent.infra");
    std::fs::write(
        &intent,
        "extends \"./base.infra\"\noverride Big { fulfils: share(Cells, 3) }\n",
    )
    .unwrap();
    let out = infracle(&["verify", intent.to_str().unwrap()]).stdout;
    has(&out, "availability (exact):    99.67500%");
}
