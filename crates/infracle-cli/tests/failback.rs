//! Which members serve after a switchover (docs/failback.md, audit H2, P39): without `failback`
//! the members that took over keep serving, with it the primaries take over again once
//! repaired. The exact Markov chain in `prototype/failback/ctmc.py` checks the figures on random
//! roles; these are the audit's repros and the cases P39 names.

mod common;
use common::*;

/// A solid member `P` (mtbf 10,000h) and a flaky one `Q` (100h), both mttr 1h, as in the
/// audit's `avail/p/prim_*.infra`. `P` is the declared primary unless `swap`.
fn pair(swap: bool, extra: &str) -> String {
    let (p, q) = if swap {
        ("Db", "primary(Db)")
    } else {
        ("primary(Db)", "Db")
    };
    format!(
        r#"const P: Component = {{ label: "p", mtbf: 10000h, mttr: 1h, scope: "global", fulfils: {p} }}
const Q: Component = {{ label: "q", mtbf: 100h, mttr: 1h, scope: "global", fulfils: {q} }}
const Db: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s{extra} }}
const S: Service = {{ label: "s", slo: 99.99, requires: [Db] }}
"#
    )
}

fn switchovers(text: &str) -> String {
    let (_dir, path) = fixture(text);
    let run = infracle(&["avail", &path]);
    let line = run
        .stdout
        .lines()
        .find(|l| l.contains("outages:"))
        .unwrap_or_else(|| panic!("no outages line in\n{}", run.stdout));
    let at = line.find("switchover ").expect("a switchover figure");
    line[at..].trim_end_matches(')').to_string()
}

#[test]
fn without_failback_the_member_that_took_over_keeps_serving() {
    // Today's count, which reads the declared primary only: `failback: 0s` keeps it.
    assert_eq!(
        switchovers(&pair(false, ", failback: 0s")),
        "switchover 0.87/y x 1.0 min"
    );
    assert_eq!(
        switchovers(&pair(true, ", failback: 0s")),
        "switchover 86.72/y x 1.0 min"
    );
    // Without failback the role moves between the two: 2 x 0.87 x 86.72 / (0.87 + 86.72) is
    // 1.72 a year, whichever is marked primary (the audit's simulation: 1.77 and 1.72).
    assert_eq!(switchovers(&pair(false, "")), "switchover 1.72/y x 1.0 min");
    assert_eq!(switchovers(&pair(true, "")), "switchover 1.72/y x 1.0 min");
}

#[test]
fn a_failback_is_a_second_switchover_of_its_own_length() {
    // Each switchover is followed by a failback: twice the count (the simulation: 1.82, 171.82).
    assert_eq!(
        switchovers(&pair(false, ", failback: 60s")),
        "switchover 1.73/y x 1.0 min"
    );
    assert_eq!(
        switchovers(&pair(true, ", failback: 60s")),
        "switchover 173.45/y x 1.0 min"
    );
    // A shorter failback shortens the mean.
    assert_eq!(
        switchovers(&pair(false, ", failback: 30s")),
        "switchover 1.73/y x 0.8 min"
    );
}

#[test]
fn failback_needs_spares() {
    // Every member serves: there is no spare to move to, nor back from.
    let text = r#"const R: Role = { label: "r", needs: 2, switchover: 60s, failback: 30s }
const A: Component = { label: "a", mtbf: 100h, mttr: 1h, scope: "global", fulfils: [R] }
const B: Component = { label: "b", mtbf: 100h, mttr: 1h, scope: "global", fulfils: [R] }
const C: Component = { label: "c", mtbf: 100h, mttr: 1h, scope: "global", fulfils: [R] }
const S: Service = { label: "s", slo: 99.9, requires: [R] }
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert!(
        run.stdout
            .contains("error[InvalidClause]: `failback` has no effect: role `R` does not have `needs` members marked `primary`, spares and a `switchover`"),
        "{}",
        run.stdout
    );
}

/// A role of `members` (mtbf, in zone `Z`) needing `needs`, the first `needs` marked
/// `primary`; `Z` fails every `zone` hours, everything is repaired in 1h.
fn slots(zone: u32, members: &[(u32, bool)], needs: usize, extra: &str) -> String {
    let mut text = format!("const Z: Zone = {{ label: \"z\", mtbf: {zone}h, mttr: 1h }}\n");
    for (i, (mtbf, in_zone)) in members.iter().enumerate() {
        let place = if *in_zone {
            "in: Z"
        } else {
            "scope: \"global\""
        };
        let role = if i < needs { "primary(Db)" } else { "Db" };
        text += &format!(
            "const M{i}: Component = {{ label: \"m\", mtbf: {mtbf}h, mttr: 1h, {place}, fulfils: {role} }}\n"
        );
    }
    text +=
        &format!("const Db: Role = {{ label: \"db\", needs: {needs}, switchover: 60s{extra} }}\n");
    text + "const S: Service = { label: \"s\", slo: 99.0, requires: [Db] }\n"
}

#[test]
fn without_failback_a_spare_that_took_a_slot_keeps_it() {
    // Two solid primaries (10,000h) and a flaky spare (100h). Read on the declared pair, as
    // `failback: 0s` does, only the primaries' failures switch: 1.73 a year. Without failback
    // the spare takes a slot and keeps it until it fails itself, which it often does. The
    // exact chain (`prototype/failback/ctmc.py`): 3.418.
    let members = [(10000, false), (10000, false), (100, false)];
    assert_eq!(
        switchovers(&slots(100000, &members, 2, ", failback: 0s")),
        "switchover 1.73/y x 1.0 min"
    );
    assert_eq!(
        switchovers(&slots(100000, &members, 2, "")),
        "switchover 3.42/y x 1.0 min"
    );
}

#[test]
fn one_event_that_stops_two_primaries_is_one_failback() {
    // Primaries M0 and M1 share zone `Z` (1,000h, 8.76 a year); two spares outside it take
    // both slots when it fails. Switchovers off the primaries: 8.76 for the zone and 0.87 for
    // each primary, 10.50. With failback each is followed by one failback, the zone's
    // included: 21.00, where the exact chain gives 20.999. A failback per primary stopped
    // would add 8.76 more.
    let members = [(10000, true), (10000, true), (10000, false), (10000, false)];
    assert_eq!(
        switchovers(&slots(1000, &members, 2, ", failback: 0s")),
        "switchover 10.50/y x 1.0 min"
    );
    assert_eq!(
        switchovers(&slots(1000, &members, 2, ", failback: 60s")),
        "switchover 21.00/y x 1.0 min"
    );
}

#[test]
fn a_role_short_of_spares_keeps_the_slots_no_spare_takes() {
    // Zone `Z` (500h) stops both primaries while one spare (300h) is up: the spare takes one
    // slot, the other stays with a primary, who serves again once the zone is back
    // (docs/failback.md, Decision 2). The exact chain: 12.942 without failback.
    let members = [(10000, true), (10000, true), (300, false)];
    assert_eq!(
        switchovers(&slots(500, &members, 2, "")),
        "switchover 12.94/y x 1.0 min"
    );
    // With failback the zone's return costs nothing: the role was short, so down, and serves
    // again from the primaries as they come back. The exact chain: 3.485; a failback after
    // every zone outage would give 20.91.
    assert_eq!(
        switchovers(&slots(500, &members, 2, ", failback: 60s")),
        "switchover 3.48/y x 1.0 min"
    );
}

#[test]
fn past_256_serving_sets_the_term_is_not_decided() {
    // 4 of 11 members is 330 sets. With failback only the declared set serves, so it is read.
    let members = [(1000, false); 11];
    let term = |text: &str| {
        let (_dir, path) = fixture(text);
        let run = infracle(&["avail", &path]);
        let line = run
            .stdout
            .lines()
            .find(|l| l.contains("switchover term:"))
            .unwrap_or_else(|| panic!("no switchover term in\n{}", run.stdout))
            .to_string();
        line.trim().to_string()
    };
    assert_eq!(
        term(&slots(100000, &members, 4, "")),
        "switchover term:         not decided (ServingSetsPastCap: role Db can serve from 330 sets of members, over 256)"
    );
    assert_eq!(
        term(&slots(100000, &members, 4, ", failback: 60s")),
        "switchover term:         0.01330%"
    );
}

#[test]
fn a_failback_another_branch_rides_out_costs_nothing() {
    // `Front` keeps serving through `B` while `Db` switches, so a failback costs only when `B`
    // is down too: about as rare as the switchover, not once per stop of `P` (8.76 a year).
    let text = r#"const P: Component = { label: "p", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: primary(Db) }
const Q: Component = { label: "q", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, failback: 60s }
const A: Component = { label: "a", mtbf: 1000h, mttr: 1h, scope: "global", requires: [Db], fulfils: Front }
const B: Component = { label: "b", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Front }
const Front: Role = { label: "front", needs: 1 }
const S: Service = { label: "s", slo: 99.0, requires: [Front] }
"#;
    assert_eq!(switchovers(text), "switchover 0.02/y x 1.0 min");
    assert_eq!(
        switchovers(&text.replace("failback: 60s", "failback: 0s")),
        "switchover 0.01/y x 1.0 min"
    );
}

#[test]
fn a_zone_outage_that_stops_the_service_still_moves_the_role() {
    // `P` and the cache `X` share zone `Z`: a zone outage stops the service, so the move to `Q`
    // costs nothing, but `Q` then serves until it fails itself. With failback, `P` takes over
    // again when the zone is back, with the service up: one more failback per zone outage.
    // The exact chain (`prototype/failback/ctmc.py`): 5.56 without failback, 10.20 with it;
    // counting only the moves that cost gave 4.37 and 5.83.
    let text = r#"const Z: Zone = { label: "z", mtbf: 2000h, mttr: 1h }
const P: Component = { label: "p", mtbf: 3000h, mttr: 1h, in: Z, fulfils: primary(Db) }
const Q: Component = { label: "q", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s }
const X: Component = { label: "x", mtbf: 4000h, mttr: 1h, in: Z, fulfils: Xr }
const Xr: Role = { label: "x", needs: 1 }
const S: Service = { label: "s", slo: 99.0, requires: [Db, Xr] }
"#;
    assert_eq!(switchovers(text), "switchover 5.56/y x 1.0 min");
    assert_eq!(
        switchovers(&text.replace("switchover: 60s", "switchover: 60s, failback: 60s")),
        "switchover 10.20/y x 1.0 min"
    );
}

#[test]
fn a_standby_without_mtbf_decides_only_a_role_that_fails_back() {
    // With failback the primary serves, and only its stops are read. Without it the role can
    // end up on `Q`, whose switchovers cannot be counted.
    let text = r#"const P: Component = { label: "p", mtbf: 1000h, mttr: 1h, scope: "global", fulfils: primary(Db) }
const Q: Component = { label: "q", estimate: 99.9, scope: "global", fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, failback: 60s }
const S: Service = { label: "s", slo: 99.0, requires: [Db] }
"#;
    let term = |text: &str| {
        let (_dir, path) = fixture(text);
        let run = infracle(&["avail", &path]);
        let line = run
            .stdout
            .lines()
            .find(|l| l.contains("switchover term:"))
            .unwrap_or_else(|| panic!("no switchover term in\n{}", run.stdout))
            .to_string();
        line.trim().to_string()
    };
    assert_eq!(term(text), "switchover term:         0.00333%");
    assert_eq!(
        term(&text.replace(", failback: 60s", "")),
        "switchover term:         not decided (FailoverRateMissing: Db: Q has no mtbf)"
    );
}

#[test]
fn after_a_stop_of_every_member_the_one_that_served_last_serves_again() {
    // `P` (300h) and `Q` (3000h) share zone `Z` (1000h). A zone outage stops both; the one that
    // served before serves again once it is back, so the role stays mostly on the solid `Q`.
    // The exact chain: 5.27 a year; drawing the member again after each zone outage would give
    // 7.55.
    let text = r#"const Z: Zone = { label: "z", mtbf: 1000h, mttr: 4h }
const P: Component = { label: "p", mtbf: 300h, mttr: 1h, in: Z, fulfils: primary(Db) }
const Q: Component = { label: "q", mtbf: 3000h, mttr: 1h, in: Z, fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s }
const S: Service = { label: "s", slo: 99.0, requires: [Db] }
"#;
    assert_eq!(switchovers(text), "switchover 5.27/y x 1.0 min");
}
