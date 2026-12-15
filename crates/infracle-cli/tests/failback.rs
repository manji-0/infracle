//! Which member serves after a switchover (docs/failback.md, audit H2): without `failback` the
//! member that took over keeps serving, with it the primary takes over again once repaired. The
//! exact Markov chain in `prototype/failback/ctmc.py` checks the figures on random roles; these
//! are the audit's repros.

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
fn failback_needs_one_serving_member_and_spares() {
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
            .contains("error[InvalidClause]: `failback` has no effect: role `R`"),
        "{}",
        run.stdout
    );
}
