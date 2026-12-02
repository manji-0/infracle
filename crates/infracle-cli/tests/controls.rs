//! Negative controls: a missing figure, a missing failover rate, a `requires` cycle and a
//! state cap must each fail closed. A verdict of `met` for any of them would be a bug.

mod common;
use common::*;

fn edit(sample_name: &str, from: &str, to: &str) -> String {
    let text = sample_text(sample_name);
    assert!(text.contains(from), "{from:?} is not in {sample_name}");
    text.replace(from, to)
}

fn line<'a>(out: &'a str, label: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` line in:\n{out}"))
        .trim()
}

#[test]
fn a_missing_estimate_is_not_decided() {
    let text = edit(
        "checkout/checkout-fixed.infra",
        "scope external  sla 99.95  estimate 99.95",
        "scope external  sla 99.95",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["avail", &path]);
    assert_eq!(
        line(&run.stdout, "availability (exact):"),
        "not decided (no figure for PayGw)"
    );
    assert!(line(&run.stdout, "slo ").contains(": not decided (no figure for PayGw)"));
    assert_eq!(run.code, 2, "{}", run.stdout);
}

#[test]
fn a_failover_primary_without_mtbf_is_not_decided() {
    let text = edit(
        "checkout/checkout-fixed.infra",
        "type rdbms               mtbf \"2000h\" mttr \"1h\"\ncomponent Db2",
        "type rdbms               estimate 99.95\ncomponent Db2",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["avail", &path]);
    let availability = line(&run.stdout, "availability (exact):");
    assert!(
        availability.ends_with('%'),
        "availability still prints: {availability}"
    );
    assert_eq!(
        line(&run.stdout, "failover rto term:"),
        "not decided (FailoverRateMissing: Database: Db1 has no mtbf)"
    );
    assert!(
        line(&run.stdout, "slo ").contains(": not decided (FailoverRateMissing"),
        "{}",
        run.stdout
    );
    assert_eq!(run.code, 2, "{}", run.stdout);
}

const CYCLE: &str = r#"
component C "c" type vm scope global estimate 99
role R1 "r1" needs 1
role R2 "r2" needs 1
fulfils(C, R1)
requires(R1, R2)
requires(R2, R1)
service S "s" slo 99
requires(S, R1)
"#;

#[test]
fn a_requires_cycle_is_an_error() {
    let (_dir, path) = fixture(CYCLE);
    for command in ["check", "avail", "verify"] {
        let run = infracle(&[command, &path]);
        assert!(
            run.stdout.contains("error[RequiresCycle]: R1 -> R2 -> R1"),
            "{command}: {}",
            run.stdout
        );
        assert_eq!(run.code, 1, "{command}");
        assert!(
            !run.stdout.contains("availability (exact)"),
            "no number is computed"
        );
    }
}

#[test]
fn a_component_that_requires_its_own_role_is_a_cycle() {
    let text = r#"
component C "c" type vm scope global estimate 99
role R "r" needs 1
fulfils(C, R)
requires(C, R)
service S "s" slo 99
requires(S, R)
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout.contains("error[RequiresCycle]"),
        "{}",
        run.stdout
    );
    assert_eq!(run.code, 1);
}

#[test]
fn a_bdd_node_cap_gives_not_decided() {
    let path = format!("{}.infra", sample("checkout/checkout-fixed"));
    let run = infracle(&["avail", &path, "--bdd-nodes", "8"]);
    assert_eq!(
        line(&run.stdout, "availability (exact):"),
        "not decided (BDD node cap 8 exceeded)"
    );
    assert_eq!(run.code, 2, "{}", run.stdout);
    let run = infracle(&["cuts", &path, "--bdd-nodes", "8"]);
    assert!(run
        .stdout
        .contains("minimal cut sets: not decided (BDD node cap 8 exceeded)"));
    assert_eq!(run.code, 2);
}

#[test]
fn a_basis_without_figures_is_not_decided_not_one() {
    let path = format!("{}.infra", sample("shared-zone/shared-zone"));
    let run = infracle(&["avail", &path, "--basis", "sla"]);
    assert_eq!(
        line(&run.stdout, "availability (exact):"),
        "not decided (no figure for Az1, Vm1, Vm2)"
    );
    assert_eq!(run.code, 2);
    let run = infracle(&["verify", &path, "--basis", "sla"]);
    assert!(run
        .stdout
        .contains("tolerates(Api, 1): unmet  counterexample {Az1}"));
    assert_eq!(run.code, 1, "an unmet assertion outranks not decided");
}

fn property_lines(out: &str) -> Vec<&str> {
    out.lines().filter(|l| l.starts_with("property ")).collect()
}

#[test]
fn a_state_cap_gives_not_decided_not_met() {
    let path = format!("{}.infra", sample("failover/failover-fenced"));
    let run = infracle(&["verify", &path, "--state-cap", "3"]);
    assert_eq!(
        property_lines(&run.stdout),
        [
            "property NoSplitBrain: not decided (state cap 3 reached)  [3 states]",
            "property DbSelfHeals: not decided (state cap 3 reached)  [3 states]"
        ]
    );
    assert_eq!(run.code, 2, "{}", run.stdout);
    let run = infracle(&["verify", &path, "--state-cap", "16"]);
    assert_eq!(
        property_lines(&run.stdout),
        [
            "property NoSplitBrain: met  [16 states]",
            "property DbSelfHeals: met  [16 states]"
        ],
        "a graph of exactly the cap is complete"
    );
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn a_counterexample_inside_the_cap_is_a_verdict_and_outranks_not_decided() {
    let path = format!("{}.infra", sample("failover/failover"));
    let run = infracle(&["verify", &path, "--state-cap", "16"]);
    assert_eq!(
        property_lines(&run.stdout),
        [
            "property NoSplitBrain: unmet  [16 states]",
            "property DbSelfHeals: not decided (state cap 16 reached)  [16 states]"
        ]
    );
    assert_eq!(run.code, 1, "{}", run.stdout);
}

#[test]
fn the_failure_budget_flag_sets_the_default_and_a_property_keeps_its_own() {
    let path = format!("{}.infra", sample("failover/failover"));
    let run = infracle(&["verify", &path, "--faults", "2"]);
    assert_eq!(
        property_lines(&run.stdout),
        [
            "property NoSplitBrain: unmet  [108 states]",
            "property DbSelfHeals: met  [17 states]"
        ],
        "DbSelfHeals says .faults(1)"
    );
    let run = infracle(&["verify", &path, "--faults", "0"]);
    assert_eq!(
        property_lines(&run.stdout),
        [
            "property NoSplitBrain: met  [1 states]",
            "property DbSelfHeals: met  [17 states]"
        ]
    );
}

#[test]
fn property_errors_are_reported_with_locations_and_no_property_runs() {
    let text = r#"domain Az1 "a" level zone
component Db1 "d1" type vm
component Db2 "d2" type vm
placed(Db1, Az1)
placed(Db2, Az1)
role Db "db" needs 2 mode failover rto "1m"
fulfils(Db1, Db).primary()
fulfils(Db2, Db)
service S "s"
requires(S, Db)

property P "p"
  single_active(Nope)
"#;
    let (_dir, path) = fixture(text);
    for command in ["check", "verify"] {
        let run = infracle(&[command, &path]);
        assert!(
            run.stdout
                .contains(&format!("{path}:6:6: error[FailoverNeedsOne]")),
            "{command}: {}",
            run.stdout
        );
        assert!(
            run.stdout
                .contains(&format!("{path}:13:17: error[UnknownReference]")),
            "{command}: {}",
            run.stdout
        );
        assert!(property_lines(&run.stdout).is_empty(), "{command}");
        assert_eq!(run.code, 1, "{command}");
    }
}

#[test]
fn properties_ignore_the_basis_because_a_contract_would_fold_the_failover_role() {
    let path = format!("{}.infra", sample("failover/failover-checkout"));
    let estimate = infracle(&["verify", &path]);
    let sla = infracle(&["verify", &path, "--basis", "sla"]);
    assert_eq!(
        property_lines(&sla.stdout),
        property_lines(&estimate.stdout)
    );
    assert_eq!(property_lines(&sla.stdout).len(), 2);
}
