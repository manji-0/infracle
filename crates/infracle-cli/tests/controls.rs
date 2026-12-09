//! Negative controls: a missing figure, a missing failover rate, a `requires` cycle, a state
//! cap and a failure event that a contract folded out of the circuit must each fail closed.
//! A verdict of `met` for any of them would be a bug.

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
        "sla: 99.95, estimate: 99.95, fulfils: Payment",
        "sla: 99.95, fulfils: Payment",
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
        "type: \"rdbms\", mtbf: 2000h, mttr: 1h, in: Az1",
        "type: \"rdbms\", estimate: 99.95, in: Az1",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["avail", &path]);
    let availability = line(&run.stdout, "availability (exact):");
    assert!(
        availability.ends_with('%'),
        "availability still prints: {availability}"
    );
    assert_eq!(
        line(&run.stdout, "switchover term:"),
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
const C: Component = { label: "c", type: "vm", scope: "global", estimate: 99, fulfils: R1 }
const R1: Role = { label: "r1", needs: 1, requires: [R2] }
const R2: Role = { label: "r2", needs: 1, requires: [R1] }
const S: Service = { label: "s", slo: 99, requires: [R1] }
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
const C: Component = { label: "c", type: "vm", scope: "global", estimate: 99, fulfils: R,
  requires: [R] }
const R: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", slo: 99, requires: [R] }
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
    let text = r#"const Az1: Zone = { label: "a" }
const Db1: Component = { label: "d1", type: "vm", in: Az1, fulfils: primary(Db) }
const Db2: Component = { label: "d2", type: "vm", in: Az1, fulfils: Db }
const Db: Role = { label: "db", needs: 2, mode: "failover", switchover: 1m }
const S: Service = { label: "s", requires: [Db] }

const P: Property = { label: "p", holds: singleActive(Nope) }
"#;
    let (_dir, path) = fixture(text);
    for command in ["check", "verify"] {
        let run = infracle(&[command, &path]);
        assert!(
            run.stdout
                .contains(&format!("{path}:4:7: error[FailoverNeedsOne]")),
            "{command}: {}",
            run.stdout
        );
        assert!(
            run.stdout
                .contains(&format!("{path}:7:55: error[UnknownReference]")),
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

/// Two components under contract, one per zone. `--basis sla` folds each zone into its
/// component, so a zone failure has nothing to act on. Every sla figure is present and no
/// service has an slo, so only the assertions can make the run undecided.
const CONTRACT_PER_ZONE: &str = r#"
const Az1: Zone = { label: "a", mtbf: 8760h, mttr: 4h }
const Az2: Zone = { label: "b", mtbf: 8760h, mttr: 4h }
const A1: Component = { label: "a1", type: "vm", sla: 99.9, estimate: 99.9, in: Az1, fulfils: Web }
const A2: Component = { label: "a2", type: "vm", sla: 99.9, estimate: 99.9, in: Az2, fulfils: Web }
const Web: Role = { label: "web", needs: 1 }
const S: Service = { label: "s", requires: [Web] }
const LoseAz1: Scenario = { label: "zone a is gone", fails: [Az1] }
survives(S, LoseAz1)
tolerates(S, 1).over("zone")
tolerates(S, 1)
"#;

fn assertion_lines(out: &str) -> Vec<&str> {
    out.lines()
        .filter(|l| l.starts_with("survives(") || l.starts_with("tolerates("))
        .collect()
}

#[test]
fn a_zone_folded_into_a_contract_is_not_decided_under_sla() {
    let (_dir, path) = fixture(CONTRACT_PER_ZONE);
    let sla = infracle(&["verify", &path, "--basis", "sla"]);
    assert_eq!(
        assertion_lines(&sla.stdout),
        [
            "survives(S, LoseAz1): not decided (VacuousUnderSla: Az1 absorbed by A1)",
            "tolerates(S, 1).over(\"zone\"): not decided (VacuousUnderSla: Az1 absorbed by A1; Az2 absorbed by A2)",
            "tolerates(S, 1): not decided (VacuousUnderSla: Az1 absorbed by A1; Az2 absorbed by A2)",
        ],
        "{}",
        sla.stdout
    );
    assert_eq!(sla.code, 2, "not decided and nothing unmet: {}", sla.stdout);
    // Without the contracts the same assertions are decided.
    let estimate = infracle(&["verify", &path]);
    assert_eq!(
        assertion_lines(&estimate.stdout),
        [
            "survives(S, LoseAz1): met  [up]",
            "tolerates(S, 1).over(\"zone\"): met",
            "tolerates(S, 1): met",
        ],
        "{}",
        estimate.stdout
    );
}

/// Web is two contracted components in Az1. Db is two plain components, one per zone, so Az1
/// stays in the sla circuit through `B1` although the contracts on `A1` and `A2` hide what Az1
/// does to Web. Estimate says a zone-1 loss stops S; sla still holds Az1, yet calling it
/// `met` would be wrong.
const ZONE_HELD_BY_ANOTHER_PATH: &str = r#"
const Az1: Zone = { label: "a", mtbf: 8760h, mttr: 4h }
const Az2: Zone = { label: "b", mtbf: 8760h, mttr: 4h }
const A1: Component = { label: "a1", type: "vm", sla: 99.9, estimate: 99.9, in: Az1, fulfils: Web }
const A2: Component = { label: "a2", type: "vm", sla: 99.9, estimate: 99.9, in: Az1, fulfils: Web }
const B1: Component = { label: "b1", type: "vm", estimate: 99.9, in: Az1, fulfils: Db }
const B2: Component = { label: "b2", type: "vm", estimate: 99.9, in: Az2, fulfils: Db }
const Web: Role = { label: "web", needs: 1 }
const Db: Role = { label: "db", needs: 1 }
const S: Service = { label: "s", requires: [Web, Db] }
const LoseAz1: Scenario = { label: "zone a is gone", fails: [Az1] }
survives(S, LoseAz1)
tolerates(S, 1).over("zone")
"#;

#[test]
fn a_zone_still_in_the_circuit_by_another_path_is_still_absorbed() {
    let (_dir, path) = fixture(ZONE_HELD_BY_ANOTHER_PATH);
    let events = infracle(&["avail", &path, "--basis", "sla"]);
    assert!(
        line(&events.stdout, "basic events:").contains("Az1"),
        "the premise: Az1 is still a basic event under sla\n{}",
        events.stdout
    );
    let estimate = infracle(&["verify", &path]);
    assert_eq!(
        assertion_lines(&estimate.stdout),
        [
            "survives(S, LoseAz1): unmet  [down]",
            "tolerates(S, 1).over(\"zone\"): unmet  counterexample {Az1}",
        ]
    );
    let sla = infracle(&["verify", &path, "--basis", "sla"]);
    assert_eq!(
        assertion_lines(&sla.stdout),
        [
            "survives(S, LoseAz1): not decided (VacuousUnderSla: Az1 absorbed by A1, A2)",
            "tolerates(S, 1).over(\"zone\"): not decided (VacuousUnderSla: Az1 absorbed by A1, A2)",
        ],
        "{}",
        sla.stdout
    );
}

/// Contracts on components that carry no placement fold nothing away, and the zones live in
/// plain components. Nothing is absorbed, so the sla verdicts stand.
const NOTHING_ABSORBED: &str = r#"
const Az1: Zone = { label: "a", mtbf: 8760h, mttr: 4h }
const Az2: Zone = { label: "b", mtbf: 8760h, mttr: 4h }
const Edge: Component = { label: "edge", type: "lb", scope: "global", sla: 99.99, fulfils: Ingress }
const V1: Component = { label: "v1", type: "vm", estimate: 99.9, in: Az1, fulfils: Web }
const V2: Component = { label: "v2", type: "vm", estimate: 99.9, in: Az2, fulfils: Web }
const Ingress: Role = { label: "ingress", needs: 1 }
const Web: Role = { label: "web", needs: 1 }
const S: Service = { label: "s", requires: [Ingress, Web] }
const LoseAz1: Scenario = { label: "zone a is gone", fails: [Az1] }
survives(S, LoseAz1)
tolerates(S, 1).over("zone")
"#;

#[test]
fn an_sla_model_where_nothing_is_absorbed_still_gives_met() {
    let (_dir, path) = fixture(NOTHING_ABSORBED);
    let run = infracle(&["verify", &path, "--basis", "sla"]);
    assert_eq!(
        assertion_lines(&run.stdout),
        [
            "survives(S, LoseAz1): met  [up]",
            "tolerates(S, 1).over(\"zone\"): met",
        ],
        "{}",
        run.stdout
    );
}

/// A zone no service depends on is irrelevant under both bases. That is
/// `VacuousScenario`'s business, not a contract's, so the verdict stays `met`.
#[test]
fn an_event_irrelevant_under_both_bases_is_not_vacuity_under_sla() {
    let text = format!(
        "{CONTRACT_PER_ZONE}{}",
        r#"
const Az3: Zone = { label: "c", mtbf: 8760h, mttr: 4h }
const Idle: Component = { label: "idle", type: "vm", sla: 99.9, estimate: 99.9, in: Az3,
  fulfils: Spare }
const Spare: Role = { label: "spare", needs: 1 }
const LoseAz3: Scenario = { label: "zone c is gone", fails: [Az3] }
survives(S, LoseAz3)
"#
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["verify", &path, "--basis", "sla"]);
    assert!(
        assertion_lines(&run.stdout).contains(&"survives(S, LoseAz3): met  [up]"),
        "{}",
        run.stdout
    );
}

/// A role's contract covers its members and their placement, not what the members require
/// (P30, audit B2).
const CONTRACT_OVER_MEMBERS_THAT_REQUIRE: &str = r#"module t
const Az1: Zone = { label: "a", estimate: 99.9 }
const Az2: Zone = { label: "b", estimate: 99.9 }
const A1: Component = { label: "a1", type: "vm", estimate: 99.9, in: Az1, fulfils: Web, requires: [Db] }
const A2: Component = { label: "a2", type: "vm", estimate: 99.9, in: Az2, fulfils: Web, requires: [Db] }
const Web: Role = { label: "web", needs: 1, sla: 99.99 }
const D1: Component = { label: "d1", type: "db", sla: 99.5, estimate: 99.5, scope: "global", fulfils: Db }
const Db: Role = { label: "db", needs: 1 }
const S: Service = { label: "s", requires: [Web] }
const LoseDb: Scenario = { label: "the database is gone", fails: [D1] }
const LoseAz1: Scenario = { label: "zone a is gone", fails: [Az1] }
survives(S, LoseDb)
survives(S, LoseAz1)
"#;

#[test]
fn what_the_members_of_a_folded_role_require_stays_under_sla() {
    let (_dir, path) = fixture(CONTRACT_OVER_MEMBERS_THAT_REQUIRE);
    let avail = infracle(&["avail", &path, "--basis", "sla"]);
    assert_eq!(
        line(&avail.stdout, "basic events:"),
        "2: D1, Web",
        "{}",
        avail.stdout
    );
    // 99.99% x 99.5%
    assert_eq!(line(&avail.stdout, "availability (exact):"), "99.49005%");
    let verify = infracle(&["verify", &path, "--basis", "sla"]);
    assert_eq!(
        assertion_lines(&verify.stdout),
        [
            "survives(S, LoseDb): unmet  [down]",
            "survives(S, LoseAz1): not decided (VacuousUnderSla: Az1 absorbed by Web)",
        ],
        "{}",
        verify.stdout
    );
}
