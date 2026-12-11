//! `.fullyUp()` (docs/degraded.md): `survives` and `tolerates` that fail when the service is
//! `degraded`, not only when it is `down`. Assertions without it keep their verdicts.

mod common;
use common::*;

fn model() -> String {
    sample_text("degraded/degraded.infra")
}

/// A model with one app role of two VMs in two zones, `degradedBelow: 2`, and a soft cache in a
/// zone of its own, folded by its `sla` under `--basis sla`.
const SOFT: &str = r#"
module demo.soft
const Az1: Zone = { label: "zone a", mtbf: 8760h, mttr: 4h }
const Az2: Zone = { label: "zone c", mtbf: 8760h, mttr: 4h }
const Az3: Zone = { label: "zone x", mtbf: 8760h, mttr: 4h }
const Vm1: Component = { label: "app a", type: "vm", mtbf: 720h, mttr: 45m, in: Az1, fulfils: AppTier }
const Vm2: Component = { label: "app c", type: "vm", mtbf: 720h, mttr: 45m, in: Az2, fulfils: AppTier }
const Cache: Component = { label: "cache", type: "cache", sla: 99.9, mtbf: 500h, mttr: 1h, in: Az3,
  fulfils: CacheTier }
const AppTier: Role = { label: "app tier", needs: 1 }
const CacheTier: Role = { label: "cache tier", needs: 1 }
const Api: Service = { label: "api", requires: [AppTier, soft(CacheTier)] }
const LoseCache: Scenario = { label: "cache down", fails: [Cache] }
"#;

/// The sample without its own assertions.
fn declarations() -> String {
    let text = model();
    let at = text
        .find("\nsurvives(Api, LoseAz2)\n")
        .expect("the sample's checks");
    text[..at].to_string()
}

fn run(args: &[&str], text: &str) -> Run {
    let (_dir, path) = fixture(text);
    let mut all = vec![args[0], path.as_str()];
    all.extend(&args[1..]);
    infracle(&all)
}

/// The verdict the output gives the assertion written `head`: the rest of its line.
fn verdict(out: &str, head: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{head}: ")))
        .unwrap_or_else(|| panic!("no line for {head} in:\n{out}"))
        .to_string()
}

fn verify(text: &str, basis: &str) -> String {
    run(&["verify", "--basis", basis], text).stdout
}

fn with(text: &str, assertions: &[&str]) -> String {
    format!("{text}\n{}\n", assertions.join("\n"))
}

#[test]
fn survives_fully_up_is_unmet_when_the_service_is_degraded_and_met_when_it_is_up() {
    let text = with(
        &declarations(),
        &[
            "survives(Api, LoseAz2)",
            "survives(Api, LoseAz2).fullyUp()",
            "survives(Api, LoseStandby).fullyUp()",
            "survives(Api, LoseApps).fullyUp()",
        ],
    );
    let out = verify(&text, "estimate");
    assert_eq!(
        verdict(&out, "survives(Api, LoseAz2).fullyUp()"),
        "unmet  [degraded]"
    );
    assert_eq!(
        verdict(&out, "survives(Api, LoseStandby).fullyUp()"),
        "met  [up]"
    );
    assert_eq!(
        verdict(&out, "survives(Api, LoseApps).fullyUp()"),
        "unmet  [down]"
    );
    // Without `.fullyUp()` the same scenarios keep their verdicts.
    assert_eq!(verdict(&out, "survives(Api, LoseAz2)"), "met  [degraded]");
    assert!(
        out.contains("survives(Api, LoseAz2).fullyUp(): unmet  [degraded]\n  asserted at "),
        "{out}"
    );
}

#[test]
fn a_service_with_no_spare_to_lose_is_up_in_every_scenario_that_leaves_it_serving() {
    // Without `degradedBelow` a role is up as long as it serves, so `.fullyUp()` agrees with
    // plain `survives` on whether the service stands.
    let plain = declarations().edit(", degradedBelow: 2", "");
    let text = with(
        &plain,
        &[
            "survives(Api, LoseAz2).fullyUp()",
            "tolerates(Api, 1).fullyUp()",
        ],
    );
    let out = verify(&text, "estimate");
    assert_eq!(
        verdict(&out, "survives(Api, LoseAz2).fullyUp()"),
        "met  [up]"
    );
    assert_eq!(verdict(&out, "tolerates(Api, 1).fullyUp()"), "met");
}

#[test]
fn tolerates_fully_up_lists_the_events_that_cost_the_service_its_spare() {
    let text = with(
        &declarations(),
        &[
            "tolerates(Api, 1)",
            "tolerates(Api, 1).fullyUp()",
            "tolerates(Api, 0).fullyUp()",
        ],
    );
    let out = verify(&text, "estimate");
    assert_eq!(verdict(&out, "tolerates(Api, 1)"), "met");
    assert_eq!(
        verdict(&out, "tolerates(Api, 1).fullyUp()"),
        "unmet  counterexample {Az1}"
    );
    assert!(
        out.lines().any(|l| l.starts_with("  Az1 declared at ")),
        "{out}"
    );
    assert_eq!(verdict(&out, "tolerates(Api, 0).fullyUp()"), "met");
}

#[test]
fn tolerates_fully_up_counts_the_failures_the_service_survives_as_degraded() {
    // Orders is a primary and a standby with `degradedBelow: 2`: losing either is degraded.
    let text = with(
        &declarations(),
        &["tolerates(Orders, 1)", "tolerates(Orders, 1).fullyUp()"],
    );
    let out = verify(&text, "estimate");
    assert_eq!(verdict(&out, "tolerates(Orders, 1)"), "met");
    assert!(
        verdict(&out, "tolerates(Orders, 1).fullyUp()").starts_with("unmet  counterexample {"),
        "{out}"
    );
}

#[test]
fn a_soft_dependency_failure_makes_fully_up_unmet_while_plain_survives_is_met() {
    let text = with(
        SOFT,
        &[
            "survives(Api, LoseCache)",
            "survives(Api, LoseCache).fullyUp()",
            "tolerates(Api, 1)",
            "tolerates(Api, 1).fullyUp()",
        ],
    );
    let out = verify(&text, "estimate");
    assert_eq!(verdict(&out, "survives(Api, LoseCache)"), "met  [degraded]");
    assert_eq!(
        verdict(&out, "survives(Api, LoseCache).fullyUp()"),
        "unmet  [degraded]"
    );
    assert_eq!(verdict(&out, "tolerates(Api, 1)"), "met");
    assert_eq!(
        verdict(&out, "tolerates(Api, 1).fullyUp()"),
        "unmet  counterexample {Az3}"
    );
}

#[test]
fn over_combines_with_fully_up_in_either_order() {
    let text = with(
        &declarations(),
        &[
            "tolerates(Api, 1).over(\"zone\").fullyUp()",
            "tolerates(Api, 1).fullyUp().over(\"zone\")",
        ],
    );
    let out = verify(&text, "estimate");
    // Both orders read the same, and print as `.over(...)` first.
    let written = "tolerates(Api, 1).over(\"zone\").fullyUp()";
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with(&format!("{written}: ")))
        .collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!(lines[0], lines[1]);
    assert_eq!(verdict(&out, written), "unmet  counterexample {Az1}");
}

#[test]
fn over_limits_the_events_fully_up_considers() {
    // The cache has no zone, so only its own failure costs the service its soft dependency.
    let global = SOFT
        .edit(
            "const Az3: Zone = { label: \"zone x\", mtbf: 8760h, mttr: 4h }\n",
            "",
        )
        .edit("in: Az3,", "scope: \"global\",");
    let text = with(
        &global,
        &[
            "tolerates(Api, 1).fullyUp()",
            "tolerates(Api, 1).over(\"zone\").fullyUp()",
        ],
    );
    let out = verify(&text, "estimate");
    assert_eq!(
        verdict(&out, "tolerates(Api, 1).fullyUp()"),
        "unmet  counterexample {Cache}"
    );
    assert_eq!(
        verdict(&out, "tolerates(Api, 1).over(\"zone\").fullyUp()"),
        "met"
    );
}

#[test]
fn a_role_that_is_never_up_is_unmet_even_for_no_failures() {
    // `degradedBelow: 3` over 2 members: no state is up, so the empty set already keeps the
    // service from `up`.
    let text = with(
        &declarations().edit("degradedBelow: 2 }", "degradedBelow: 3 }"),
        &["tolerates(Api, 0)", "tolerates(Api, 0).fullyUp()"],
    );
    let out = verify(&text, "estimate");
    assert_eq!(verdict(&out, "tolerates(Api, 0)"), "met");
    assert_eq!(
        verdict(&out, "tolerates(Api, 0).fullyUp()"),
        "unmet  counterexample {}"
    );
}

#[test]
fn the_exit_code_follows_the_verdict() {
    let declarations = declarations();
    let code = |check: &str| run(&["verify"], &with(&declarations, &[check])).code;
    assert_eq!(code("survives(Api, LoseStandby).fullyUp()"), 0);
    assert_eq!(code("survives(Api, LoseAz2).fullyUp()"), 1);
    assert_eq!(code("survives(Api, LoseAz2)"), 0);
}

#[test]
fn under_the_sla_basis_a_folded_role_with_spare_is_not_decided() {
    // Orders reads `Database`, which its `sla` folds into one event: it never loses a member
    // there, so a plain read says `up` for a scenario that cannot touch the role.
    let text = with(
        &declarations(),
        &[
            "survives(Orders, LoseApps)",
            "survives(Orders, LoseApps).fullyUp()",
        ],
    );
    let out = verify(&text, "sla");
    assert_eq!(verdict(&out, "survives(Orders, LoseApps)"), "met  [up]");
    let reason = "not decided (DegradedBelowUnderSla: Database folded by its sla)";
    assert_eq!(
        verdict(&out, "survives(Orders, LoseApps).fullyUp()"),
        reason
    );
    // The warning of the plain checks is still printed.
    assert!(out.contains("warning[DegradedBelowUnderSla]"), "{out}");
}

#[test]
fn under_the_sla_basis_a_check_that_does_not_read_the_folded_role_is_decided() {
    let text = with(
        &declarations(),
        &[
            "survives(Api, LoseStandby).fullyUp()",
            "survives(Api, LoseApps).fullyUp()",
        ],
    );
    let out = verify(&text, "sla");
    assert_eq!(
        verdict(&out, "survives(Api, LoseStandby).fullyUp()"),
        "met  [up]"
    );
    assert_eq!(
        verdict(&out, "survives(Api, LoseApps).fullyUp()"),
        "unmet  [down]"
    );
}

#[test]
fn under_the_sla_basis_an_absorbed_event_is_vacuous_before_the_spare_is_looked_at() {
    // `LoseAz1` is hidden from Orders by the `Database` contract, and the contract also folds
    // the spare: the first reason shown is the vacuous one.
    let text = with(&declarations(), &["survives(Orders, LoseAz1).fullyUp()"]);
    let out = verify(&text, "sla");
    assert_eq!(
        verdict(&out, "survives(Orders, LoseAz1).fullyUp()"),
        "not decided (VacuousUnderSla: Az1 absorbed by Database)"
    );
}

#[test]
fn an_event_only_a_soft_edge_hides_is_vacuous_for_fully_up_and_not_for_plain_tolerates() {
    // `Cache` has an `sla`, so under --basis sla it folds zone `Az3`. Only the soft edge
    // reaches it: the plain check never reads it, `.fullyUp()` does.
    let text = with(
        SOFT,
        &[
            "tolerates(Api, 1).over(\"zone\")",
            "tolerates(Api, 1).over(\"zone\").fullyUp()",
        ],
    );
    let out = verify(&text, "sla");
    assert_eq!(verdict(&out, "tolerates(Api, 1).over(\"zone\")"), "met");
    assert_eq!(
        verdict(&out, "tolerates(Api, 1).over(\"zone\").fullyUp()"),
        "not decided (VacuousUnderSla: Az3 absorbed by Cache)"
    );
}

fn errors(text: &str) -> Vec<String> {
    let out = run(&["check"], text);
    assert_eq!(out.code, 1, "{}", out.stdout);
    out.stdout
        .lines()
        .filter_map(|l| l.split_once(": error[").map(|(_, rest)| rest.to_string()))
        .collect()
}

#[test]
fn fully_up_on_the_other_checks_is_an_unknown_method() {
    let text = with(
        &declarations(),
        &[
            "meetsRto(Api, LoseAz2).fullyUp()",
            "meetsRpo(Api, LoseAz2).fullyUp()",
            "resistsCompromise(Vm1, 1).fullyUp()",
        ],
    );
    let errs = errors(&text);
    assert!(
        errs.iter()
            .filter(|e| e.starts_with("UnknownMethod]"))
            .count()
            >= 3,
        "{errs:?}"
    );
    assert!(
        errs.contains(&"UnknownMethod]: `meetsRto` has no method `.fullyUp`".to_string()),
        "{errs:?}"
    );
}

#[test]
fn fully_up_given_twice_or_with_arguments_is_an_error() {
    let twice = with(
        &declarations(),
        &["survives(Api, LoseAz2).fullyUp().fullyUp()"],
    );
    assert_eq!(
        errors(&twice),
        ["InvalidClause]: `.fullyUp` is given twice"]
    );
    let twice = with(
        &declarations(),
        &["tolerates(Api, 1).fullyUp().over(\"zone\").fullyUp()"],
    );
    assert_eq!(
        errors(&twice),
        ["InvalidClause]: `.fullyUp` is given twice"]
    );
    let args = with(&declarations(), &["survives(Api, LoseAz2).fullyUp(1)"]);
    assert_eq!(
        errors(&args),
        ["BadArity]: `fullyUp` takes 0 argument(s), found 1"]
    );
}

#[test]
fn a_model_with_fully_up_assertions_checks_clean() {
    let text = with(
        &declarations(),
        &[
            "survives(Api, LoseAz2).fullyUp()",
            "tolerates(Api, 1).over(\"zone\").fullyUp()",
        ],
    );
    let out = run(&["check"], &text);
    assert_eq!(out.code, 0, "{}", out.stdout);
}

/// Audit H1: the primary P loses its soft log while the standby Q is intact and idle. P still
/// serves, degraded, so the role is degraded: Q being up does not lift it. Read through a grace
/// longer than the switchover, the role keeps its primary as well.
#[test]
fn an_idle_standby_does_not_hide_a_degraded_primary() {
    let text = r#"
module t.mask
const LogA: Component = { label: "audit log a", estimate: 99, scope: "global", fulfils: LogsA }
const LogB: Component = { label: "audit log b", estimate: 99, scope: "global", fulfils: LogsB }
const P: Component = { label: "db primary", estimate: 99.9, scope: "global", fulfils: primary(Db), requires: [soft(LogsA)] }
const Q: Component = { label: "db standby", estimate: 99.9, scope: "global", fulfils: Db, requires: [soft(LogsB)] }
const LogsA: Role = { label: "logs a", needs: 1 }
const LogsB: Role = { label: "logs b", needs: 1 }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s }
const S: Service = { label: "s", requires: [Db] }
const LoseLogA: Scenario = { label: "primary's audit log down", fails: [LogA] }
const LoseBoth: Scenario = { label: "primary's log and the primary down", fails: [LogA, P] }
survives(S, LoseLogA).fullyUp()
survives(S, LoseBoth).fullyUp()
tolerates(S, 1).fullyUp()
"#;
    for text in [
        text.to_string(),
        text.replace("requires: [Db]", "requires: [soft(Db, 5m)]"),
    ] {
        for basis in ["estimate", "sla"] {
            let out = verify(&text, basis);
            assert_eq!(
                verdict(&out, "survives(S, LoseLogA).fullyUp()"),
                "unmet  [degraded]",
                "{basis}\n{out}"
            );
            // With P down too, Q takes over: more failures, a higher level.
            assert_eq!(
                verdict(&out, "survives(S, LoseBoth).fullyUp()"),
                "met  [up]",
                "{basis}\n{out}"
            );
            assert_eq!(
                verdict(&out, "tolerates(S, 1).fullyUp()"),
                "unmet  counterexample {LogA}",
                "{basis}\n{out}"
            );
            // `estimate` only: no part has an `sla`. 99% of the time LogA is up.
            if basis == "estimate" {
                assert!(out.contains("fully up:                98.99990%"), "{out}");
            }
        }
    }
}
