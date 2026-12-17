//! Switching time beyond one primary, and dependencies needed only to start
//! (docs/transitions.md): the samples' figures against the hand figures of the audit's repros,
//! and the readings of `start(X)` that random models reach too rarely.

mod common;
use common::*;

fn verify(text: &str) -> String {
    let (_dir, path) = fixture(text);
    let run = infracle(&["verify", &path]);
    run.stdout
}

fn lines_with(out: &str, part: &str) -> Vec<String> {
    out.lines()
        .filter(|l| l.contains(part))
        .map(|l| l.trim().to_string())
        .collect()
}

/// The audit's E1 and E2: 3 pods on 4 nodes, one a spare. A node with a pod dies 12.2 times a
/// year (720h + 30m apart), and each costs the 6 minutes of the reschedule: 3 nodes x 12.2 x
/// 6 min is about 220 minutes a year. A pod moved to the spare stays there (docs/failback.md,
/// P39), and the nodes are alike: each holds a pod 3/4 of the time, and its share is 3/4 of
/// what it was when the declared three always held them.
#[test]
fn a_spare_takes_a_slot_after_the_switchover() {
    let run = infracle(&["verify", &sample("transitions/k8s.infra")]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let out = run.stdout;
    assert!(out.contains("switchover 36.36/y x 6.0 min"), "{out}");
    for (event, share) in [("N1", "0.01038%"), ("N4", "0.01038%")] {
        let line = lines_with(&out, &format!("{event}  I(e)"));
        assert!(
            line[0].ends_with(&format!("switchover share   {share}")),
            "{event}: {line:?}"
        );
    }
    assert!(out.contains("meetsRto(Api, OneNode): met  (recovers at 6m by switchover of PodSlots"));
    assert!(out.contains("meetsRto(Api, SpareDies): met  (recovers at 0s"));
}

/// The audit's E1 for DNS: both regions serve, so losing either moves its users in 150 s.
#[test]
fn every_member_serving_moves_the_share_after_the_switchover() {
    let out = infracle(&["verify", &sample("transitions/activeactive.infra")]).stdout;
    assert!(
        out.contains("meetsRto(Web, LoseStackA): unmet  (recovers at 150s by switchover of Sites"),
        "{out}"
    );
    assert!(out.contains("switchover 10.74/y x 2.5 min"), "{out}");
}

/// The audit's F1 for a role: with the control plane down, the spare cannot take the pod of a
/// node that dies, so the service is down until the node is back (30 minutes, before the
/// control plane's 2 hours). The control plane down alone stops nothing.
#[test]
fn a_spare_does_not_take_over_while_a_start_target_is_down() {
    let out = infracle(&["verify", &sample("transitions/k8s.infra")]).stdout;
    assert!(out.contains("survives(Api, CpDown): met  [up]"), "{out}");
    assert!(
        out.contains("survives(Api, CpAndNode): unmet  [down]"),
        "{out}"
    );
    assert!(
        out.contains("meetsRto(Api, CpAndNode): unmet  (recovers at 30m by repair of N1"),
        "{out}"
    );
    // With the control plane back in 10 minutes, the spare takes over 6 minutes later.
    let text = std::fs::read_to_string(sample("transitions/k8s.infra"))
        .unwrap()
        .replace("mttr: 1h, maxRepair: 2h", "mttr: 1h, maxRepair: 10m");
    let out = verify(&text);
    assert!(
        out.contains("meetsRto(Api, CpAndNode): unmet  (recovers at 16m by repair of Cp via PodSlots (switchover 6m) -> ControlPlane"),
        "{out}"
    );
}

/// The audit's F1 for a component: KMS down alone stops nothing, not even the full service;
/// an instance that restarts meanwhile waits for it (4 hours), and without the outage it is
/// back in 5 minutes. KMS is not a scenario of nothing (`VacuousScenario`): a restart reads it.
#[test]
fn a_component_back_from_a_failure_waits_for_its_start_targets() {
    let run = infracle(&["verify", &sample("transitions/kms-start.infra")]);
    let out = run.stdout;
    assert!(!out.contains("VacuousScenario"), "{out}");
    assert!(
        out.contains("survives(Api, KmsDown).fullyUp(): met  [up]"),
        "{out}"
    );
    assert!(
        out.contains("meetsRto(Api, RestartNoKms): unmet  (recovers at 4h by repair of Kms via App -> App1 -> Secrets"),
        "{out}"
    );
    assert!(
        out.contains("meetsRto(Api, Restart): met  (recovers at 5m"),
        "{out}"
    );
    let diagram = infracle(&[
        "diagram",
        "--view",
        "architecture",
        &sample("transitions/kms-start.infra"),
    ])
    .stdout;
    assert!(diagram.contains("App -.->|start| Kms"), "{diagram}");
}

/// Read past a grace, a component down at 0 is back only once its start targets are: the
/// circuit, `survives` and `meetsRto` agree that the service stops after the hour.
#[test]
fn a_grace_waits_for_what_a_member_needs_to_start() {
    let text = r#"const C: Component = { label: "c", mtbf: 1000h, mttr: 5m, maxRepair: 10m, scope: "global", fulfils: R, requires: [start(K)] }
const R: Role = { label: "r" }
const Kc: Component = { label: "kms", mtbf: 1000h, mttr: 1h, maxRepair: 4h, scope: "global", fulfils: K }
const K: Role = { label: "k" }
const S: Service = { label: "s", rto: 30m, requires: [soft(R, 1h)] }
const Both: Scenario = { label: "c and kms", fails: [C, Kc] }
const Alone: Scenario = { label: "c alone", fails: [C] }
survives(S, Both)
meetsRto(S, Both)
survives(S, Alone)
meetsRto(S, Alone)
"#;
    let out = verify(text);
    assert!(out.contains("survives(S, Both): unmet  [down]"), "{out}");
    assert!(
        out.contains("meetsRto(S, Both): unmet  (recovers at 4h"),
        "{out}"
    );
    assert!(out.contains("survives(S, Alone): met  [degraded]"), "{out}");
    assert!(
        out.contains("meetsRto(S, Alone): met  (recovers at 0s"),
        "{out}"
    );
}

/// `start` needs a transition: a role without `switchover` has none, and a service never
/// starts.
#[test]
fn start_without_a_transition_is_an_error() {
    let role = r#"const A: Component = { label: "a", scope: "global", fulfils: R }
const B: Component = { label: "b", scope: "global", fulfils: R }
const K: Component = { label: "k", scope: "global", fulfils: Kr }
const Kr: Role = { label: "k" }
const R: Role = { label: "r", needs: 1, requires: [start(Kr)] }
const S: Service = { label: "s", requires: [R] }
"#;
    let (_dir, path) = fixture(role);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout
            .contains("5:52: error[InvalidClause]: `start` on role `R`"),
        "{}",
        run.stdout
    );
    let with_switchover = role.replace("needs: 1, requires", "needs: 1, switchover: 1m, requires");
    let (_dir, path) = fixture(&with_switchover);
    let run = infracle(&["check", &path]);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let service = role.replace("requires: [R] }", "requires: [R, start(Kr)] }");
    let (_dir, path) = fixture(&service);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout
            .contains("error[InvalidClause]: `requires` takes a name or `soft(Name)`"),
        "{}",
        run.stdout
    );
}
