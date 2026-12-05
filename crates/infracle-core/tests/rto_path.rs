//! The chain that explains a recovery time ends, also when a backup's hard dependency leads
//! back to the role it restores (docs/rto.md). Its own file: a hang allocates without bound,
//! so the process should end as soon as the watchdog gives up.

use infracle_core::ids::{Basic, ServiceId};
use infracle_core::model::Node;
use infracle_core::num::ratio;
use infracle_core::recovery::{judge, End, Judgement, Time};
use infracle_core::{load, Checked};
use std::sync::mpsc;
use std::time::Duration;

/// `C2` is a member of `R0` and a standby of `R3`. `B0` backs up `R3` but requires `R0`, so
/// restoring `R3` waits on `R0`, whose members `C2` and `C4` are both back at 1h.
const MODEL: &str = r#"const Reg: Region = { label: "r" }
const Z: Zone = { label: "z", in: Reg }
const C2: Component = { label: "c", type: "vm", maxRepair: 20s, in: Z, fulfils: [R0, R3] }
const C3: Component = { label: "c", type: "vm", in: Z, fulfils: [primary(R3)] }
const C4: Component = { label: "c", type: "vm", maxRepair: 1h, in: Z, fulfils: [R0] }
const B0: Component = { label: "b", type: "s3", maxRestore: 0s, backupInterval: 3h, retention: 7h, requires: [R0], in: Z, backsUp: R3 }
const R0: Role = { label: "r", needs: 1 }
const R3: Role = { label: "r", needs: 1, mode: "failover", switchover: 1m, replication: "none" }
const S: Service = { label: "s", requires: [R0], rto: 2h }
const Corrupt: Scenario = { label: "c", maxDetection: 0s, corrupts: [R3], fails: [C2, C4] }
"#;

#[test]
fn a_restore_that_waits_on_a_member_of_its_role_explains_its_time() {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (model, diags) = load(vec![("m.infra".into(), MODEL.into())]);
        Checked::new(&model, diags).expect("the model checks");
        let node = |name: &str| model.lookup(name).expect(name);
        let component = |name: &str| match node(name) {
            Node::Component(c) => c,
            other => panic!("{name} is {other:?}"),
        };
        let scenario = model.scenarios.first().expect("one scenario");
        let verdict = judge(
            &model,
            ServiceId(0),
            &scenario.fails,
            &[],
            scenario.corruption(),
            &ratio(2, 1),
        );
        let Judgement::Met { recovery, .. } = verdict else {
            panic!("not met: {verdict:?}");
        };
        let steps: Vec<Node> = recovery.path.steps.iter().map(|s| s.node).collect();
        // C2 waits for the restore of R3 from B0. B0 waits for R0, which cannot count on C2
        // while C2 waits for that restore, so it waits for C4.
        let expected = ["S", "R0", "C2", "B0", "R0", "C4"].map(node).to_vec();
        tx.send((
            recovery.time == Time::At(ratio(1, 1)),
            steps == expected,
            recovery.path.end == End::Repair(Basic::Component(component("C4"))),
            format!("{recovery:?}"),
        ))
        .unwrap();
    });
    let (time, steps, end, debug) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("judge returns within 5s");
    assert!(time && steps && end, "{debug}");
}
