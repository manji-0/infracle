//! A raised `Stop` gives every check `not decided` and nothing else (docs/lsp.md, stage 3):
//! the availability, a property's search and a compromise check, each reached by its own
//! `stopping`, and a `cannot` and a set block, through the `Stop` `permissions::analyse` takes.

use infracle_core::compromise::{Attack, CompromiseVerdict, DEFAULT_MAX_SET, STOPPED};
use infracle_core::permissions::{analyse, CannotVerdict};
use infracle_core::stop::Stop;
use infracle_core::temporal::{Config, PropertyVerdict, Temporal};
use infracle_core::{load, Analysis, Basis, Bounds, Checked, Model, NotDecided};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn sample(path: &str) -> Model {
    let full = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&full).unwrap();
    let (model, diags) = load(vec![(path.to_string(), text)]);
    assert!(!infracle_core::diag::has_errors(&diags), "{diags:?}");
    model
}

fn raised() -> Stop {
    Stop::new(None, Arc::new(AtomicBool::new(true)))
}

#[test]
fn a_raised_stop_leaves_the_availability_and_the_properties_not_decided() {
    let model = sample("samples/metrics/shop.infra");
    let checked = Checked::new(&model, Vec::new()).unwrap();
    let s = model.service_ids().next().unwrap();
    let free = Analysis::new(&checked, Basis::Estimate, Bounds::default());
    assert!(free.avail(s).only().availability.is_ok());
    let stopped = Analysis::new(&checked, Basis::Estimate, Bounds::default()).stopping(raised());
    assert_eq!(
        stopped.avail(s).only().availability,
        Err(NotDecided::Stopped)
    );

    assert!(!model.properties.is_empty());
    let temporal = Temporal::new(&checked).stopping(raised());
    for i in 0..model.properties.len() {
        assert_eq!(
            temporal.verify(i, Config::default()).verdict,
            PropertyVerdict::Stopped
        );
    }
}

#[test]
fn a_raised_stop_leaves_every_cannot_not_decided_and_a_free_one_decides_them() {
    for name in ["escalation", "duties"] {
        stops_every_cannot(&sample(&format!("samples/permissions/{name}.infra")));
    }
}

fn stops_every_cannot(model: &Model) {
    assert!(!model.cannot.is_empty());
    let free = analyse(model, false, false, &Stop::never());
    assert_eq!(free.checks.len(), model.cannot.len());
    assert!(free
        .checks
        .iter()
        .all(|c| c.verdict != CannotVerdict::Stopped));
    let stopped = analyse(model, false, false, &raised());
    assert_eq!(stopped.checks.len(), model.cannot.len());
    for (i, c) in stopped.checks.iter().enumerate() {
        assert_eq!((c.check, &c.verdict), (i, &CannotVerdict::Stopped));
    }
    // The set blocks too: a block that is not decided prints no line of its own.
    let blocks = analyse(model, true, false, &raised());
    assert_eq!(blocks.blocks.len(), model.permission_sets.len());
    assert!(blocks.blocks.iter().all(|b| b.reach.is_err()));
}

#[test]
fn a_raised_stop_leaves_every_compromise_check_not_decided() {
    let model = sample("samples/compromise/shop.infra");
    assert!(!model.compromise.is_empty());
    let free = Attack::new(&model).reports(DEFAULT_MAX_SET);
    assert!(free
        .iter()
        .all(|r| !matches!(r.verdict, CompromiseVerdict::NotDecided(_))));
    for r in Attack::new(&model)
        .stopping(raised())
        .reports(DEFAULT_MAX_SET)
    {
        assert_eq!(r.verdict, CompromiseVerdict::NotDecided(STOPPED));
        assert!(r.sets.is_empty());
    }
}

#[test]
fn a_raised_stop_leaves_every_joined_check_not_decided_and_a_free_one_decides_them() {
    let text = r#"const Internet: Network = { label: "i" }
const Open: Firewall = { label: "o", allowsAll: true }
const Web: Component = { label: "w", type: "vm", attaches: [Internet], guardedBy: [Open], runsAs: [Ops] }
const Db: Component = { label: "d", type: "s3" }
const Ops: PermissionSet = { label: "o", allow: [delete(Db)], trusts: [] }
const Nobody: PermissionSet = { label: "n", trusts: [] }
resistsCompromise(Db, 1).withPermissions()
cannot(Nobody, "delete", Db).from(Internet).withFootholds(1)
cannot("*", "delete", Db).withFootholds(1)
"#;
    let (model, _) = load(vec![("joined.infra".to_string(), text.to_string())]);
    let free = Attack::new(&model).reports(DEFAULT_MAX_SET);
    assert_eq!(free[0].verdict, CompromiseVerdict::Unmet);
    let stopped = Attack::new(&model)
        .stopping(raised())
        .reports(DEFAULT_MAX_SET);
    assert_eq!(stopped[0].verdict, CompromiseVerdict::NotDecided(STOPPED));
    assert!(stopped[0].sets.is_empty() && stopped[0].chain.is_empty());
    let free = analyse(&model, false, false, &Stop::never());
    let unmet = |v: &CannotVerdict| matches!(v, CannotVerdict::Unmet { .. });
    assert!(free.checks.len() == 2 && free.checks.iter().all(|c| unmet(&c.verdict)));
    let stopped = analyse(&model, false, false, &raised());
    assert!(stopped
        .checks
        .iter()
        .all(|c| c.verdict == CannotVerdict::Stopped));
}
