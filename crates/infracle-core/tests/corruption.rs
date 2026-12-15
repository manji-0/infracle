//! Logical corruption (docs/corruption.md) on random models: a longer retention never raises
//! the loss or delays the recovery, a longer maxDetection never lowers the loss, and what
//! replication a corrupted role has changes neither.

use infracle_core::ids::{Basic, ComponentId, DomainId, ScenarioId, ServiceId};
use infracle_core::loss::{destroyed_components, service_loss, Loss, ServiceLoss};
use infracle_core::model::Corruption;
use infracle_core::num::Ratio;
use infracle_core::recovery::{recover, Restore, Time};
use infracle_core::{load, Checked, Model};

/// splitmix64: a seeded stream, so a failing model replays from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn between(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next() % (hi - lo + 1) as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

const INTERVALS: [&str; 4] = ["15m", "1h", "6h", "24h"];
/// In increasing order: the property raises a retention by stepping along it.
const RETENTIONS: [&str; 9] = ["30m", "1h", "2h", "4h", "7h", "12h", "24h", "30h", "48h"];
/// In increasing order.
const DETECTIONS: [&str; 5] = ["0s", "30m", "1h", "6h", "12h"];
const RESTORES: [&str; 3] = ["5m", "20m", "1h"];

/// The replication fields of `Data`.
const SYNC: &str = r#"replication: "sync""#;
const ASYNC_90S: &str = r#"replication: "async", maxLag: 90s"#;
const ASYNC_20M: &str = r#"replication: "async", maxLag: 20m"#;
const NONE: &str = r#"replication: "none""#;

/// One data role `Data` (a failover role of two to four members) whose replication fields are
/// `replication`, backups of it with a first retention that `step` raises by that many entries
/// of `RETENTIONS`, and a service that needs it. The scenario `Bad` corrupts `Data` and is
/// noticed within `detection`. The structure depends on the seed alone.
fn random_model(seed: u64, replication: &str, step: usize, detection: &str) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5851_F42D);
    let mut text = String::new();
    for r in 0..2 {
        text += &format!("const Reg{r}: Region = {{ label: \"r\" }}\n");
    }
    for z in 0..4 {
        text += &format!("const Z{z}: Zone = {{ label: \"z\", in: Reg{} }}\n", z / 2);
    }
    let place = |rng: &mut Rng| {
        if rng.chance(70) {
            format!("Z{}", rng.between(0, 3))
        } else {
            format!("Reg{}", rng.between(0, 1))
        }
    };
    let members = rng.between(2, 4);
    for m in 0..members {
        let fulfils = if m == 0 { "primary(Data)" } else { "Data" };
        text += &format!(
            "const M{m}: Component = {{ label: \"m\", type: \"db\", in: {}, fulfils: {fulfils} }}\n",
            place(&mut rng)
        );
    }
    text += &format!(
        "const Data: Role = {{ label: \"d\", needs: 1, mode: \"failover\", switchover: 30s, {replication} }}\n"
    );
    for b in 0..rng.between(1, 4) {
        let interval = INTERVALS[rng.between(0, INTERVALS.len() - 1)];
        let base = rng.between(0, RETENTIONS.len() - 1);
        let retention = RETENTIONS[(base + step).min(RETENTIONS.len() - 1)];
        let restore = RESTORES[rng.between(0, RESTORES.len() - 1)];
        text += &format!(
            "const B{b}: Component = {{ label: \"b\", type: \"s3\", backupInterval: {interval}, retention: {retention}, maxRestore: {restore}, in: {}, backsUp: Data }}\n",
            place(&mut rng)
        );
    }
    text += "const S: Service = { label: \"s\", rpo: 5m, requires: [Data] }\n";
    text += &format!(
        "const Bad: Scenario = {{ label: \"b\", maxDetection: {detection}, corrupts: [Data] }}\n"
    );
    text
}

fn load_model(seed: u64, text: &str) -> Model {
    let (model, diags) = load(vec![("m.infra".into(), text.into())]);
    Checked::new(&model, diags).unwrap_or_else(|d| panic!("seed {seed}: {d:?}\n{text}"));
    model
}

fn events(model: &Model) -> Vec<Basic> {
    (0..model.domains.len() as u32)
        .map(|i| Basic::Domain(DomainId(i)))
        .chain((0..model.components.len() as u32).map(|i| Basic::Component(ComponentId(i))))
        .collect()
}

/// What a case does besides corrupting `Data`: events that stop, and events that lose data.
struct Case {
    stops: Vec<Basic>,
    destroys: Vec<Basic>,
}

fn cases(model: &Model, seed: u64) -> Vec<Case> {
    let all = events(model);
    let mut rng = Rng(seed ^ 0xDEAD_BEEF);
    let mut pick = |most: usize| -> Vec<Basic> {
        (0..rng.between(0, most))
            .map(|_| all[rng.between(0, all.len() - 1)])
            .collect()
    };
    (0..8)
        .map(|_| Case {
            stops: pick(2),
            destroys: pick(2),
        })
        .collect()
}

fn corruption(model: &Model) -> Corruption<'_> {
    model
        .scenario(ScenarioId(0))
        .corruption()
        .expect("the model corrupts Data")
}

fn loss_of(model: &Model, case: &Case) -> ServiceLoss {
    let fails: Vec<Basic> = case.stops.iter().chain(&case.destroys).copied().collect();
    service_loss(
        model,
        ServiceId(0),
        &fails,
        &|_| Ratio::from_integer(0.into()),
        &case.destroys,
        Some(corruption(model)),
    )
}

/// When `S` is back, each stopped event taking an hour to repair.
fn recovery_of(model: &Model, case: &Case) -> Time {
    let fails: Vec<Basic> = case.stops.iter().chain(&case.destroys).copied().collect();
    let destroyed = destroyed_components(model, &case.destroys);
    let restore = |c: ComponentId| {
        model
            .component(c)
            .max_restore_hours
            .clone()
            .map_or(Time::Never, Time::At)
    };
    recover(
        model,
        ServiceId(0),
        &|b| {
            if fails.contains(&b) {
                Time::At(Ratio::from_integer(1.into()))
            } else {
                Time::zero()
            }
        },
        Some(&Restore {
            destroyed: &destroyed,
            corruption: Some(corruption(model)),
            time: &restore,
        }),
    )
    .time
}

#[test]
fn a_longer_retention_never_raises_the_loss_or_delays_the_recovery() {
    let (mut cases_run, mut loss_drops, mut recovery_drops, mut unbounded) = (0, 0, 0, 0);
    for mode in [SYNC, ASYNC_90S, NONE] {
        for seed in 0..200u64 {
            for detection in DETECTIONS {
                let models: Vec<Model> = (0..3)
                    .map(|step| load_model(seed, &random_model(seed, mode, step * 2, detection)))
                    .collect();
                for case in cases(&models[0], seed) {
                    for pair in models.windows(2) {
                        let (short, long) = (&pair[0], &pair[1]);
                        let (a, b) = (loss_of(short, &case), loss_of(long, &case));
                        assert!(
                            b.loss <= a.loss,
                            "seed {seed}, {mode}, detection {detection}: retention raises {a:?} to {b:?}\n{}",
                            random_model(seed, mode, 0, detection)
                        );
                        let (t, u) = (recovery_of(short, &case), recovery_of(long, &case));
                        assert!(
                            u <= t,
                            "seed {seed}, {mode}, detection {detection}: retention delays {t:?} to {u:?}"
                        );
                        loss_drops += usize::from(b.loss < a.loss);
                        recovery_drops += usize::from(u < t);
                        unbounded += usize::from(a.loss == Loss::Unbounded);
                        cases_run += 1;
                    }
                }
            }
        }
    }
    // The property says little unless retention often decides, in both the loss and the time.
    assert!(cases_run >= 20_000, "cases {cases_run}");
    assert!(loss_drops >= 1000, "loss drops {loss_drops}");
    assert!(recovery_drops >= 1000, "recovery drops {recovery_drops}");
    assert!(unbounded >= 1000, "unbounded {unbounded}");
}

#[test]
fn a_longer_max_detection_never_lowers_the_loss() {
    let (mut cases_run, mut loss_rises, mut recovery_rises) = (0, 0, 0);
    for mode in [SYNC, ASYNC_90S, NONE] {
        for seed in 0..200u64 {
            for step in [0, 2, 4] {
                let models: Vec<Model> = DETECTIONS
                    .iter()
                    .map(|d| load_model(seed, &random_model(seed, mode, step, d)))
                    .collect();
                for case in cases(&models[0], seed) {
                    for pair in models.windows(2) {
                        let (soon, late) = (&pair[0], &pair[1]);
                        let (a, b) = (loss_of(soon, &case), loss_of(late, &case));
                        assert!(
                            b.loss >= a.loss,
                            "seed {seed}, {mode}, retention step {step}: detection lowers {a:?} to {b:?}\n{}",
                            random_model(seed, mode, step, "0s")
                        );
                        // Fewer backups stay usable, so the recovery is no earlier either.
                        let (t, u) = (recovery_of(soon, &case), recovery_of(late, &case));
                        assert!(
                            u >= t,
                            "seed {seed}, {mode}: detection speeds {t:?} to {u:?}"
                        );
                        loss_rises += usize::from(b.loss > a.loss);
                        recovery_rises += usize::from(u > t);
                        cases_run += 1;
                    }
                }
            }
        }
    }
    assert!(cases_run >= 20_000, "cases {cases_run}");
    assert!(loss_rises >= 1000, "loss rises {loss_rises}");
    assert!(recovery_rises >= 500, "recovery rises {recovery_rises}");
}

#[test]
fn the_loss_and_recovery_of_a_corrupted_role_do_not_depend_on_its_replication() {
    let (mut cases_run, mut rollbacks) = (0, 0);
    for seed in 0..300u64 {
        for detection in ["0s", "1h", "6h"] {
            let models: Vec<Model> = [SYNC, ASYNC_90S, ASYNC_20M, NONE]
                .iter()
                .map(|mode| load_model(seed, &random_model(seed, mode, 2, detection)))
                .collect();
            for case in cases(&models[0], seed) {
                let first = loss_of(&models[0], &case);
                let time = recovery_of(&models[0], &case);
                for model in &models[1..] {
                    assert_eq!(
                        loss_of(model, &case),
                        first,
                        "seed {seed}, detection {detection}"
                    );
                    assert_eq!(
                        recovery_of(model, &case),
                        time,
                        "seed {seed}, detection {detection}"
                    );
                }
                rollbacks += usize::from(first.loss != Loss::Unbounded);
                cases_run += 1;
            }
        }
    }
    assert!(cases_run >= 5000, "cases {cases_run}");
    assert!(rollbacks >= 1000, "rollbacks {rollbacks}");
}
