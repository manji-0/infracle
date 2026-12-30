//! Data loss (docs/rpo.md) on random models: destroying more never lowers the loss, except
//! where an async standby is destroyed and the primary then waits for repair; and a sync role
//! never loses more than the same role with any lag.

use infracle_core::ids::{Basic, ComponentId, DomainId, ServiceId};
use infracle_core::loss::{service_loss, Loss, Rule, ServiceLoss};
use infracle_core::model::Replication;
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
const LAGS: [&str; 4] = ["0s", "5s", "90s", "20m"];

/// The replication fields of `Data`.
const SYNC: &str = r#"replication: "sync""#;
const ASYNC_90S: &str = r#"replication: "async", maxLag: 90s"#;
const NONE: &str = r#"replication: "none""#;

/// One data role `Data` (a failover role of two to four members, or one member) whose
/// replication fields are `replication`, backups of it, a network role the primary may need,
/// and a service that needs the data role. Domains nest as zones in two regions.
///
/// The model is drawn first and written afterwards, in the order the declarations have always
/// had, so a component has the same index as before.
fn random_model(seed: u64, replication: &str) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5851_F42D);
    let place = |rng: &mut Rng| {
        if rng.chance(70) {
            format!("Z{}", rng.between(0, 3))
        } else {
            format!("Reg{}", rng.between(0, 1))
        }
    };
    let single = replication == NONE && rng.chance(25);
    let members = if single { 1 } else { rng.between(2, 4) };
    let member_places: Vec<String> = (0..members).map(|_| place(&mut rng)).collect();
    let backups: Vec<(&str, String)> = (0..rng.between(0, 3))
        .map(|_| {
            let interval = INTERVALS[rng.between(0, INTERVALS.len() - 1)];
            (interval, place(&mut rng))
        })
        .collect();
    let net_place = place(&mut rng);
    let primary_needs_net = rng.chance(50);

    let mut text = String::new();
    for r in 0..2 {
        text += &format!("const Reg{r}: Region = {{ label: \"r\" }}\n");
    }
    for z in 0..4 {
        text += &format!("const Z{z}: Zone = {{ label: \"z\", in: Reg{} }}\n", z / 2);
    }
    for (m, place) in member_places.iter().enumerate() {
        let fulfils = if m == 0 && !single {
            "primary(Data)"
        } else {
            "Data"
        };
        let net = if m == 0 && primary_needs_net {
            ", requires: [Net]"
        } else {
            ""
        };
        text += &format!(
            "const M{m}: Component = {{ label: \"m\", type: \"db\", in: {place}, fulfils: {fulfils}{net} }}\n"
        );
    }
    for (b, (interval, place)) in backups.iter().enumerate() {
        text += &format!(
            "const B{b}: Component = {{ label: \"b\", type: \"s3\", backupInterval: {interval}, in: {place}, backsUp: Data }}\n"
        );
    }
    text += &format!(
        "const N: Component = {{ label: \"n\", type: \"net\", in: {net_place}, fulfils: Net }}\n"
    );
    let failover = if single {
        ""
    } else {
        "mode: \"failover\", switchover: 30s, "
    };
    text += &format!("const Data: Role = {{ label: \"d\", needs: 1, {failover}{replication} }}\n");
    text += "const Net: Role = { label: \"n\", needs: 1 }\n";
    text += "const S: Service = { label: \"s\", rpo: 5m, requires: [Data] }\n";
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

fn pick(rng: &mut Rng, events: &[Basic], most: usize) -> Vec<Basic> {
    (0..rng.between(0, most))
        .map(|_| events[rng.between(0, events.len() - 1)])
        .collect()
}

/// The loss with `destroys` destroyed and, besides them, `stops` stopped.
fn loss(model: &Model, destroys: &[Basic], stops: &[Basic]) -> ServiceLoss {
    let fails: Vec<Basic> = destroys.iter().chain(stops).copied().collect();
    service_loss(
        model,
        ServiceId(0),
        &fails,
        &|_| infracle_core::num::Ratio::from_integer(0.into()),
        destroys,
        None,
    )
}

#[test]
fn destroying_more_never_lowers_the_loss_unless_a_standby_is_not_promoted() {
    let mut exceptions = 0;
    let mut restores = 0;
    let mut lost = 0;
    for mode in [SYNC, ASYNC_90S, NONE] {
        for seed in 0..300u64 {
            let model = load_model(seed, &random_model(seed, mode));
            let all = events(&model);
            let mut rng = Rng(seed ^ 0xDEAD_BEEF);
            for _ in 0..20 {
                let small = pick(&mut rng, &all, 2);
                let more: Vec<Basic> = small
                    .iter()
                    .copied()
                    .chain(pick(&mut rng, &all, 2))
                    .collect();
                let stops = pick(&mut rng, &all, 2);
                let (a, b) = (loss(&model, &small, &stops), loss(&model, &more, &stops));
                restores += usize::from(matches!(
                    b.cause.as_ref().map(|c| &c.rule),
                    Some(Rule::Restore { .. })
                ));
                lost += usize::from(b.loss == Loss::Unbounded);
                if b.loss >= a.loss {
                    continue;
                }
                // The one way: an async standby was destroyed, so nothing is promoted and
                // the primary, which still holds every write, waits for repair.
                let rules = (
                    a.cause.as_ref().map(|c| &c.rule),
                    b.cause.as_ref().map(|c| &c.rule),
                );
                assert!(
                    mode.contains("async")
                        && matches!(
                            rules,
                            (
                                Some(&Rule::Promote { replication: Replication::Async { .. }, .. }),
                                Some(&Rule::WaitForPrimary)
                            )
                        ),
                    "seed {seed}, mode {mode}: destroying {more:?} instead of {small:?} lowers {a:?} to {b:?}\n{}",
                    random_model(seed, mode)
                );
                exceptions += 1;
            }
        }
    }
    assert!(exceptions >= 10, "exceptions {exceptions}");
    assert!(restores >= 200, "restores {restores}");
    assert!(lost >= 200, "lost {lost}");
}

#[test]
fn a_sync_role_never_loses_more_than_the_same_role_with_any_lag() {
    let mut strictly_less = 0;
    for lag in LAGS {
        for seed in 0..300u64 {
            let sync = load_model(seed, &random_model(seed, SYNC));
            let lagged = load_model(
                seed,
                &random_model(seed, &format!(r#"replication: "async", maxLag: {lag}"#)),
            );
            let all = events(&sync);
            let mut rng = Rng(seed ^ 0xFACE);
            for _ in 0..20 {
                let destroys = pick(&mut rng, &all, 3);
                let stops = pick(&mut rng, &all, 2);
                let (s, a) = (
                    loss(&sync, &destroys, &stops),
                    loss(&lagged, &destroys, &stops),
                );
                assert!(
                    s.loss <= a.loss,
                    "seed {seed}, lag {lag}: {s:?} against {a:?}"
                );
                strictly_less += usize::from(s.loss < a.loss);
            }
        }
    }
    assert!(strictly_less >= 100, "strictly less {strictly_less}");
}

/// A ring `Data` (docs/replicas.md): 3 to 6 members in 4 zones over 2 regions, `replicas` R and
/// `needs` Q drawn to fit, `acks` up to Q or not written, spread over the zones or not, `replication: "sync"`, and up to 2
/// backups.
fn random_ring(seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x0BAD_CAFE);
    let members = rng.between(3, 6);
    let zones: Vec<usize> = (0..members).map(|_| rng.between(0, 3)).collect();
    let spread = rng.chance(60);
    let units = if spread {
        let mut z = zones.clone();
        z.sort();
        z.dedup();
        z.len()
    } else {
        members
    };
    let count = rng.between(1, units);
    let needs = rng.between(1, count);
    let mut text = String::new();
    for r in 0..2 {
        text += &format!("const Reg{r}: Region = {{ label: \"r\" }}\n");
    }
    for z in 0..4 {
        text += &format!("const Z{z}: Zone = {{ label: \"z\", in: Reg{} }}\n", z / 2);
    }
    for (m, z) in zones.iter().enumerate() {
        text += &format!(
            "const M{m}: Component = {{ label: \"m\", type: \"db\", in: Z{z}, fulfils: Data }}\n"
        );
    }
    for b in 0..rng.between(0, 2) {
        let interval = INTERVALS[rng.between(0, INTERVALS.len() - 1)];
        let place = format!("Reg{}", rng.between(0, 1));
        let flushes = ["", ", flushes: false", ", flushes: true"][rng.between(0, 2)];
        text += &format!(
            "const B{b}: Component = {{ label: \"b\", type: \"s3\", backupInterval: {interval}, in: {place}, backsUp: Data{flushes} }}\n"
        );
    }
    let spread = if spread { ", spreadOver: \"zone\"" } else { "" };
    let acks = match rng.between(0, needs) {
        0 => String::new(),
        w => format!(", acks: {w}"),
    };
    text += &format!(
        "const Data: Role = {{ label: \"d\", replicas: {count}, needs: {needs}{acks}{spread}, replication: \"sync\" }}\n"
    );
    text += "const S: Service = { label: \"s\", rpo: 5m, requires: [Data] }\n";
    text
}

/// Every subset of `0..n` with `k` elements.
fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
    (0u32..1 << n)
        .filter(|m| m.count_ones() as usize == k)
        .map(|m| (0..n).filter(|i| m >> i & 1 == 1).collect())
        .collect()
}

/// The loss by brute force: a write is placed on any `replicas` members (one per zone when the
/// ring spreads), acknowledged by any `acks` of them (`needs` when it is not written), and lost when every acknowledged copy is
/// on a destroyed member. A write of any age above 0 may have moved to a backup that `flushes`,
/// and is then on no member. A backup surely has a write once it is as old as the interval. The
/// loss is the age of the oldest write that may be on nothing that is left. Every interval is a
/// multiple of 15 minutes, so the middle of each 15 minutes stands for all of them.
fn ring_loss_by_enumeration(model: &Model, text: &str, acks: usize, destroys: &[Basic]) -> Loss {
    let r = model.role_ids().next().unwrap();
    let role = model.role(r);
    let replicas = role.replicas.as_ref().unwrap();
    let destroyed = infracle_core::loss::destroyed_components(model, destroys);
    let zone = |c: ComponentId| model.component(c).placed[0];
    let n = role.members.len();
    let placements = subsets(n, replicas.count as usize).into_iter().filter(|p| {
        replicas.spread.is_none() || {
            let mut z: Vec<DomainId> = p.iter().map(|&i| zone(role.members[i])).collect();
            z.sort();
            z.dedup();
            z.len() == p.len()
        }
    });
    let lost = placements.into_iter().any(|p| {
        subsets(p.len(), acks).iter().any(|acked| {
            acked
                .iter()
                .all(|&i| destroyed.contains(&role.members[p[i]]))
        })
    });
    let hours = |eighths: i64| infracle_core::num::Ratio::new(eighths.into(), 8.into());
    let line = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(&format!("const {name}:")))
            .unwrap()
    };
    // Where a write may be once it is acknowledged: on its members, and then lost with them unless
    // a backup has it, or moved to any one of the backups that `flushes`. A copy of the members
    // may have been taken after it moved, so it is no help then.
    let moved_and_lost = role.backups.iter().any(|&b| {
        destroyed.contains(&b) && line(&model.component(b).name).contains("flushes: true")
    });
    // Ages up to 25h, past the longest interval of 24h.
    let gone = |quarters: i64| {
        let age = hours(2 * quarters + 1);
        let in_a_backup = role.backups.iter().any(|&b| {
            !destroyed.contains(&b)
                && age >= *model.component(b).backup_interval_hours.as_ref().unwrap()
        });
        moved_and_lost || lost && !in_a_backup
    };
    match (0..=100).rev().find(|&q| gone(q)) {
        None => Loss::Bounded(num_traits::Zero::zero()),
        Some(100) => Loss::Unbounded,
        // The end of the last 15 minutes in which a write may be lost.
        Some(q) => Loss::Bounded(hours(2 * (q + 1))),
    }
}

#[test]
fn a_ring_loses_what_every_placement_of_its_copies_says() {
    let (mut kept, mut restored, mut unbounded) = (0, 0, 0);
    let mut flushed = 0;
    for seed in 0..300u64 {
        let text = random_ring(seed);
        let model = load_model(seed, &text);
        // Read off the text, so that how the model holds it is under test too.
        let after = |field: &str| {
            let (_, tail) = text.split_once(&format!("{field}: "))?;
            tail.split([',', ' ']).next()?.parse::<usize>().ok()
        };
        let acks = after("acks").or(after("needs")).unwrap();
        let all = events(&model);
        let mut rng = Rng(seed ^ 0x5EED);
        for _ in 0..20 {
            let destroys = pick(&mut rng, &all, 3);
            let more: Vec<Basic> = destroys
                .iter()
                .copied()
                .chain(pick(&mut rng, &all, 2))
                .collect();
            let got = loss(&model, &destroys, &[]);
            let want = ring_loss_by_enumeration(&model, &text, acks, &destroys);
            assert_eq!(got.loss, want, "seed {seed}, destroys {destroys:?}\n{text}");
            assert!(
                loss(&model, &more, &[]).loss >= got.loss,
                "seed {seed}: destroying {more:?} lowers the loss of {destroys:?}\n{text}"
            );
            flushed += usize::from(matches!(
                got.cause.as_ref().map(|c| &c.rule),
                Some(Rule::FlushedLost { .. })
            ));
            match &got.loss {
                Loss::Bounded(h) if num_traits::Zero::is_zero(h) => kept += 1,
                Loss::Bounded(_) => restored += 1,
                Loss::Unbounded => unbounded += 1,
            }
        }
    }
    assert!(
        kept >= 500 && restored >= 200 && unbounded >= 200,
        "{kept} {restored} {unbounded}"
    );
    assert!(flushed >= 100, "{flushed}");
}
