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

/// One data role `Data` (a failover role of two to four members, or one member) whose
/// replication line is `replication`, backups of it, a network role the primary may need,
/// and a service that needs the data role. Domains nest as zones in two regions.
fn random_model(seed: u64, replication: &str) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5851_F42D);
    let mut text = String::new();
    for r in 0..2 {
        text += &format!("domain Reg{r} \"r\" level region\n");
    }
    for z in 0..4 {
        text += &format!("domain Z{z} \"z\" level zone\nwithin(Z{z}, Reg{})\n", z / 2);
    }
    let place = |rng: &mut Rng| {
        if rng.chance(70) {
            format!("Z{}", rng.between(0, 3))
        } else {
            format!("Reg{}", rng.between(0, 1))
        }
    };
    let single = replication == "none" && rng.chance(25);
    let members = if single { 1 } else { rng.between(2, 4) };
    for m in 0..members {
        text += &format!(
            "component M{m} \"m\" type db\nplaced(M{m}, {})\n",
            place(&mut rng)
        );
    }
    let clause = if single {
        ""
    } else {
        "mode failover switchover \"30s\""
    };
    text += &format!("role Data \"d\" needs 1 {clause} replication {replication}\n");
    text += &format!(
        "fulfils(M0, Data){}\n",
        if single { "" } else { ".primary()" }
    );
    for m in 1..members {
        text += &format!("fulfils(M{m}, Data)\n");
    }
    for b in 0..rng.between(0, 3) {
        let interval = INTERVALS[rng.between(0, INTERVALS.len() - 1)];
        text += &format!(
            "component B{b} \"b\" type s3 backup_interval \"{interval}\"\nplaced(B{b}, {})\nbacks_up(B{b}, Data)\n",
            place(&mut rng)
        );
    }
    text += "component N \"n\" type net\nrole Net \"n\" needs 1\nfulfils(N, Net)\n";
    text += &format!("placed(N, {})\n", place(&mut rng));
    if rng.chance(50) {
        text += "requires(M0, Net)\n";
    }
    text += "service S \"s\" rpo \"5m\"\nrequires(S, Data)\n";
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
    service_loss(model, ServiceId(0), &fails, destroys, None)
}

#[test]
fn destroying_more_never_lowers_the_loss_unless_a_standby_is_not_promoted() {
    let mut exceptions = 0;
    let mut restores = 0;
    let mut lost = 0;
    for mode in ["sync", "async max_lag \"90s\"", "none"] {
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
                    mode.starts_with("async")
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
    // Every branch of the table is reached, or the property says little.
    assert!(exceptions >= 10, "exceptions {exceptions}");
    assert!(restores >= 200, "restores {restores}");
    assert!(lost >= 200, "lost {lost}");
}

#[test]
fn a_sync_role_never_loses_more_than_the_same_role_with_any_lag() {
    let mut strictly_less = 0;
    for lag in LAGS {
        for seed in 0..300u64 {
            let sync = load_model(seed, &random_model(seed, "sync"));
            let lagged = load_model(
                seed,
                &random_model(seed, &format!("async max_lag \"{lag}\"")),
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
