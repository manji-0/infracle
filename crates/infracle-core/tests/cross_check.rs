//! The temporal explorer against the static checker, on random models.
//!
//! With no repair and failures only in one level, a failover role that can promote any live
//! member leaves a service down exactly when the failures are a cut set. So
//! `recovers(S).without(repair).over(L).faults(n)` must say what `tolerates(S, n).over(L)`
//! says. The two share a `Circuit` but no search code: one enumerates cut sets over a BDD,
//! the other explores failure, failover and stopping.

use infracle_core::temporal::{Config, PropertyVerdict, Temporal};
use infracle_core::{load, Analysis, Basis, Bounds, Checked, Verdict};

/// splitmix64: a seeded stream, so a failing model replays from its index.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `lo..=hi`.
    fn between(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next() % (hi - lo + 1) as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// A model with zones, components placed in them, roles over random members (about half of
/// them failover), `requires` edges that only point at lower roles, and one service.
fn random_model(seed: u64) -> String {
    let mut rng = Rng(seed);
    let mut text = String::new();
    let zones = rng.between(2, 4);
    let comps = rng.between(4, 8);
    let roles = rng.between(2, 4);
    let region = rng.chance(40);
    for z in 0..zones {
        text += &format!("domain Z{z} \"z\" level zone\n");
    }
    if region {
        text += "domain Reg \"r\" level region\n";
        for z in 0..zones {
            text += &format!("within(Z{z}, Reg)\n");
        }
    }
    for c in 0..comps {
        let zone = if rng.chance(75) {
            c % zones
        } else {
            rng.between(0, zones - 1)
        };
        text += &format!("component C{c} \"c\" type vm\nplaced(C{c}, Z{zone})\n");
        if rng.chance(10) {
            text += &format!("placed(C{c}, Z{})\n", rng.between(0, zones - 1));
        }
    }
    // The lowest role each component belongs to bounds the roles it may require.
    let mut lowest = vec![roles; comps];
    for r in 0..roles {
        let size = rng.between(2, comps.min(4));
        let mut members: Vec<usize> = Vec::new();
        while members.len() < size {
            let c = rng.between(0, comps - 1);
            if !members.contains(&c) {
                members.push(c);
            }
        }
        if rng.chance(60) {
            let fencing = if rng.chance(50) { "on" } else { "off" };
            text +=
                &format!("role R{r} \"r\" needs 1 mode failover rto \"1m\" fencing {fencing}\n");
            text += &format!("fulfils(C{}, R{r}).primary()\n", members[0]);
            members
                .iter()
                .skip(1)
                .for_each(|c| text += &format!("fulfils(C{c}, R{r})\n"));
        } else {
            text += &format!(
                "role R{r} \"r\" needs {}\n",
                rng.between(1, members.len() / 2 + 1)
            );
            members
                .iter()
                .for_each(|c| text += &format!("fulfils(C{c}, R{r})\n"));
        }
        for &c in &members {
            lowest[c] = lowest[c].min(r);
        }
        if r > 0 && rng.chance(25) {
            text += &format!("requires(R{r}, R{})\n", rng.between(0, r - 1));
        }
    }
    for (c, &low) in lowest.iter().enumerate() {
        if low > 0 && rng.chance(30) {
            let soft = if rng.chance(20) { ".soft()" } else { "" };
            text += &format!("requires(C{c}, R{}){soft}\n", rng.between(0, low - 1));
        }
    }
    text += "service S \"s\"\n";
    let wanted = rng.between(1, roles.min(2));
    let mut required: Vec<usize> = Vec::new();
    while required.len() < wanted {
        let r = rng.between(0, roles - 1);
        if !required.contains(&r) {
            required.push(r);
        }
    }
    required
        .iter()
        .for_each(|r| text += &format!("requires(S, R{r})\n"));
    for n in 1..=2 {
        text += &format!("tolerates(S, {n}).over(zone)\n");
        text +=
            &format!("property P{n} \"p\"\n  recovers(S).without(repair).over(zone).faults({n})\n");
    }
    text
}

#[test]
fn recovery_without_repair_is_tolerance_on_random_models() {
    let (mut met, mut unmet, mut failover_paths) = (0, 0, 0);
    for seed in 0..400u64 {
        let text = random_model(seed);
        let (model, diags) = load(vec![("m.infra".into(), text.clone())]);
        let checked = Checked::new(&model, diags)
            .unwrap_or_else(|d| panic!("seed {seed} does not check: {d:?}\n{text}"));
        let analysis = Analysis::new(&checked, Basis::Estimate, Bounds::default());
        let temporal = Temporal::new(&checked);
        assert_eq!(model.assertions.len(), 2);
        assert_eq!(model.properties.len(), 2);
        for i in 0..2 {
            let static_met = match analysis.assertion(i).verdict {
                Verdict::Met => true,
                Verdict::Unmet { .. } => false,
                Verdict::NotDecided { reason } => panic!("seed {seed}: {reason:?}"),
            };
            let report = temporal.verify(i, Config::default());
            let dynamic_met = match report.verdict {
                PropertyVerdict::Met => true,
                PropertyVerdict::Unmet(_) => false,
                other => panic!("seed {seed} P{}: {other:?}\n{text}", i + 1),
            };
            assert_eq!(
                dynamic_met,
                static_met,
                "seed {seed}, n = {}: recovers says {dynamic_met}, tolerates says {static_met}\n{text}",
                i + 1
            );
            if static_met {
                met += 1;
            } else {
                unmet += 1;
            }
        }
        if model.roles.iter().any(|r| r.failover) {
            failover_paths += 1;
        }
    }
    // A generator that never meets or never breaks the property would test nothing.
    assert!(met >= 150 && unmet >= 150, "met {met}, unmet {unmet}");
    assert!(
        failover_paths >= 250,
        "failover roles in {failover_paths} models"
    );
}
