//! The temporal explorer against the static checker, on random models.
//!
//! With no repair and failures only in one level, a failover role that can promote any live
//! member leaves a service down exactly when the failures are a cut set. So
//! `recovers(S).over(L).faults(n)` must say what `tolerates(S, n).over(L)`
//! says. The two share a `Circuit` but no search code: one enumerates cut sets over a BDD,
//! the other explores failure, failover and stopping.

use infracle_core::ids::{Basic, ComponentId, DomainId, ServiceId};
use infracle_core::loss::destroyed_components;
use infracle_core::model::{Dep, Model, Node, Replication};
use infracle_core::num::Ratio;
use infracle_core::recovery::{recover, End, Recovery, Restore, Time};
use infracle_core::temporal::{Config, PropertyVerdict, Temporal};
use infracle_core::{load, Analysis, Basis, Bounds, Checked, Verdict};
use num_traits::Zero;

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
            text += &format!(
                "role R{r} \"r\" needs 1 mode failover switchover \"1m\" fencing {fencing}\n"
            );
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
        text += &format!("property P{n} \"p\"\n  recovers(S).over(zone).faults({n})\n");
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

// ---- recovery time (docs/rto.md) against a time-stepped simulation ---------------------

/// Repair times in the generated models. Distinct and not multiples of each other, so that
/// sums of repairs and switchovers rarely coincide by accident.
const REPAIRS: [&str; 7] = ["20s", "75s", "4m", "13m", "1h", "95m", "3h"];
const SWITCHOVERS: [&str; 4] = ["5s", "30s", "1m", "7m"];
const RESTORES: [&str; 4] = ["10s", "3m", "11m", "50m"];

/// A model for recovery times: a three-deep `within` chain (region, data centre, rack),
/// components placed in racks or data centres, roles that are failover or k-of-n up to n,
/// `requires` edges (some soft) pointing at lower roles, and a service over one to three
/// roles. About a third of the domains and components have no `max_repair`. Some failover roles
/// carry `replication`, and some of those have backup components, with or without `max_restore`.
/// The replication and backup choices come from a second stream, so the structure above is the
/// one a model without them would have.
fn random_timed_model(seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5851_F42D);
    let mut data = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x1357_9BDF);
    let mut replicated: Vec<usize> = Vec::new();
    let mut text = String::new();
    let repair = |rng: &mut Rng, percent: u64| {
        if rng.chance(percent) {
            format!(
                " max_repair \"{}\"",
                REPAIRS[rng.between(0, REPAIRS.len() - 1)]
            )
        } else {
            String::new()
        }
    };
    let dcs = rng.between(2, 3);
    let racks = rng.between(3, 5);
    text += &format!("domain Reg \"r\" level region{}\n", repair(&mut rng, 50));
    for d in 0..dcs {
        text += &format!(
            "domain Dc{d} \"d\" level dc{}\nwithin(Dc{d}, Reg)\n",
            repair(&mut rng, 50)
        );
    }
    for k in 0..racks {
        text += &format!(
            "domain Rk{k} \"k\" level rack{}\nwithin(Rk{k}, Dc{})\n",
            repair(&mut rng, 60),
            k % dcs
        );
    }
    let comps = rng.between(5, 9);
    for c in 0..comps {
        text += &format!("component C{c} \"c\" type vm{}\n", repair(&mut rng, 65));
        if rng.chance(80) {
            text += &format!("placed(C{c}, Rk{})\n", rng.between(0, racks - 1));
        } else {
            text += &format!("placed(C{c}, Dc{})\n", rng.between(0, dcs - 1));
        }
    }
    let roles = rng.between(2, 4);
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
        if rng.chance(50) {
            let sw = SWITCHOVERS[rng.between(0, SWITCHOVERS.len() - 1)];
            let replication = if data.chance(60) {
                replicated.push(r);
                match data.between(0, 2) {
                    0 => " replication sync",
                    1 => " replication async max_lag \"30s\"",
                    _ => " replication none",
                }
            } else {
                ""
            };
            text += &format!(
                "role R{r} \"r\" needs 1 mode failover switchover \"{sw}\"{replication}\n"
            );
            text += &format!("fulfils(C{}, R{r}).primary()\n", members[0]);
            members
                .iter()
                .skip(1)
                .for_each(|c| text += &format!("fulfils(C{c}, R{r})\n"));
        } else {
            text += &format!("role R{r} \"r\" needs {}\n", rng.between(1, size));
            members
                .iter()
                .for_each(|c| text += &format!("fulfils(C{c}, R{r})\n"));
        }
        for &c in &members {
            lowest[c] = lowest[c].min(r);
        }
        if r > 0 && rng.chance(35) {
            let soft = if rng.chance(25) { ".soft()" } else { "" };
            text += &format!("requires(R{r}, R{}){soft}\n", rng.between(0, r - 1));
        }
    }
    for (c, &low) in lowest.iter().enumerate() {
        if low > 0 && rng.chance(35) {
            let soft = if rng.chance(25) { ".soft()" } else { "" };
            text += &format!("requires(C{c}, R{}){soft}\n", rng.between(0, low - 1));
        }
    }
    let mut backups = 0;
    for &r in &replicated {
        for _ in 0..data.between(0, 2) {
            let place = if data.chance(70) {
                format!("Rk{}", data.between(0, racks - 1))
            } else {
                format!("Dc{}", data.between(0, dcs - 1))
            };
            let restore = if data.chance(60) {
                format!(
                    " max_restore \"{}\"",
                    RESTORES[data.between(0, RESTORES.len() - 1)]
                )
            } else {
                String::new()
            };
            text += &format!(
                "component B{backups} \"b\" type s3 backup_interval \"1h\"{}{restore}\nplaced(B{backups}, {place})\nbacks_up(B{backups}, R{r})\n",
                repair(&mut data, 50)
            );
            backups += 1;
        }
    }
    text += "service S \"s\"\n";
    for r in 0..roles {
        if r == 0 || rng.chance(50) {
            let soft = if r > 0 && rng.chance(20) {
                ".soft()"
            } else {
                ""
            };
            text += &format!("requires(S, R{r}){soft}\n");
        }
    }
    text
}

/// The state of every node at time `t` after `failed` fail at 0, evaluated directly: a
/// failover role is up at `t` when its primary is up at `t` or a standby was up at
/// `t - switchover`. A member of a role with `replication` whose data every member lost is up
/// at `t` only when some surviving backup was up at `t - restore`. It reads the model's fields
/// and nothing from `recovery` or `loss`.
struct Simulation<'a> {
    model: &'a Model,
    failed: &'a [Basic],
    /// The events whose stored data is lost.
    destroys: &'a [Basic],
    /// The repair time of a failed event, `None` for never.
    repair: &'a dyn Fn(Basic) -> Option<Ratio>,
    /// The time to restore from a backup, `None` for never.
    restore: &'a dyn Fn(ComponentId) -> Option<Ratio>,
}

impl Simulation<'_> {
    fn own_up(&self, b: Basic, t: &Ratio) -> bool {
        !self.failed.contains(&b) || (self.repair)(b).is_some_and(|r| r <= *t)
    }

    fn domain_destroyed(&self, d: DomainId) -> bool {
        self.destroys.contains(&Basic::Domain(d))
            || self
                .model
                .domain(d)
                .parents
                .iter()
                .any(|&p| self.domain_destroyed(p))
    }

    fn destroyed(&self, c: ComponentId) -> bool {
        self.destroys.contains(&Basic::Component(c))
            || self
                .model
                .component(c)
                .placed
                .iter()
                .any(|&d| self.domain_destroyed(d))
    }

    /// Whether `c` has its data at `t`: unless it belongs to a role with `replication` that
    /// lost every copy, a backup that survived must have been up a restore ago.
    fn data_back(&self, c: ComponentId, t: &Ratio) -> bool {
        self.model.roles.iter().all(|role| {
            let Some(clause) = &role.replication else {
                return true;
            };
            if !role.members.contains(&c) {
                return true;
            }
            let holders = match clause.mode {
                Replication::None => {
                    vec![role.primaries.first().copied().unwrap_or(role.members[0])]
                }
                _ => role.members.clone(),
            };
            holders.iter().any(|&h| !self.destroyed(h))
                || role.backups.iter().any(|&b| {
                    !self.destroyed(b)
                        && (self.restore)(b).is_some_and(|d| self.up(Node::Component(b), &(t - d)))
                })
        })
    }

    fn hard_up(&self, deps: &[Dep], t: &Ratio) -> bool {
        deps.iter()
            .filter(|d| !d.soft)
            .all(|d| self.up(Node::Role(d.target), t))
    }

    fn up(&self, n: Node, t: &Ratio) -> bool {
        if *t < Ratio::zero() {
            return false;
        }
        let m = self.model;
        match n {
            Node::Domain(d) => {
                self.own_up(Basic::Domain(d), t)
                    && m.domain(d)
                        .parents
                        .iter()
                        .all(|&p| self.up(Node::Domain(p), t))
            }
            Node::Component(c) => {
                let comp = m.component(c);
                self.own_up(Basic::Component(c), t)
                    && comp.placed.iter().all(|&d| self.up(Node::Domain(d), t))
                    && self.hard_up(&comp.requires, t)
                    && self.data_back(c, t)
            }
            Node::Role(r) => {
                let role = m.role(r);
                let members_up = if role.failover {
                    let primary = role.primaries[0];
                    let before = t - role.switchover_hours.clone().unwrap();
                    self.up(Node::Component(primary), t)
                        || role
                            .members
                            .iter()
                            .filter(|&&c| c != primary)
                            .any(|&c| self.up(Node::Component(c), &before))
                } else {
                    let live = role
                        .members
                        .iter()
                        .filter(|&&c| self.up(Node::Component(c), t))
                        .count();
                    live >= role.needs as usize
                };
                members_up && self.hard_up(&role.requires, t)
            }
            Node::Service(s) => self.hard_up(&m.service(s).requires, t),
            Node::Scenario(_) => true,
        }
    }

    /// The times the state can change at: 0, a finite repair, or a repair plus the
    /// switchovers of any set of failover roles and the restores of any set of backups. The state is constant between them, so the
    /// first of them at which the service is up is the first time it is up. `None` when it
    /// never is. Panics if the service goes down again after being up.
    fn first_up(&self, s: ServiceId) -> Option<Ratio> {
        let mut base = vec![Ratio::zero()];
        base.extend(self.failed.iter().filter_map(|&b| (self.repair)(b)));
        let mut switchovers: Vec<Ratio> = self
            .model
            .roles
            .iter()
            .filter_map(|r| r.switchover_hours.clone())
            .collect();
        for role in &self.model.roles {
            switchovers.extend(role.backups.iter().filter_map(|&b| (self.restore)(b)));
        }
        let mut times = Vec::new();
        for mask in 0..1u32 << switchovers.len() {
            let sum = switchovers
                .iter()
                .enumerate()
                .filter(|(i, _)| mask >> i & 1 == 1)
                .fold(Ratio::zero(), |acc, (_, sw)| acc + sw);
            times.extend(base.iter().map(|b| b + &sum));
        }
        times.sort();
        times.dedup();
        let mut first: Option<Ratio> = None;
        for t in times {
            let up = self.up(Node::Service(s), &t);
            match (&first, up) {
                (None, true) => first = Some(t),
                (Some(_), false) => panic!("the service goes down again at {t}h"),
                _ => {}
            }
        }
        first
    }
}

#[test]
fn recovery_times_match_a_time_stepped_simulation_on_random_models() {
    let mut seen = Coverage::default();
    for seed in 0..300u64 {
        let text = random_timed_model(seed);
        let (model, diags) = load(vec![("m.infra".into(), text.clone())]);
        let _checked = Checked::new(&model, diags)
            .unwrap_or_else(|d| panic!("seed {seed} does not check: {d:?}\n{text}"));
        let s = ServiceId(0);
        let events: Vec<Basic> = (0..model.domains.len() as u32)
            .map(|i| Basic::Domain(DomainId(i)))
            .chain((0..model.components.len() as u32).map(|i| Basic::Component(ComponentId(i))))
            .collect();
        let mut rng = Rng(seed ^ 0xDEAD_BEEF);
        let mut drng = Rng(seed ^ 0xFEED_F00D);
        for _ in 0..12 {
            let size = rng.between(0, 4);
            let mut failed: Vec<Basic> = (0..size)
                .map(|_| events[rng.between(0, events.len() - 1)])
                .collect();
            // About half the cases destroy data, mostly whole domains. A destroyed event is down.
            let destroys: Vec<Basic> = if drng.chance(50) {
                (0..drng.between(1, 2))
                    .map(|_| {
                        if drng.chance(70) {
                            Basic::Domain(DomainId(drng.between(0, model.domains.len() - 1) as u32))
                        } else {
                            events[drng.between(0, events.len() - 1)]
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };
            failed.extend(destroys.iter().copied());
            let destroyed = destroyed_components(&model, &destroys);
            for never in [true, false] {
                let bounded = |b: Basic| model.basic_figures(b).max_repair_hours;
                let restoring = |c: ComponentId| {
                    model
                        .component(c)
                        .max_restore_hours
                        .clone()
                        .or_else(|| (!never).then(Ratio::zero))
                };
                let simulated = Simulation {
                    model: &model,
                    failed: &failed,
                    destroys: &destroys,
                    repair: &|b| bounded(b).or_else(|| (!never).then(Ratio::zero)),
                    restore: &restoring,
                }
                .first_up(s);
                let stand_in = |c: ComponentId| restoring(c).map_or(Time::Never, Time::At);
                let repair = |b: Basic| {
                    if !failed.contains(&b) {
                        Time::zero()
                    } else {
                        bounded(b).map_or(if never { Time::Never } else { Time::zero() }, Time::At)
                    }
                };
                let got = recover(
                    &model,
                    s,
                    &repair,
                    Some(&Restore {
                        destroyed: &destroyed,
                        corruption: None,
                        time: &stand_in,
                    }),
                );
                if !destroys.is_empty() && got.time != recover(&model, s, &repair, None).time {
                    seen.restore_matters += 1;
                }
                let want = simulated.map_or(Time::Never, Time::At);
                assert_eq!(
                    got.time,
                    want,
                    "seed {seed}, failed {failed:?}, unbounded as {}\n{text}",
                    if never { "never" } else { "free" }
                );
                seen.note(&model, &got);
            }
        }
    }
    // A generator whose cases all end the same way tests one branch of the rule.
    assert!(seen.never >= 100, "never {}", seen.never);
    assert!(seen.zero >= 200, "zero {}", seen.zero);
    assert!(
        seen.by_switchover >= 100,
        "switchover {}",
        seen.by_switchover
    );
    assert!(seen.by_repair >= 300, "repair {}", seen.by_repair);
    assert!(
        seen.through_standby >= 20,
        "standby {}",
        seen.through_standby
    );
    assert!(seen.kth >= 100, "k-th {}", seen.kth);
    assert!(seen.within >= 100, "within {}", seen.within);
    assert!(
        seen.restore_matters >= 200,
        "restore matters {}",
        seen.restore_matters
    );
    assert!(seen.by_restore >= 20, "by restore {}", seen.by_restore);
    assert!(
        seen.through_backup >= 3,
        "through backup {}",
        seen.through_backup
    );
}

/// How often the recovery path used each branch of the rule.
#[derive(Default)]
struct Coverage {
    never: usize,
    zero: usize,
    by_switchover: usize,
    by_repair: usize,
    /// A repaired standby followed by its switchover.
    through_standby: usize,
    /// A path through a k-of-n role with k above 1.
    kth: usize,
    /// A repair of a domain below another one.
    within: usize,
    /// Cases where the restore rule changed the time against a run without it.
    restore_matters: usize,
    /// A path that ends in a restore from a backup that was up, or waits for one.
    by_restore: usize,
    /// A path that goes through a backup that had to come up first.
    through_backup: usize,
}

impl Coverage {
    fn note(&mut self, model: &Model, r: &Recovery) {
        match r.time {
            Time::Never => self.never += 1,
            Time::At(ref t) if t.is_zero() => self.zero += 1,
            _ => {}
        }
        match r.path.end {
            End::Switchover(_) => self.by_switchover += 1,
            End::Restore(..) => self.by_restore += 1,
            End::Repair(Basic::Domain(d)) => {
                self.by_repair += 1;
                if !model.domain(d).parents.is_empty() {
                    self.within += 1;
                }
            }
            End::Repair(_) => self.by_repair += 1,
            End::Nothing => {}
        }
        self.through_backup += r.path.steps.iter().filter(|s| s.restore.is_some()).count();
        if r.time != Time::Never {
            self.through_standby += r
                .path
                .steps
                .iter()
                .filter(|s| s.switchover.is_some())
                .count();
            self.kth += r
                .path
                .steps
                .iter()
                .filter(|s| matches!(s.node, Node::Role(r) if model.role(r).needs > 1))
                .count();
        }
    }
}
