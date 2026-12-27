//! The temporal explorer against the static checker, on random models.
//!
//! With no repair and failures only in one level, a failover role that can promote any live
//! member leaves a service down exactly when the failures are a cut set. So
//! `recovers(S).over(L).faults(n)` must say what `tolerates(S, n).over(L)`
//! says. The two share a `Circuit` but no search code: one enumerates cut sets over a BDD,
//! the other explores failure, failover and stopping.

use infracle_core::circuit::{Circuit, Level};
use infracle_core::ids::{Basic, ComponentId, DomainId, RoleId, ScenarioId, ServiceId};
use infracle_core::loss::{destroyed_components, majority_lost};
use infracle_core::model::{Dep, Hold, Model, Node, Replication};
use infracle_core::num::Ratio;
use infracle_core::recovery::{recover, End, Recovery, Restore, Time};
use infracle_core::temporal::{Config, PropertyVerdict, Temporal};
use infracle_core::{load, Analysis, Basis, Bounds, Checked, Verdict};
use num_traits::{One, ToPrimitive, Zero};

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

/// One role as drawn: failover with its fencing, or k-of-n, over members in the order they
/// were drawn, and the lower role it requires.
struct RoleDraw {
    /// `Some(fencing)` for a failover role. Its first member is the primary.
    fencing: Option<&'static str>,
    /// For a k-of-n role with `switchover`, its first `primaries` members are marked `primary`
    /// (0: every member serves, docs/transitions.md).
    primaries: usize,
    needs: usize,
    members: Vec<usize>,
    requires: Option<Need>,
}

/// A dependency on a lower role, as `requires: [R<role>]` with `soft(...)` when it is, and
/// `soft(R<role>, <grace>)` when it has a grace.
#[derive(Clone, Copy)]
struct Need {
    role: usize,
    soft: bool,
    grace: Option<&'static str>,
    /// `start(R<role>)`: needed only to start (docs/transitions.md).
    start: bool,
}

impl Need {
    fn text(self) -> String {
        match (self.soft, self.grace) {
            _ if self.start => format!("start(R{})", self.role),
            (true, Some(g)) => format!("soft(R{}, {g})", self.role),
            (true, None) => format!("soft(R{})", self.role),
            _ => format!("R{}", self.role),
        }
    }
}

/// Graces for `soft(R, g)`: some equal to a repair time, to try the boundary.
const GRACES: [&str; 4] = ["1m", "13m", "1h", "2h"];

/// The `fulfils` and `requires` fields of component `c`, each led by a comma: the roles that
/// list it as a member (in role order, the primary of a failover role marked) and the role it
/// requires. A role's members come out in component order, since the components declare the
/// roles they fulfil.
fn component_clauses(c: usize, roles: &[RoleDraw], requires: Option<Need>) -> String {
    let fulfils: Vec<String> = roles
        .iter()
        .enumerate()
        .filter(|(_, role)| role.members.contains(&c))
        .map(|(r, role)| {
            let primary = (role.fencing.is_some() && role.members[0] == c)
                || role.members[..role.primaries].contains(&c);
            if primary {
                format!("primary(R{r})")
            } else {
                format!("R{r}")
            }
        })
        .collect();
    let mut text = String::new();
    if !fulfils.is_empty() {
        text += &format!(", fulfils: [{}]", fulfils.join(", "));
    }
    if let Some(dep) = requires {
        text += &format!(", requires: [{}]", dep.text());
    }
    text
}

/// A model with zones, components placed in them, roles over random members (about half of
/// them failover), `requires` edges that only point at lower roles, and one service.
///
/// The model is drawn first and written afterwards, because a component declares the roles it
/// fulfils and the domains it is in.
fn random_model(seed: u64) -> String {
    let mut rng = Rng(seed);
    // Graces on some dependencies, from a stream of their own: every failure here lasts, so a
    // grace reads like hard except where it outlasts a switchover (docs/delayed.md).
    let mut delay = Rng(seed.wrapping_mul(0x9FB2_1C65_1E98_DF25) ^ 0x7A3B_9C1D);
    // `replication: "none"` on some failover roles, from another stream: only the primary
    // holds the data, so no standby is promoted (audit D1).
    let mut data = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x51DE_0D1A);
    let zones = rng.between(2, 4);
    let comps = rng.between(4, 8);
    let nroles = rng.between(2, 4);
    let region = rng.chance(40);
    // A component is in one zone, and now and then in a second one too.
    let placed: Vec<Vec<usize>> = (0..comps)
        .map(|c| {
            let zone = if rng.chance(75) {
                c % zones
            } else {
                rng.between(0, zones - 1)
            };
            let mut placed = vec![zone];
            if rng.chance(10) {
                let second = rng.between(0, zones - 1);
                if second != zone {
                    placed.push(second);
                }
            }
            placed
        })
        .collect();
    // The lowest role each component belongs to bounds the roles it may require.
    let mut lowest = vec![nroles; comps];
    let mut roles: Vec<RoleDraw> = Vec::new();
    for r in 0..nroles {
        let size = rng.between(2, comps.min(4));
        let mut members: Vec<usize> = Vec::new();
        while members.len() < size {
            let c = rng.between(0, comps - 1);
            if !members.contains(&c) {
                members.push(c);
            }
        }
        let (fencing, needs) = if rng.chance(60) {
            (Some(if rng.chance(50) { "true" } else { "false" }), 1)
        } else {
            (None, rng.between(1, members.len() / 2 + 1))
        };
        for &c in &members {
            lowest[c] = lowest[c].min(r);
        }
        let requires = (r > 0 && rng.chance(25)).then(|| {
            let grace = delay
                .chance(30)
                .then(|| GRACES[delay.between(0, GRACES.len() - 1)]);
            Need {
                role: rng.between(0, r - 1),
                soft: grace.is_some(),
                grace,
                start: false,
            }
        });
        roles.push(RoleDraw {
            fencing,
            primaries: 0,
            needs,
            members,
            requires,
        });
    }
    let comp_requires: Vec<Option<Need>> = lowest
        .iter()
        .map(|&low| {
            (low > 0 && rng.chance(30)).then(|| {
                let soft = rng.chance(20);
                Need {
                    role: rng.between(0, low - 1),
                    soft,
                    grace: (soft && delay.chance(75))
                        .then(|| GRACES[delay.between(0, GRACES.len() - 1)]),
                    start: false,
                }
            })
        })
        .collect();
    let wanted = rng.between(1, nroles.min(2));
    let mut required: Vec<usize> = Vec::new();
    while required.len() < wanted {
        let r = rng.between(0, nroles - 1);
        if !required.contains(&r) {
            required.push(r);
        }
    }

    let mut text = String::new();
    let parent = if region { ", in: Reg" } else { "" };
    for z in 0..zones {
        text += &format!("const Z{z}: Zone = {{ label: \"z\"{parent} }}\n");
    }
    if region {
        text += "const Reg: Region = { label: \"r\" }\n";
    }
    for (c, zones) in placed.iter().enumerate() {
        let zones: Vec<String> = zones.iter().map(|z| format!("Z{z}")).collect();
        text += &format!(
            "const C{c}: Component = {{ label: \"c\", type: \"vm\", in: [{}]{} }}\n",
            zones.join(", "),
            component_clauses(c, &roles, comp_requires[c])
        );
    }
    for (r, role) in roles.iter().enumerate() {
        match role.fencing {
            Some(fencing) => {
                text += &format!(
                    "const R{r}: Role = {{ label: \"r\", needs: 1, mode: \"failover\", switchover: 1m, fencing: {fencing}"
                );
                if data.chance(30) {
                    text += ", replication: \"none\"";
                }
            }
            None => text += &format!("const R{r}: Role = {{ label: \"r\", needs: {}", role.needs),
        }
        if let Some(dep) = role.requires {
            text += &format!(", requires: [{}]", dep.text());
        }
        text += " }\n";
    }
    let required: Vec<String> = required.iter().map(|r| format!("R{r}")).collect();
    text += &format!(
        "const S: Service = {{ label: \"s\", requires: [{}] }}\n",
        required.join(", ")
    );
    for n in 1..=2 {
        text += &format!("tolerates(S, {n}).over(\"zone\")\n");
        text += &format!(
            "const P{n}: Property = {{ label: \"p\", holds: recovers(S).over(\"zone\").faults({n}) }}\n"
        );
    }
    text
}

#[test]
fn recovery_without_repair_is_tolerance_on_random_models() {
    let (mut met, mut unmet, mut failover_paths, mut graced, mut held_by_primary) = (0, 0, 0, 0, 0);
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
        held_by_primary += usize::from(text.contains("replication: \"none\""));
        graced += usize::from(GRACES.iter().any(|g| text.contains(&format!(", {g})"))));
    }
    assert!(graced >= 50, "graces in {graced} models");
    assert!(
        held_by_primary >= 50,
        "replication none in {held_by_primary} models"
    );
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
/// Backup intervals, retentions and detection times of the corruption scenarios, all multiples
/// of 30 minutes. They are small sets so that a retention often equals an interval plus a
/// detection time exactly, which is where the usable-backup rule changes.
const INTERVALS: [&str; 3] = ["1h", "90m", "3h"];
const RETENTIONS: [&str; 6] = ["30m", "1h", "2h", "4h", "7h", "12h"];
const DETECTIONS: [&str; 5] = ["0s", "30m", "1h", "3h", "6h"];

/// About half the k-of-n roles keep `replicas` (docs/replicas.md), and half of those hold data, drawn from their own
/// stream so the rest of the model stays as it was: `R` from `needs` up to the units there
/// are, spread over the data centres, over the racks when every member is in one, or not.
/// Empty when the units cannot hold `needs` copies. `placed` holds each component's place.
fn replicas_text(
    ring: &mut Rng,
    role: &RoleDraw,
    placed: &[(String, String)],
    dcs: usize,
) -> String {
    if !ring.chance(50) {
        return String::new();
    }
    let place = |c: usize| placed[c].1.as_str();
    let dc = |c: usize| match place(c).strip_prefix("Rk") {
        Some(k) => format!("Dc{}", k.parse::<usize>().unwrap() % dcs),
        None => place(c).to_string(),
    };
    let all_racked = role.members.iter().all(|&c| place(c).starts_with("Rk"));
    let mut choices: Vec<(Option<&str>, usize)> = vec![(None, role.members.len())];
    let distinct = |f: &dyn Fn(usize) -> String| {
        let mut seen: Vec<String> = role.members.iter().map(|&c| f(c)).collect();
        seen.sort();
        seen.dedup();
        seen.len()
    };
    choices.push((Some("dc"), distinct(&dc)));
    if all_racked {
        choices.push((Some("rack"), distinct(&|c| place(c).to_string())));
    }
    let (spread, units) = choices[ring.between(0, choices.len() - 1)];
    if units < role.needs {
        return String::new();
    }
    let count = ring.between(role.needs, units);
    // Half the rings hold data. They have no backups, and no scenario corrupts them.
    let data = if ring.chance(50) {
        r#", replication: "sync""#
    } else {
        ""
    };
    match spread {
        Some(level) => format!(", replicas: {count}, spreadOver: \"{level}\"{data}"),
        None => format!(", replicas: {count}{data}"),
    }
}

/// A model for recovery times: a three-deep `in` chain (region, data centre, rack),
/// components placed in racks or data centres, roles that are failover or k-of-n up to n,
/// `requires` edges (some soft) pointing at lower roles, and a service over one to three
/// roles. About a third of the domains and components have no `maxRepair`. Some failover roles
/// carry `replication`, and some of those have backup components, with or without `maxRestore`.
/// The replication and backup choices come from a second stream, so the structure above is the
/// one a model without them would have. The backups' intervals and retentions, and the two
/// scenarios `Corrupt0` and `Corrupt1` that corrupt one or two replicated roles, come from a third.
///
/// The model is drawn first and written afterwards, because a component declares the roles it
/// fulfils and the domains it is in.
fn random_timed_model(seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5851_F42D);
    let mut data = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x1357_9BDF);
    let mut corr = Rng(seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) ^ 0x2468_ACE0);
    let mut ring = Rng(seed.wrapping_mul(0xA076_1D64_78BD_642F) ^ 0x0F1E_2D3C);
    // Some k-of-n roles switch, from a stream of their own (docs/transitions.md).
    let mut takeover = Rng(seed.wrapping_mul(0x8CB9_2BA7_2F3D_8DD7) ^ 0x7A6B_5C4D);
    // Some dependencies are needed only to start, from another (docs/transitions.md).
    let mut begin = Rng(seed.wrapping_mul(0x94D0_49BB_1331_11EB) ^ 0x6E5D_4C3B);
    // Most soft dependencies get a grace, from a stream of their own.
    let mut delay = Rng(seed.wrapping_mul(0xE703_7ED1_A0B4_28DB) ^ 0x3C2D_1E0F);
    let mut grace = move || {
        delay
            .chance(75)
            .then(|| GRACES[delay.between(0, GRACES.len() - 1)])
    };
    let mut replicated: Vec<usize> = Vec::new();
    let repair = |rng: &mut Rng, percent: u64| {
        if rng.chance(percent) {
            format!(
                ", maxRepair: {}",
                REPAIRS[rng.between(0, REPAIRS.len() - 1)]
            )
        } else {
            String::new()
        }
    };
    let dcs = rng.between(2, 3);
    let racks = rng.between(3, 5);
    let reg_repair = repair(&mut rng, 50);
    let dc_repairs: Vec<String> = (0..dcs).map(|_| repair(&mut rng, 50)).collect();
    let rack_repairs: Vec<String> = (0..racks).map(|_| repair(&mut rng, 60)).collect();
    let comps = rng.between(5, 9);
    let placed: Vec<(String, String)> = (0..comps)
        .map(|_| {
            let figures = repair(&mut rng, 65);
            let place = if rng.chance(80) {
                format!("Rk{}", rng.between(0, racks - 1))
            } else {
                format!("Dc{}", rng.between(0, dcs - 1))
            };
            (figures, place)
        })
        .collect();
    let nroles = rng.between(2, 4);
    let mut lowest = vec![nroles; comps];
    let mut roles: Vec<RoleDraw> = Vec::new();
    // The switchover and replication text of each failover role.
    let mut failover_text: Vec<String> = Vec::new();
    for r in 0..nroles {
        let size = rng.between(2, comps.min(4));
        let mut members: Vec<usize> = Vec::new();
        while members.len() < size {
            let c = rng.between(0, comps - 1);
            if !members.contains(&c) {
                members.push(c);
            }
        }
        let mut primaries = 0;
        let (fencing, needs) = if rng.chance(50) {
            let sw = SWITCHOVERS[rng.between(0, SWITCHOVERS.len() - 1)];
            let replication = if data.chance(60) {
                replicated.push(r);
                match data.between(0, 2) {
                    0 => r#", replication: "sync""#,
                    1 => r#", replication: "async", maxLag: 30s"#,
                    _ => r#", replication: "none""#,
                }
            } else {
                ""
            };
            failover_text.push(format!(
                r#", mode: "failover", switchover: {sw}{replication}"#
            ));
            (Some("false"), 1)
        } else {
            let needs = rng.between(1, size);
            // A consensus role from the data stream, where `needs` is already the majority
            // (docs/consensus.md).
            if needs == size / 2 + 1 && data.chance(50) {
                replicated.push(r);
                failover_text.push(r#", mode: "consensus", replication: "sync""#.to_string());
            } else if takeover.chance(40) {
                let sw = SWITCHOVERS[takeover.between(0, SWITCHOVERS.len() - 1)];
                if takeover.chance(50) {
                    primaries = needs;
                }
                failover_text.push(format!(", switchover: {sw}"));
            } else {
                failover_text.push(String::new());
            }
            (None, needs)
        };
        for &c in &members {
            lowest[c] = lowest[c].min(r);
        }
        let switches = fencing.is_some() || failover_text[r].contains("switchover");
        let requires = (r > 0 && rng.chance(35)).then(|| {
            let soft = rng.chance(25);
            Need {
                role: rng.between(0, r - 1),
                soft,
                grace: if soft { grace() } else { None },
                start: false,
            }
        });
        let requires = requires.map(|need| Need {
            start: switches && begin.chance(35),
            ..need
        });
        roles.push(RoleDraw {
            fencing,
            primaries,
            needs,
            members,
            requires,
        });
    }
    let comp_requires: Vec<Option<Need>> = lowest
        .iter()
        .map(|&low| {
            (low > 0 && rng.chance(35)).then(|| {
                let soft = rng.chance(25);
                Need {
                    role: rng.between(0, low - 1),
                    soft,
                    grace: if soft { grace() } else { None },
                    start: false,
                }
            })
        })
        .map(|need: Option<Need>| {
            need.map(|need| Need {
                start: begin.chance(30),
                ..need
            })
        })
        .collect();
    // Backup components: where each is, what it restores in, and what role it backs up.
    let mut backups: Vec<(String, String, String, usize)> = Vec::new();
    for &r in &replicated {
        for _ in 0..data.between(0, 2) {
            let place = if data.chance(70) {
                format!("Rk{}", data.between(0, racks - 1))
            } else {
                format!("Dc{}", data.between(0, dcs - 1))
            };
            let restore = if data.chance(60) {
                format!(
                    ", maxRestore: {}",
                    RESTORES[data.between(0, RESTORES.len() - 1)]
                )
            } else {
                String::new()
            };
            let interval = INTERVALS[corr.between(0, INTERVALS.len() - 1)];
            let retention = RETENTIONS[corr.between(0, RETENTIONS.len() - 1)];
            backups.push((
                format!(
                    ", backupInterval: {interval}, retention: {retention}{}",
                    repair(&mut data, 50)
                ),
                restore,
                place,
                r,
            ));
        }
    }
    let mut served: Vec<String> = Vec::new();
    for r in 0..nroles {
        if r == 0 || rng.chance(50) {
            let soft = r > 0 && rng.chance(20);
            served.push(
                Need {
                    role: r,
                    soft,
                    grace: if soft { grace() } else { None },
                    start: false,
                }
                .text(),
            );
        }
    }

    let mut text = String::new();
    // The levels below a region are types of their own; a rack and a data centre are no zone.
    text += "interface Dc extends Domain { level: \"dc\" }\n";
    text += "interface Rack extends Domain { level: \"rack\" }\n";
    text += &format!("const Reg: Region = {{ label: \"r\"{reg_repair} }}\n");
    for (d, repair) in dc_repairs.iter().enumerate() {
        text += &format!("const Dc{d}: Dc = {{ label: \"d\"{repair}, in: Reg }}\n");
    }
    for (k, repair) in rack_repairs.iter().enumerate() {
        text += &format!(
            "const Rk{k}: Rack = {{ label: \"k\"{repair}, in: Dc{} }}\n",
            k % dcs
        );
    }
    for (c, (figures, place)) in placed.iter().enumerate() {
        text += &format!(
            "const C{c}: Component = {{ label: \"c\", type: \"vm\"{figures}, in: {place}{} }}\n",
            component_clauses(c, &roles, comp_requires[c])
        );
    }
    for (n, (repair, restore, place, r)) in backups.iter().enumerate() {
        text += &format!(
            "const B{n}: Component = {{ label: \"b\", type: \"s3\"{repair}{restore}, in: {place}, backsUp: R{r} }}\n"
        );
    }
    for (r, role) in roles.iter().enumerate() {
        match role.fencing {
            Some(_) => {
                text += &format!(
                    "const R{r}: Role = {{ label: \"r\", needs: 1{}",
                    failover_text[r]
                )
            }
            None => {
                text += &format!("const R{r}: Role = {{ label: \"r\", needs: {}", role.needs);
                // Drawn for every k-of-n role, so the ring stream stays as it was.
                let ring_text = replicas_text(&mut ring, role, &placed, dcs);
                text += if failover_text[r].is_empty() {
                    &ring_text
                } else {
                    &failover_text[r]
                };
            }
        }
        if let Some(dep) = role.requires {
            text += &format!(", requires: [{}]", dep.text());
        }
        text += " }\n";
    }
    text += &format!(
        "const S: Service = {{ label: \"s\", requires: [{}] }}\n",
        served.join(", ")
    );
    if !replicated.is_empty() {
        for k in 0..2 {
            let detection = DETECTIONS[corr.between(0, DETECTIONS.len() - 1)];
            let mut hit: Vec<usize> = Vec::new();
            for _ in 0..corr.between(1, 2) {
                let r = replicated[corr.between(0, replicated.len() - 1)];
                if !hit.contains(&r) {
                    hit.push(r);
                }
            }
            let list: Vec<String> = hit.iter().map(|r| format!("R{r}")).collect();
            text += &format!(
                "const Corrupt{k}: Scenario = {{ label: \"c\", maxDetection: {detection}, corrupts: [{}] }}\n",
                list.join(", ")
            );
        }
    }
    text
}

/// Seconds in a number of hours that is a whole number of them.
fn seconds(hours: &Ratio) -> i64 {
    let s = hours * Ratio::from_integer(3600.into());
    assert!(s.is_integer(), "{hours}h");
    s.to_integer().to_i64().expect("a small duration")
}

fn gcd(a: i64, b: i64) -> i64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

/// Whether a backup that snapshots every `interval` seconds and keeps each snapshot for
/// `retention` seconds still holds, at the time the corruption is noticed (0), a snapshot taken
/// before the corruption, whenever the corruption happened in `[-detection, 0]` and whatever
/// phase the snapshots have. Found by trying every phase and every corruption time on the grid
/// of the gcd of the three durations; it never evaluates `retention >= interval + detection`.
///
/// A snapshot taken at the very moment of the corruption holds it, so the newest usable one is
/// the newest strictly before. The worst case lies on the grid: only the newest snapshot before
/// the corruption matters, and the corruption time and the phase can both be moved onto it.
fn usable_by_enumeration(interval: i64, retention: i64, detection: i64) -> bool {
    let grid = gcd(gcd(interval, detection), retention).max(1);
    (0..interval).step_by(grid as usize).all(|phase| {
        (-detection..=0).step_by(grid as usize).all(|corrupted_at| {
            let before = corrupted_at - grid;
            let newest = before - (before - phase).rem_euclid(interval);
            -newest <= retention
        })
    })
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
    /// The roles whose data is corrupted, and the longest time to notice it in seconds.
    corrupts: &'a [RoleId],
    detection: i64,
    /// How `soft(X, g)` is read: as written, or as if it were `soft(X)` or `X`.
    graces: Graces,
}

#[derive(Clone, Copy, PartialEq)]
enum Graces {
    Written,
    Soft,
    Hard,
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

    /// Whether the backup `b` can restore a corrupted role: it was kept long enough, found by
    /// enumerating the corruption time against the snapshot times.
    fn usable(&self, b: ComponentId) -> bool {
        let backup = self.model.component(b);
        match (&backup.backup_interval_hours, &backup.retention_hours) {
            (Some(interval), Some(retention)) => {
                usable_by_enumeration(seconds(interval), seconds(retention), self.detection)
            }
            _ => false,
        }
    }

    /// Whether `c` is up at `t` apart from its data: the restore onto it starts once it is
    /// (docs/rto.md).
    fn bare_up(&self, c: ComponentId, t: &Ratio) -> bool {
        let comp = self.model.component(c);
        *t >= Ratio::zero()
            && self.own_up(Basic::Component(c), t)
            && comp.placed.iter().all(|&d| self.up(Node::Domain(d), t))
            && self.hard_up(&comp.requires, t)
    }

    /// Whether `c` has its data at `t`: unless it belongs to a role with `replication` that
    /// lost every copy or is corrupted, a backup that survived, and that a corruption left
    /// usable, must have been up a restore ago.
    fn data_back(&self, c: ComponentId, t: &Ratio) -> bool {
        self.model.roles.iter().enumerate().all(|(i, role)| {
            let Some(clause) = &role.replication else {
                return true;
            };
            if !role.members.contains(&c) {
                return true;
            }
            let corrupted = self.corrupts.contains(&RoleId(i as u32));
            // A ring that lost writes serves again without them (docs/replicas.md).
            if role.replicas.is_some() && !corrupted {
                return true;
            }
            let holders = match clause.mode {
                Replication::None => {
                    vec![role.primaries.first().copied().unwrap_or(role.members[0])]
                }
                _ => role.members.clone(),
            };
            // A consensus role keeps its data while a majority of its members kept theirs
            // (docs/consensus.md); otherwise every member waits for a restore.
            let kept = holders.iter().filter(|&&h| !self.destroyed(h)).count();
            let kept_enough = if role.consensus {
                kept >= role.needs as usize
            } else {
                kept > 0
            };
            (!corrupted && kept_enough)
                || role.backups.iter().any(|&b| {
                    !self.destroyed(b)
                        && (!corrupted || self.usable(b))
                        && (self.restore)(b).is_some_and(|d| {
                            let start = t - d;
                            self.up(Node::Component(b), &start) && self.bare_up(c, &start)
                        })
                })
        })
    }

    /// Whether member `c` of failover role `r` has the role's data at `t`, so that it can
    /// serve (docs/rto.md). Without `replication`, always. With `"none"`, while the primary
    /// kept its one copy, only the primary: a standby holds no data. With `"sync"` or
    /// `"async"`, while some member kept its copy, only those that did: one that came back
    /// empty has nothing to serve. Once every copy is lost or corrupted, a member a restore
    /// has refilled.
    fn holds(&self, r: RoleId, c: ComponentId, t: &Ratio) -> bool {
        let role = self.model.role(r);
        let Some(clause) = &role.replication else {
            return true;
        };
        if !self.corrupts.contains(&r) {
            let kept = role.members.iter().filter(|&&m| !self.destroyed(m)).count();
            if role.consensus {
                // A member back empty does not vote while the majority kept the data; once
                // the majority lost it, every member waits for a restore.
                return if kept >= role.needs as usize {
                    !self.destroyed(c)
                } else {
                    self.data_back(c, t)
                };
            }
            match clause.mode {
                Replication::None if !self.destroyed(role.primaries[0]) => {
                    return c == role.primaries[0];
                }
                Replication::None => {}
                _ if role.members.iter().any(|&m| !self.destroyed(m)) => return !self.destroyed(c),
                _ => {}
            }
        }
        self.data_back(c, t)
    }

    /// Whether every `start(X)` target in `deps` is up at `t` (docs/transitions.md).
    fn started(&self, deps: &[Dep], t: &Ratio) -> bool {
        deps.iter()
            .filter(|d| d.hold == Hold::Start)
            .all(|d| self.up(d.target.node(), t))
    }

    /// A dependency with a grace `g` stops its dependant at `t` when its target is down at
    /// `t` and `t > g`: every failure is at 0 (docs/delayed.md).
    fn hard_up(&self, deps: &[Dep], t: &Ratio) -> bool {
        deps.iter().all(|d| match (&d.hold, self.graces) {
            (Hold::Soft, _) | (Hold::Start, _) | (Hold::SoftFor(_), Graces::Soft) => true,
            (Hold::Hard, _) | (Hold::SoftFor(_), Graces::Hard) => self.up(d.target.node(), t),
            (Hold::SoftFor(g), Graces::Written) => t <= g || self.up(d.target.node(), t),
        })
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
                let back = |at: &Ratio| {
                    self.own_up(Basic::Component(c), at)
                        && comp.placed.iter().all(|&d| self.up(Node::Domain(d), at))
                };
                // Down at 0, it is up again only while its `start(X)` targets are.
                back(t)
                    && (back(&Ratio::zero()) || self.started(&comp.requires, t))
                    && self.hard_up(&comp.requires, t)
                    && self.data_back(c, t)
            }
            Node::Role(r) => {
                let role = m.role(r);
                let members_up = if role.failover {
                    let primary = role.primaries[0];
                    let before = t - role.switchover_hours.clone().unwrap();
                    (self.up(Node::Component(primary), t) && self.holds(r, primary, t))
                        || role.members.iter().filter(|&&c| c != primary).any(|&c| {
                            self.up(Node::Component(c), &before)
                                && self.holds(r, c, &before)
                                && self.started(&role.requires, &before)
                        })
                } else if role.switching() {
                    // docs/transitions.md: a spare takes a slot `switchover` after it is up;
                    // with every member serving, the share of a member down at 0 moves
                    // `switchover` after enough members are up.
                    let before = t - role.switchover_hours.clone().unwrap();
                    let up = |c: ComponentId, at: &Ratio| self.up(Node::Component(c), at);
                    let needs = role.needs as usize;
                    if role.primaries.is_empty() {
                        let live = |at: &Ratio| role.members.iter().filter(|&&c| up(c, at)).count();
                        let moved = live(&before) >= needs && self.started(&role.requires, &before);
                        live(t) >= needs
                            && role
                                .members
                                .iter()
                                .all(|&c| up(c, &Ratio::zero()) || up(c, t) || moved)
                    } else {
                        let held = role.primaries.iter().filter(|&&p| up(p, t)).count();
                        let taken = role
                            .members
                            .iter()
                            .filter(|&&c| {
                                !role.primaries.contains(&c)
                                    && up(c, &before)
                                    && self.started(&role.requires, &before)
                            })
                            .count();
                        held + taken >= needs
                    }
                } else if let Some(replicas) = &role.replicas {
                    // Count what failed: members, or the domains of the level that hold one.
                    let count = |of: &mut dyn Iterator<Item = &ComponentId>| match &replicas.spread
                    {
                        None => of.count(),
                        Some(level) => {
                            let mut at: Vec<DomainId> =
                                of.flat_map(|&c| domains_at(m, c, level)).collect();
                            at.sort();
                            at.dedup();
                            at.len()
                        }
                    };
                    let spare = (replicas.count - role.needs) as usize;
                    // While the units that kept their data are enough to serve, a member back
                    // empty serves nothing (docs/replicas.md).
                    let empty_ones_wait = role.replication.is_some()
                        && !self.corrupts.contains(&r)
                        && count(&mut role.members.iter().filter(|&&c| self.destroyed(c))) <= spare;
                    count(&mut role.members.iter().filter(|&&c| {
                        !self.up(Node::Component(c), t) || (empty_ones_wait && self.destroyed(c))
                    })) <= spare
                } else {
                    let live = role
                        .members
                        .iter()
                        .filter(|&&c| {
                            self.up(Node::Component(c), t)
                                && (!role.consensus || self.holds(r, c, t))
                        })
                        .count();
                    live >= role.needs as usize
                };
                members_up && self.hard_up(&role.requires, t)
            }
            Node::Service(s) => self.hard_up(&m.service(s).requires, t),
            Node::Network(n) => {
                let net = m.network(n);
                self.own_up(Basic::Network(n), t)
                    && net.placed.iter().all(|&d| self.up(Node::Domain(d), t))
                    && net.part_of.is_none_or(|p| self.up(Node::Network(p), t))
            }
            Node::Link(l) => {
                self.own_up(Basic::Link(l), t)
                    && m.link(l)
                        .placed
                        .iter()
                        .all(|&d| self.up(Node::Domain(d), t))
            }
            Node::Flow(f) => m
                .flow(f)
                .paths
                .iter()
                .any(|p| p.elements().all(|e| self.up(e, t))),
            Node::Scenario(_)
            | Node::Firewall(_)
            | Node::PermissionSet(_)
            | Node::Account(_)
            | Node::Policy(_)
            | Node::Guardrail(_)
            | Node::UnreadGuardrail(_) => true,
        }
    }

    /// The times the state can change at, sorted: 0, a grace, a finite repair, or a repair
    /// plus the switchovers of any set of failover roles and the restores of any set of
    /// backups. The state is constant strictly between two of them.
    fn times(&self) -> Vec<Ratio> {
        let mut base = vec![Ratio::zero()];
        for dep in self
            .model
            .components
            .iter()
            .flat_map(|c| &c.requires)
            .chain(self.model.roles.iter().flat_map(|r| &r.requires))
            .chain(self.model.services.iter().flat_map(|s| &s.requires))
        {
            if let Hold::SoftFor(g) = &dep.hold {
                base.push(g.clone());
            }
        }
        base.extend(self.failed.iter().filter_map(|&b| (self.repair)(b)));
        let mut switchovers: Vec<Ratio> = self
            .model
            .roles
            .iter()
            .filter_map(|r| r.switchover_hours.clone())
            .collect();
        // A restore can come twice on one path: onto a member, then onto another that needs
        // the first through its `requires`.
        for role in &self.model.roles {
            for restore in role.backups.iter().filter_map(|&b| (self.restore)(b)) {
                switchovers.push(restore.clone());
                switchovers.push(restore);
            }
        }
        // Every sum of a subset, built one term at a time with duplicates dropped.
        let mut sums = vec![Ratio::zero()];
        for sw in &switchovers {
            let more: Vec<Ratio> = sums.iter().map(|s| s + sw).collect();
            sums.extend(more);
            sums.sort();
            sums.dedup();
        }
        let mut times: Vec<Ratio> = sums
            .iter()
            .flat_map(|sum| base.iter().map(move |b| b + sum))
            .collect();
        times.sort();
        times.dedup();
        times
    }

    /// The first of [`Self::times`] from which the service is up at every time and between
    /// every two; `None` when it is down after the last. A grace can take a service that was
    /// up at 0 down, so it need not stay up from the first time it is up.
    fn back(&self, s: ServiceId) -> Option<Ratio> {
        let times = self.times();
        let last = times.last().expect("0 is a time").clone();
        if !self.up(Node::Service(s), &(&last + Ratio::one())) {
            return None;
        }
        let mut back = last.clone();
        for (i, t) in times.iter().enumerate().rev() {
            let between = times
                .get(i + 1)
                .map(|next| (t + next) / Ratio::from_integer(2.into()));
            if !between.is_none_or(|m| self.up(Node::Service(s), &m)) {
                break;
            }
            if !self.up(Node::Service(s), t) {
                break;
            }
            back = t.clone();
        }
        Some(back)
    }

    /// Whether the service is down at some time: at one of [`Self::times`], between two of
    /// them, or after the last.
    fn ever_down(&self, s: ServiceId) -> bool {
        let times = self.times();
        let after = times.last().expect("0 is a time") + Ratio::one();
        let between = times
            .windows(2)
            .map(|w| (&w[0] + &w[1]) / Ratio::from_integer(2.into()));
        times
            .iter()
            .cloned()
            .chain(between)
            .chain([after])
            .any(|t| !self.up(Node::Service(s), &t))
    }
}

/// `survives`, the cut sets and the figures read one circuit, where `soft(X, g)` is a hard edge
/// to `X` with every event back by `g` counted up (docs/delayed.md). Every failure is at 0 and
/// lasts its `maxRepair`, so the service is `Down` in the circuit exactly when the simulation
/// has it down at some time. Switchovers are 0 and nothing is destroyed: the circuit reads
/// neither, by design.
#[test]
fn the_circuit_stops_a_service_exactly_when_the_simulation_ever_does() {
    let (mut checked_cases, mut waits, mut spares) = (0, 0, 0);
    for seed in 0..300u64 {
        let mut text = random_timed_model(seed);
        for sw in SWITCHOVERS {
            text = text.replace(&format!("switchover: {sw}"), "switchover: 0s");
        }
        let (model, diags) = load(vec![("m.infra".into(), text.clone())]);
        let checked = Checked::new(&model, diags)
            .unwrap_or_else(|d| panic!("seed {seed} does not check: {d:?}\n{text}"));
        let circuit = Circuit::build(&checked, Basis::Estimate);
        let s = ServiceId(0);
        let root = circuit.root(Node::Service(s));
        let events: Vec<Basic> = (0..model.domains.len() as u32)
            .map(|i| Basic::Domain(DomainId(i)))
            .chain((0..model.components.len() as u32).map(|i| Basic::Component(ComponentId(i))))
            .collect();
        let bounded = |b: Basic| model.basic_figures(b).max_repair_hours;
        let mut rng = Rng(seed ^ 0x0BAD_CAFE);
        let mut srng = Rng(seed ^ 0x5747_A27E);
        for _ in 0..40 {
            let mut failed: Vec<Basic> = (0..rng.between(0, 4))
                .map(|_| events[rng.between(0, events.len() - 1)])
                .collect();
            failed.extend(start_failures(&model, &mut srng));
            let simulate = |graces| {
                Simulation {
                    model: &model,
                    failed: &failed,
                    destroys: &[],
                    repair: &bounded,
                    restore: &|_| None,
                    corrupts: &[],
                    detection: 0,
                    graces,
                }
                .ever_down(s)
            };
            let down =
                circuit.level(root, &|e| failed.contains(&circuit.event_node(e))) == Level::Down;
            assert_eq!(
                down,
                simulate(Graces::Written),
                "seed {seed}, failed {failed:?}\n{text}"
            );
            checked_cases += 1;
            waits += usize::from(down != simulate(Graces::Soft));
            spares += usize::from(down != simulate(Graces::Hard));
        }
    }
    assert_eq!(checked_cases, 12000);
    assert!(waits >= 30, "a grace that ran out {waits}");
    assert!(spares >= 30, "a grace that spared the service {spares}");
}

/// A component that needs a role to start, with that role's members: failing them together
/// makes the component wait for the role (docs/transitions.md). Drawn from its own stream.
fn start_failures(model: &Model, rng: &mut Rng) -> Vec<Basic> {
    let waiting: Vec<(ComponentId, RoleId)> = model
        .components
        .iter()
        .enumerate()
        .flat_map(|(i, comp)| {
            comp.requires
                .iter()
                .filter(|d| d.hold == Hold::Start)
                .filter_map(move |d| d.target.role().map(|r| (ComponentId(i as u32), r)))
        })
        .collect();
    if waiting.is_empty() || !rng.chance(40) {
        return Vec::new();
    }
    let (c, r) = waiting[rng.between(0, waiting.len() - 1)];
    let mut out = vec![Basic::Component(c)];
    out.extend(model.role(r).members.iter().map(|&m| Basic::Component(m)));
    out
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
        let mut crng = Rng(seed ^ 0xC0DE_C0DE);
        let mut srng = Rng(seed ^ 0x5747_A27E);
        for _ in 0..12 {
            let size = rng.between(0, 4);
            let mut failed: Vec<Basic> = (0..size)
                .map(|_| events[rng.between(0, events.len() - 1)])
                .collect();
            failed.extend(start_failures(&model, &mut srng));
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
            for (i, role) in model.roles.iter().enumerate() {
                if role.consensus && role.members.iter().any(|c| destroyed.contains(c)) {
                    if majority_lost(&model, RoleId(i as u32), &destroyed) {
                        seen.majority_lost += 1;
                    } else {
                        seen.majority_kept += 1;
                    }
                }
            }
            // About a third of the cases, in a model that has them, also corrupt data.
            let corrupting = (!model.scenarios.is_empty() && crng.chance(35)).then(|| {
                model.scenario(ScenarioId(crng.between(0, model.scenarios.len() - 1) as u32))
            });
            let corruption = corrupting.and_then(|sc| sc.corruption());
            let corrupts = corrupting.map_or(&[][..], |sc| &sc.corrupts[..]);
            let detection = corruption.map_or(0, |c| seconds(c.max_detection));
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
                    corrupts,
                    detection,
                    graces: Graces::Written,
                };
                let simulated = simulated.back(s);
                let read_as = |graces| {
                    Simulation {
                        model: &model,
                        failed: &failed,
                        destroys: &destroys,
                        repair: &|b| bounded(b).or_else(|| (!never).then(Ratio::zero)),
                        restore: &restoring,
                        corrupts,
                        detection,
                        graces,
                    }
                    .back(s)
                };
                if simulated != read_as(Graces::Soft) {
                    seen.grace_waits += 1;
                }
                if simulated != read_as(Graces::Hard) {
                    seen.grace_spares += 1;
                }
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
                        corruption,
                        time: &stand_in,
                    }),
                );
                if !destroys.is_empty() && got.time != recover(&model, s, &repair, None).time {
                    seen.restore_matters += 1;
                }
                if let Some(c) = corruption {
                    let plain = Restore {
                        destroyed: &destroyed,
                        corruption: None,
                        time: &stand_in,
                    };
                    seen.corrupted += 1;
                    seen.corruption_matters +=
                        usize::from(got.time != recover(&model, s, &repair, Some(&plain)).time);
                    seen.note_backups(&model, c.roles, c.max_detection);
                }
                let want = simulated.map_or(Time::Never, Time::At);
                assert_eq!(
                    got.time,
                    want,
                    "seed {seed}, failed {failed:?}, destroys {destroys:?}, corrupts {corrupts:?}, unbounded as {}\n{text}",
                    if never { "never" } else { "free" }
                );
                seen.note(&model, &got);
            }
        }
    }
    assert!(seen.grace_waits >= 50, "grace waits {}", seen.grace_waits);
    assert!(
        seen.grace_spares >= 50,
        "grace spares {}",
        seen.grace_spares
    );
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
    eprintln!(
        "held by primary {} majority kept {} lost {}",
        seen.held_by_primary, seen.majority_kept, seen.majority_lost
    );
    assert!(
        seen.majority_kept >= 20,
        "majority kept {}",
        seen.majority_kept
    );
    assert!(
        seen.majority_lost >= 20,
        "majority lost {}",
        seen.majority_lost
    );
    assert!(
        seen.held_by_primary >= 20,
        "held by primary {}",
        seen.held_by_primary
    );
    eprintln!(
        "ring {} spread {} data {}",
        seen.ring, seen.spread_ring, seen.data_ring
    );
    assert!(seen.data_ring >= 50, "data ring {}", seen.data_ring);
    assert!(seen.ring >= 100, "ring {}", seen.ring);
    assert!(seen.spread_ring >= 50, "spread ring {}", seen.spread_ring);
    assert!(seen.within >= 100, "within {}", seen.within);
    assert!(
        seen.restore_matters >= 200,
        "restore matters {}",
        seen.restore_matters
    );
    assert!(seen.by_restore >= 20, "by restore {}", seen.by_restore);
    // A member repaired after its backup was up, then restored onto (audit D3).
    assert!(
        seen.restored_onto >= 5,
        "restored onto {}",
        seen.restored_onto
    );
    assert!(
        seen.through_backup >= 3,
        "through backup {}",
        seen.through_backup
    );
    // The corruption cases reach the usable-backup rule from both sides and on its boundary.
    assert!(seen.corrupted >= 1000, "corrupted {}", seen.corrupted);
    assert!(
        seen.corruption_matters >= 500,
        "corruption matters {}",
        seen.corruption_matters
    );
    assert!(seen.usable >= 500, "usable {}", seen.usable);
    assert!(
        seen.kept_too_short >= 500,
        "kept too short {}",
        seen.kept_too_short
    );
    assert!(
        seen.exactly_enough >= 80,
        "exactly enough {}",
        seen.exactly_enough
    );
}

/// The domains of `level` above component `c`, walking `in` and the domains' parents.
fn domains_at(m: &Model, c: ComponentId, level: &str) -> Vec<DomainId> {
    let mut out = Vec::new();
    let mut todo: Vec<DomainId> = m.component(c).placed.clone();
    while let Some(d) = todo.pop() {
        if m.domain(d).level.as_deref() == Some(level) {
            out.push(d);
        }
        todo.extend(m.domain(d).parents.iter().copied());
    }
    out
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
    /// A path through a role with `replicas`, one with `spreadOver`, and one that holds data.
    ring: usize,
    spread_ring: usize,
    data_ring: usize,
    /// A path through a failover role whose one copy is the primary's (audit D1).
    held_by_primary: usize,
    /// Cases where a consensus role lost data on some member, and kept or lost its majority
    /// (audit D4).
    majority_kept: usize,
    majority_lost: usize,
    /// A repair of a domain below another one.
    within: usize,
    /// Cases where the restore rule changed the time against a run without it.
    restore_matters: usize,
    /// A path that ends in a restore from a backup that was up, or waits for one.
    by_restore: usize,
    /// A path that ends in a member's repair and the restore onto it after.
    restored_onto: usize,
    /// A path that goes through a backup that had to come up first.
    through_backup: usize,
    /// Cases that corrupt a role, and those where that changed the time against a run that
    /// only destroys.
    corrupted: usize,
    corruption_matters: usize,
    /// Backups of a corrupted role that are usable, that retention made unusable, and the
    /// usable ones whose retention is exactly the interval plus the detection time.
    usable: usize,
    kept_too_short: usize,
    exactly_enough: usize,
    /// Cases where reading the graces as written changed the time against reading each
    /// `soft(X, g)` as `soft(X)`, and against reading it as `X`.
    grace_waits: usize,
    grace_spares: usize,
}

impl Coverage {
    fn note_backups(&mut self, model: &Model, roles: &[RoleId], detection: &Ratio) {
        for &r in roles {
            for &b in &model.role(r).backups {
                let c = model.component(b);
                let (Some(interval), Some(retention)) =
                    (&c.backup_interval_hours, &c.retention_hours)
                else {
                    continue;
                };
                if usable_by_enumeration(seconds(interval), seconds(retention), seconds(detection))
                {
                    self.usable += 1;
                } else {
                    self.kept_too_short += 1;
                }
                // Equal to interval + detection is the boundary the rule turns on.
                if *retention == interval + detection {
                    self.exactly_enough += 1;
                }
            }
        }
    }

    fn note(&mut self, model: &Model, r: &Recovery) {
        match r.time {
            Time::Never => self.never += 1,
            Time::At(ref t) if t.is_zero() => self.zero += 1,
            _ => {}
        }
        match r.path.end {
            End::Switchover(_) => self.by_switchover += 1,
            End::Restore(..) => self.by_restore += 1,
            End::RepairThenRestore(..) => {
                self.by_restore += 1;
                self.restored_onto += 1;
            }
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
            for s in &r.path.steps {
                if let Node::Role(role) = s.node {
                    let role_ = model.role(role);
                    if role_.failover
                        && role_
                            .replication
                            .as_ref()
                            .is_some_and(|c| c.mode == Replication::None)
                    {
                        self.held_by_primary += 1;
                    }
                    if let Some(replicas) = &model.role(role).replicas {
                        self.ring += 1;
                        self.spread_ring += usize::from(replicas.spread.is_some());
                        self.data_ring += usize::from(model.role(role).replication.is_some());
                    }
                }
            }
        }
    }
}
