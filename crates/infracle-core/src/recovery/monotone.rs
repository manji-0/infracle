//! Recovery time is monotone, and `judge` is sound (docs/rto.md), checked on random models.
//!
//! * Raising one repair or restore input, to a larger time, to that plus a hair, or to never,
//!   never lowers the time at the service. The repair inputs are the domains, components,
//!   networks that can fail by themselves, and links.
//! * `judge` assumes: for every assignment of the unbounded inputs, with the bounded ones at
//!   their bound, `free <= T <= bound`, where `bound` sets every unbounded input to never and
//!   `free` to 0. So `Met` holds for every assignment, `Unmet` fails for every one, and a
//!   `Waiting` pivot can rest on `T(A) <= T(A')` for never-sets `A` inside `A'`.
//!
//! The counters at the end fail the test when the generator stops reaching a case.

use super::*;
use crate::ids::{Basic, ComponentId, DomainId, LinkId, NetworkId, ScenarioId, ServiceId};
use crate::loss::destroyed_components;
use crate::{load, Checked};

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

    /// A number in `lo..=hi`.
    fn between(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next() % (hi - lo + 1) as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

// ---- generator ---------------------------------------------------------------------------

const REPAIRS: [&str; 7] = ["20s", "75s", "4m", "13m", "1h", "95m", "3h"];
const SWITCHOVERS: [&str; 4] = ["5s", "30s", "1m", "7m"];
const RESTORES: [&str; 4] = ["10s", "3m", "11m", "50m"];
const INTERVALS: [&str; 3] = ["1h", "90m", "3h"];
const RETENTIONS: [&str; 6] = ["30m", "1h", "2h", "4h", "7h", "12h"];
const DETECTIONS: [&str; 5] = ["0s", "30m", "1h", "3h", "6h"];

/// One role as drawn: failover (its first member is the primary) or k-of-n, over members in
/// the order they were drawn, and the lower role it requires.
struct RoleDraw {
    failover: bool,
    needs: usize,
    members: Vec<usize>,
    requires: Option<Need>,
}

/// A dependency on a lower role, as `requires: [R<role>]` with `soft(...)` when it is.
#[derive(Clone, Copy)]
struct Need {
    role: usize,
    soft: bool,
}

impl Need {
    fn text(self) -> String {
        if self.soft {
            format!("soft(R{})", self.role)
        } else {
            format!("R{}", self.role)
        }
    }
}

/// The `requires` list, text led by a comma, of a node with a role dependency and perhaps a
/// flow.
fn requires_clause(role: Option<Need>, flow: Option<&str>) -> String {
    let mut items: Vec<String> = role.map(Need::text).into_iter().collect();
    items.extend(flow.map(String::from));
    if items.is_empty() {
        String::new()
    } else {
        format!(", requires: [{}]", items.join(", "))
    }
}

/// The `fulfils` and `requires` fields of component `c`, each led by a comma.
fn component_clauses(c: usize, roles: &[RoleDraw], requires: Option<Need>, flow: bool) -> String {
    let fulfils: Vec<String> = roles
        .iter()
        .enumerate()
        .filter(|(_, role)| role.members.contains(&c))
        .map(|(r, role)| {
            if role.failover && role.members[0] == c {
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
    text + &requires_clause(requires, flow.then_some("F1"))
}

fn repair_clause(rng: &mut Rng, percent: u64) -> String {
    if rng.chance(percent) {
        format!(
            ", maxRepair: {}",
            REPAIRS[rng.between(0, REPAIRS.len() - 1)]
        )
    } else {
        String::new()
    }
}

/// A model drawn from `seed`: a three-deep `in` chain (region, data centre, rack), components
/// placed in racks or data centres, failover and k-of-n roles with hard and soft `requires`
/// edges to lower roles, a service over one to three roles, about a third of the events
/// without `maxRepair`; replicated failover roles with backups (some of which require a role,
/// so a restore can wait on itself) and corruption scenarios; and a network side: a VPC with
/// subnets, an outside network, links and gateways, and two flows that roles, components and
/// the service may require.
fn random_model(seed: u64) -> String {
    let mut cyc = Rng(seed.wrapping_mul(0xA076_1D64_78BD_642F) ^ 0x0BAD_CAFE);
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5851_F42D);
    let mut data = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x1357_9BDF);
    let mut corr = Rng(seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) ^ 0x2468_ACE0);
    let mut net = Rng(seed.wrapping_mul(0xC2B2_AE3D_27D4_EB4F) ^ 0x1B87_3593);
    let mut replicated: Vec<usize> = Vec::new();
    let dcs = rng.between(2, 3);
    let racks = rng.between(3, 5);
    let reg_repair = repair_clause(&mut rng, 50);
    let dc_repairs: Vec<String> = (0..dcs).map(|_| repair_clause(&mut rng, 50)).collect();
    let rack_repairs: Vec<String> = (0..racks).map(|_| repair_clause(&mut rng, 60)).collect();
    let comps = rng.between(5, 9);
    let placed: Vec<(String, String)> = (0..comps)
        .map(|_| {
            let figures = repair_clause(&mut rng, 65);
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
        let (failover, needs) = if rng.chance(50) {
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
            (true, 1)
        } else {
            failover_text.push(String::new());
            (false, rng.between(1, size))
        };
        for &c in &members {
            lowest[c] = lowest[c].min(r);
        }
        let requires = (r > 0 && rng.chance(35)).then(|| Need {
            soft: rng.chance(25),
            role: rng.between(0, r - 1),
        });
        roles.push(RoleDraw {
            failover,
            needs,
            members,
            requires,
        });
    }
    let comp_requires: Vec<Option<Need>> = lowest
        .iter()
        .map(|&low| {
            (low > 0 && rng.chance(35)).then(|| Need {
                soft: rng.chance(25),
                role: rng.between(0, low - 1),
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
            let mut restore = if data.chance(60) {
                format!(
                    ", maxRestore: {}",
                    RESTORES[data.between(0, RESTORES.len() - 1)]
                )
            } else {
                String::new()
            };
            let interval = INTERVALS[corr.between(0, INTERVALS.len() - 1)];
            let retention = RETENTIONS[corr.between(0, RETENTIONS.len() - 1)];
            if cyc.chance(45) {
                let on = if cyc.chance(70) {
                    replicated[cyc.between(0, replicated.len() - 1)]
                } else {
                    cyc.between(0, nroles - 1)
                };
                restore += &format!(", requires: [R{on}]");
            }
            backups.push((
                format!(
                    ", backupInterval: {interval}, retention: {retention}{}",
                    repair_clause(&mut data, 50)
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
            served.push(if soft {
                format!("soft(R{r})")
            } else {
                format!("R{r}")
            });
        }
    }
    // Where the flows hook in: the service and some roles require `F0`, some components `F1`.
    if net.chance(65) {
        served.push("F0".into());
    }
    let role_flow: Vec<bool> = (0..nroles).map(|_| net.chance(30)).collect();
    let comp_flow: Vec<bool> = (0..comps).map(|_| net.chance(15)).collect();

    let mut text = String::new();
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
            component_clauses(c, &roles, comp_requires[c], comp_flow[c])
        );
    }
    for (n, (repair, restore, place, r)) in backups.iter().enumerate() {
        text += &format!(
            "const B{n}: Component = {{ label: \"b\", type: \"s3\"{repair}{restore}, in: {place}, backsUp: R{r} }}\n"
        );
    }
    for (r, role) in roles.iter().enumerate() {
        if role.failover {
            text += &format!(
                "const R{r}: Role = {{ label: \"r\", needs: 1{}",
                failover_text[r]
            );
        } else {
            text += &format!("const R{r}: Role = {{ label: \"r\", needs: {}", role.needs);
        }
        text += &requires_clause(role.requires, role_flow[r].then_some("F0"));
        text += " }\n";
    }
    text += &format!(
        "const S: Service = {{ label: \"s\", requires: [{}] }}\n",
        served.join(", ")
    );
    text += &network_text(&mut net, dcs, racks);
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

/// A VPC `V` with subnets `N0` and `N1` (`partOf: V`), an outside network `Ext`, links and a
/// gateway between `N0` and `Ext`, and two flows. `F0` runs from `A0` (on `N0`) to `P0` (on
/// `Ext`) over one to three paths (the links `L0` and `L1` and the gateway `G0`, `N0`'s route
/// to `Ext` listing a random non-empty subset). `F1` runs between the subnets over the local
/// route. A network has a basic event when it carries an `estimate`; `maxRepair` bounds it.
fn network_text(net: &mut Rng, dcs: usize, racks: usize) -> String {
    let dc = |net: &mut Rng| format!("Dc{}", net.between(0, dcs - 1));
    let rack = |net: &mut Rng| format!("Rk{}", net.between(0, racks - 1));
    let place = |net: &mut Rng| if net.chance(70) { rack(net) } else { dc(net) };
    let event = |net: &mut Rng, percent: u64| {
        if net.chance(percent) {
            format!(", estimate: 99.9{}", repair_clause(net, 60))
        } else {
            String::new()
        }
    };
    let mut hops: Vec<&str> = ["L0", "L1", "G0"]
        .into_iter()
        .filter(|_| net.chance(60))
        .collect();
    if hops.is_empty() {
        hops.push(["L0", "L1", "G0"][net.between(0, 2)]);
    }
    let mut t = String::new();
    t += &format!(
        "const V: Network = {{ label: \"v\", in: {}{} }}\n",
        dc(net),
        event(net, 50)
    );
    for n in 0..2 {
        t += &format!(
            "const N{n}: Network = {{ label: \"n\", in: {}, partOf: V{}",
            place(net),
            event(net, 40)
        );
        if n == 0 {
            t += &format!(", routes: {{ Ext: [{}] }}", hops.join(", "));
        }
        t += " }\n";
    }
    t += &format!(
        "const Ext: Network = {{ label: \"x\", in: {}, estimate: 99.9{} }}\n",
        place(net),
        repair_clause(net, 60)
    );
    t += &format!(
        "const L0: Link = {{ label: \"l\", type: \"dx\"{}, in: {}, between: [N0, Ext] }}\n",
        repair_clause(net, 60),
        place(net)
    );
    t += &format!(
        "const L1: Link = {{ label: \"l\", type: \"vpn\"{}, in: {}, between: [V, Ext] }}\n",
        repair_clause(net, 60),
        place(net)
    );
    t += &format!(
        "const G0: Component = {{ label: \"g\", type: \"nat\"{}, in: {}, attaches: [N0, Ext] }}\n",
        repair_clause(net, 60),
        place(net)
    );
    for (name, on, ty) in [
        ("A0", "N0", "vm"),
        ("P0", "Ext", "vm"),
        ("A1", "N0", "vm"),
        ("A2", "N1", "vm"),
    ] {
        t += &format!(
            "const {name}: Component = {{ label: \"e\", type: \"{ty}\", in: {}, attaches: [{on}] }}\n",
            place(net)
        );
    }
    t += "const F0: Flow = { label: \"f\", from: A0, to: P0 }\n";
    t += "const F1: Flow = { label: \"f\", from: A1, to: A2 }\n";
    t
}

/// Small models where a restore waits on itself.
const HAND: [&str; 3] = [
    // B0 backs up R0 and requires R0: R0's restore waits on R0.
    r#"
const Reg: Region = { label: "r", maxRepair: 1h }
const Z0: Zone = { label: "z", maxRepair: 2h, in: Reg }
const Z1: Zone = { label: "z", maxRepair: 3h, in: Reg }
const C0: Component = { label: "c", type: "vm", maxRepair: 20s, in: Z0, fulfils: [primary(R0)] }
const C1: Component = { label: "c", type: "vm", maxRepair: 75s, in: Z0, fulfils: [R0] }
const B0: Component = { label: "b", type: "s3", maxRepair: 4m, maxRestore: 10s, in: Z1, backsUp: R0, backupInterval: 1h, retention: 12h, requires: [R0] }
const B1: Component = { label: "b", type: "s3", maxRestore: 3m, in: Z1, backsUp: R0, backupInterval: 1h, retention: 12h }
const R0: Role = { label: "r", needs: 1, mode: "failover", switchover: 30s, replication: "sync" }
const S: Service = { label: "s", requires: [R0] }
"#,
    // Two roles whose backups need each other.
    r#"
const Reg: Region = { label: "r", maxRepair: 1h }
const Z0: Zone = { label: "z", maxRepair: 2h, in: Reg }
const Z1: Zone = { label: "z", maxRepair: 3h, in: Reg }
const C0: Component = { label: "c", type: "vm", maxRepair: 20s, in: Z0, fulfils: [primary(R0)] }
const C1: Component = { label: "c", type: "vm", maxRepair: 75s, in: Z0, fulfils: [primary(R1)] }
const C2: Component = { label: "c", type: "vm", in: Z0, fulfils: [R0, R1] }
const B0: Component = { label: "b", type: "s3", maxRepair: 4m, maxRestore: 10s, in: Z1, backsUp: R0, backupInterval: 1h, retention: 12h, requires: [R1] }
const B1: Component = { label: "b", type: "s3", maxRestore: 3m, in: Z1, backsUp: R1, backupInterval: 1h, retention: 12h, requires: [R0] }
const B2: Component = { label: "b", type: "s3", maxRestore: 50m, in: Reg, backsUp: R1, backupInterval: 1h, retention: 12h }
const R0: Role = { label: "r", needs: 1, mode: "failover", switchover: 30s, replication: "sync" }
const R1: Role = { label: "r", needs: 1, mode: "failover", switchover: 7m, replication: "async", maxLag: 30s }
const S: Service = { label: "s", requires: [R0, R1] }
const Corrupt0: Scenario = { label: "c", maxDetection: 30m, corrupts: [R0, R1] }
"#,
    // A k-of-n role in between: B0 requires R1, whose member C2 requires R0.
    r#"
const Reg: Region = { label: "r", maxRepair: 1h }
const Z0: Zone = { label: "z", maxRepair: 2h, in: Reg }
const Z1: Zone = { label: "z", in: Reg }
const C0: Component = { label: "c", type: "vm", maxRepair: 20s, in: Z0, fulfils: [primary(R0)] }
const C1: Component = { label: "c", type: "vm", in: Z0, fulfils: [R0] }
const C2: Component = { label: "c", type: "vm", maxRepair: 13m, in: Z1, fulfils: [R1], requires: [R0] }
const C3: Component = { label: "c", type: "vm", maxRepair: 1h, in: Z1, fulfils: [R1] }
const B0: Component = { label: "b", type: "s3", maxRepair: 4m, maxRestore: 10s, in: Z1, backsUp: R0, backupInterval: 1h, retention: 12h, requires: [R1] }
const B1: Component = { label: "b", type: "s3", in: Reg, backsUp: R0, backupInterval: 3h, retention: 4h }
const R0: Role = { label: "r", needs: 1, mode: "failover", switchover: 30s, replication: "sync" }
const R1: Role = { label: "r", needs: 2 }
const S: Service = { label: "s", requires: [R0, R1] }
const Corrupt0: Scenario = { label: "c", maxDetection: 1h, corrupts: [R0] }
"#,
];

fn checked_model(text: &str) -> Result<Model, String> {
    let (model, diags) = load(vec![("m.infra".into(), text.to_string())]);
    match Checked::new(&model, diags) {
        Ok(_) => Ok(model),
        Err(d) => Err(format!("{d:?}\n{text}")),
    }
}

// ---- the checks --------------------------------------------------------------------------

fn minutes(m: u64) -> Ratio {
    crate::num::ratio(m, 60)
}

/// A random time: usually At(k minutes), sometimes 0, sometimes Never.
fn draw_time(rng: &mut Rng) -> Time {
    match rng.between(0, 9) {
        0 => Time::zero(),
        1 => Time::Never,
        _ => Time::At(minutes(rng.between(1, 400) as u64)),
    }
}

/// Larger inputs than `t`: a later time, one a hair later, and never.
fn raised(t: &Time, rng: &mut Rng) -> Vec<Time> {
    match t {
        Time::At(a) => vec![
            Time::At(a + minutes(rng.between(1, 300) as u64)),
            Time::At(a + crate::num::ratio(1, 7200)),
            Time::Never,
        ],
        Time::Never => vec![],
    }
}

/// Full input vectors for one case.
struct Inputs<'a> {
    model: &'a Model,
    repair: &'a HashMap<Basic, Time>,
    restore_t: &'a HashMap<ComponentId, Time>,
    destroyed: &'a HashSet<ComponentId>,
    corruption: Option<Corruption<'a>>,
}

impl Inputs<'_> {
    fn with<R>(&self, f: impl FnOnce(&dyn Fn(Basic) -> Time, &Restore) -> R) -> R {
        let rep = |b: Basic| self.repair.get(&b).cloned().unwrap_or_else(Time::zero);
        let rt = |c: ComponentId| self.restore_t.get(&c).cloned().unwrap_or_else(Time::zero);
        f(
            &rep,
            &Restore {
                destroyed: self.destroyed,
                corruption: self.corruption,
                time: &rt,
            },
        )
    }

    fn time(&self) -> Time {
        self.with(|rep, rs| recover(self.model, ServiceId(0), rep, Some(rs)).time)
    }

    /// How many restores the solver cut for these inputs.
    fn cuts(&self) -> usize {
        self.with(|rep, rs| {
            let at_start = |b: Basic| (rep(b) != Time::zero()).then(Ratio::zero);
            let mut solver = Solver::new(self.model, rep, &at_start, Some(rs));
            solver.solve(Node::Service(ServiceId(0)));
            solver.cuts
        })
    }
}

#[derive(Default, Debug)]
struct Seen {
    models: usize,
    models_with_wired_flow: usize,
    cases: usize,
    comparisons: usize,
    strictly_later: usize,
    restore_raise_strict: usize,
    net_link_comparisons: usize,
    net_link_strict: usize,
    destroy_cases: usize,
    corrupt_cases: usize,
    lost_role_cases: usize,
    cut_cases: usize,
    cut_comparisons: usize,
    cut_strict: usize,
    base_never: usize,
    sandwich_samples: usize,
    judge_met: usize,
    judge_unmet: usize,
    judge_waiting: usize,
}

struct Case {
    failed: Vec<Basic>,
    destroys: Vec<Basic>,
    scenario: Option<ScenarioId>,
}

fn draw_case(model: &Model, events: &[Basic], rng: &mut Rng) -> Case {
    let mut failed: Vec<Basic> = (0..rng.between(0, 4))
        .map(|_| events[rng.between(0, events.len() - 1)])
        .collect();
    let destroys: Vec<Basic> = if rng.chance(55) {
        (0..rng.between(1, 2))
            .map(|_| {
                if rng.chance(70) {
                    Basic::Domain(DomainId(rng.between(0, model.domains.len() - 1) as u32))
                } else {
                    Basic::Component(ComponentId(
                        rng.between(0, model.components.len() - 1) as u32
                    ))
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    failed.extend(destroys.iter().copied());
    let scenario = (!model.scenarios.is_empty() && rng.chance(35))
        .then(|| ScenarioId(rng.between(0, model.scenarios.len() - 1) as u32));
    Case {
        failed,
        destroys,
        scenario,
    }
}

/// Every basic event a repair time can be given for: domains, components, networks with an
/// event of their own, links.
fn repair_events(model: &Model) -> Vec<Basic> {
    (0..model.domains.len() as u32)
        .map(|i| Basic::Domain(DomainId(i)))
        .chain((0..model.components.len() as u32).map(|i| Basic::Component(ComponentId(i))))
        .chain(
            (0..model.networks.len() as u32)
                .filter(|&i| model.network(NetworkId(i)).has_event())
                .map(|i| Basic::Network(NetworkId(i))),
        )
        .chain(
            (0..model.links.len() as u32)
                .filter(|&i| model.link(LinkId(i)).has_event())
                .map(|i| Basic::Link(LinkId(i))),
        )
        .collect()
}

fn check_model(model: &Model, text: &str, label: &str, rng: &mut Rng, seen: &mut Seen) {
    let events = repair_events(model);
    let comps: Vec<ComponentId> = (0..model.components.len() as u32)
        .map(ComponentId)
        .collect();
    seen.models += 1;
    for _ in 0..8 {
        let case = draw_case(model, &events, rng);
        let destroyed = destroyed_components(model, &case.destroys);
        let corruption = case.scenario.and_then(|s| model.scenario(s).corruption());
        seen.destroy_cases += usize::from(!case.destroys.is_empty());
        seen.corrupt_cases += usize::from(corruption.is_some());
        let lost = {
            let z = |_: Basic| Time::zero();
            let zt = |_: ComponentId| Time::zero();
            let rs = Restore {
                destroyed: &destroyed,
                corruption,
                time: &zt,
            };
            Solver::new(model, &z, &|_| None, Some(&rs)).lost.len()
        };
        seen.lost_role_cases += usize::from(lost > 0);
        for _ in 0..2 {
            seen.cases += 1;
            // Every event gets an input, failed or not; unfailed ones start at 0.
            let repair: HashMap<Basic, Time> = events
                .iter()
                .map(|&b| {
                    let t = if case.failed.contains(&b) {
                        draw_time(rng)
                    } else {
                        Time::zero()
                    };
                    (b, t)
                })
                .collect();
            let restore_t: HashMap<ComponentId, Time> =
                comps.iter().map(|&c| (c, draw_time(rng))).collect();
            let inputs = Inputs {
                model,
                repair: &repair,
                restore_t: &restore_t,
                destroyed: &destroyed,
                corruption,
            };
            let base = inputs.time();
            let cut = inputs.cuts() > 0;
            seen.base_never += usize::from(base == Time::Never);
            seen.cut_cases += usize::from(cut);
            let mut compare = |raised_to: &Time, later: Time, what: &dyn Fn() -> String| {
                seen.comparisons += 1;
                seen.cut_comparisons += usize::from(cut);
                seen.strictly_later += usize::from(later > base);
                seen.cut_strict += usize::from(cut && later > base);
                assert!(
                    later >= base,
                    "{label}: raising {} to {raised_to:?} lowered T {base:?} -> {later:?}\nfailed {:?} destroys {:?} scenario {:?}\nrepair {repair:?}\nrestore {restore_t:?}\n{text}",
                    what(),
                    case.failed,
                    case.destroys,
                    case.scenario
                );
            };
            for &b in &events {
                for up in raised(&repair[&b], rng) {
                    let mut r2 = repair.clone();
                    r2.insert(b, up.clone());
                    let later = Inputs {
                        repair: &r2,
                        ..inputs
                    }
                    .time();
                    if matches!(b, Basic::Network(_) | Basic::Link(_)) {
                        seen.net_link_comparisons += 1;
                        seen.net_link_strict += usize::from(later > base);
                    }
                    compare(&up, later, &|| {
                        format!("repair of {b:?} from {:?}", repair[&b])
                    });
                }
            }
            for &c in &comps {
                for up in raised(&restore_t[&c], rng) {
                    let mut rt2 = restore_t.clone();
                    rt2.insert(c, up.clone());
                    let later = Inputs {
                        restore_t: &rt2,
                        ..inputs
                    }
                    .time();
                    seen.restore_raise_strict += usize::from(later > base);
                    compare(&up, later, &|| {
                        format!("restore of {c:?} from {:?}", restore_t[&c])
                    });
                }
            }
        }
        check_judge(model, text, label, &case, rng, seen);
    }
}

/// `judge`'s assumptions, for the case's failures: with the bounded inputs at their bound,
/// `free <= T(assignment) <= bound` for every assignment of the unbounded ones (a backup that
/// failed without `maxRepair` shares one value in `judge`; both that and independent values are
/// tried), `Met` and `Unmet` agree with every assignment, and never-sets are monotone.
fn check_judge(
    model: &Model,
    text: &str,
    label: &str,
    case: &Case,
    rng: &mut Rng,
    seen: &mut Seen,
) {
    let destroyed = destroyed_components(model, &case.destroys);
    let corruption = case.scenario.and_then(|s| model.scenario(s).corruption());
    let fails = &case.failed;
    let bounded = |b: Basic| model.basic_figures(b).max_repair_hours.map(Time::At);
    let eval = |rep_unb: &dyn Fn(Basic) -> Time, res_unb: &dyn Fn(ComponentId) -> Time| {
        let restore_time = |c: ComponentId| {
            model
                .component(c)
                .max_restore_hours
                .clone()
                .map_or_else(|| res_unb(c), Time::At)
        };
        let rep = |b: Basic| {
            if fails.contains(&b) {
                bounded(b).unwrap_or_else(|| rep_unb(b))
            } else {
                Time::zero()
            }
        };
        let rs = Restore {
            destroyed: &destroyed,
            corruption,
            time: &restore_time,
        };
        recover(model, ServiceId(0), &rep, Some(&rs)).time
    };
    let bound = eval(&|_| Time::Never, &|_| Time::Never);
    let free = eval(&|_| Time::zero(), &|_| Time::zero());
    assert!(
        free <= bound,
        "{label}: free {free:?} > bound {bound:?}\n{text}"
    );
    let mut unbounded: Vec<Basic> = fails
        .iter()
        .copied()
        .filter(|&b| bounded(b).is_none())
        .collect();
    for b in restores_without_bound(model, &destroyed, corruption) {
        if !unbounded.contains(&b) {
            unbounded.push(b);
        }
    }
    let objective = minutes(rng.between(0, 600) as u64);
    let obj = Time::At(objective.clone());
    let verdict = judge(
        model,
        ServiceId(0),
        fails,
        &case.destroys,
        corruption,
        &objective,
    );
    match &verdict {
        Judgement::Met { recovery, .. } => {
            seen.judge_met += 1;
            assert_eq!(recovery.time, bound);
        }
        Judgement::Unmet { recovery, .. } => {
            seen.judge_unmet += 1;
            assert_eq!(recovery.time, free);
        }
        Judgement::Waiting { .. } => seen.judge_waiting += 1,
    }
    // judge's Waiting pivot: for never-sets A inside A' over the unbounded inputs (one value
    // per event, shared by a backup's repair and restore), T(A) <= T(A').
    for _ in 0..4 {
        let a: Vec<Basic> = unbounded
            .iter()
            .copied()
            .filter(|_| rng.chance(40))
            .collect();
        let mut a2 = a.clone();
        a2.extend(
            unbounded
                .iter()
                .copied()
                .filter(|b| !a.contains(b) && rng.chance(40)),
        );
        let at = |never: &[Basic]| {
            let rep = |b: Basic| {
                if never.contains(&b) {
                    Time::Never
                } else {
                    Time::zero()
                }
            };
            let res = |c: ComponentId| rep(Basic::Component(c));
            eval(&rep, &res)
        };
        let (ta, ta2) = (at(&a), at(&a2));
        seen.sandwich_samples += 1;
        assert!(
            ta <= ta2,
            "{label}: never-sets not monotone: {a:?} -> {ta:?}, {a2:?} -> {ta2:?}\n{text}"
        );
    }
    for shared in [true, false] {
        for _ in 0..4 {
            let rep: HashMap<Basic, Time> = fails.iter().map(|&b| (b, draw_time(rng))).collect();
            let res: HashMap<ComponentId, Time> = (0..model.components.len() as u32)
                .map(|c| (ComponentId(c), draw_time(rng)))
                .collect();
            let rep_f = |b: Basic| rep.get(&b).cloned().unwrap_or_else(Time::zero);
            let res_f = |c: ComponentId| {
                if shared && bounded(Basic::Component(c)).is_none() {
                    if let Some(t) = rep.get(&Basic::Component(c)) {
                        return t.clone();
                    }
                }
                res[&c].clone()
            };
            let t = eval(&rep_f, &res_f);
            seen.sandwich_samples += 1;
            assert!(
                free <= t && t <= bound,
                "{label}: sandwich broken: free {free:?} t {t:?} bound {bound:?}\nrep {rep:?} res {res:?}\n{text}"
            );
            match &verdict {
                Judgement::Met { .. } => {
                    assert!(t <= obj, "{label}: Met but {t:?} > {obj:?}\n{text}")
                }
                Judgement::Unmet { .. } => {
                    assert!(t > obj, "{label}: Unmet but {t:?} <= {obj:?}\n{text}")
                }
                Judgement::Waiting { .. } => {}
            }
        }
    }
}

/// Whether the model's service requires `F0`, directly or through a role it requires: the
/// network side then reaches the service.
fn flow_reaches_service(model: &Model) -> bool {
    let Some(Node::Flow(f)) = model.lookup("F0") else {
        return false;
    };
    let mut seen_nodes = HashSet::new();
    let mut stack = vec![Node::Service(ServiceId(0))];
    while let Some(n) = stack.pop() {
        if !seen_nodes.insert(n) {
            continue;
        }
        let deps: &[Dep] = match n {
            Node::Service(s) => &model.service(s).requires,
            Node::Role(r) => &model.role(r).requires,
            _ => &[],
        };
        for d in deps.iter().filter(|d| !d.soft()) {
            if d.target.node() == Node::Flow(f) {
                return true;
            }
            stack.push(d.target.node());
        }
    }
    false
}

#[test]
fn recovery_is_monotone_and_judge_is_sound() {
    let mut seen = Seen::default();
    for (i, text) in HAND.iter().enumerate() {
        let model = checked_model(text).unwrap_or_else(|e| panic!("hand model {i}: {e}"));
        for k in 0..20u64 {
            let mut rng = Rng(k ^ 0xABCD ^ ((i as u64) << 20));
            check_model(&model, text, &format!("hand {i}"), &mut rng, &mut seen);
        }
    }
    let hand_cuts = seen.cut_cases;
    for seed in 0..150u64 {
        let text = random_model(seed);
        let model = checked_model(&text).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        seen.models_with_wired_flow += usize::from(flow_reaches_service(&model));
        let mut rng = Rng(seed ^ 0x5EED_F00D);
        check_model(&model, &text, &format!("seed {seed}"), &mut rng, &mut seen);
    }
    eprintln!("{seen:#?}\nrandom cut cases {}", seen.cut_cases - hand_cuts);
    assert!(
        seen.models_with_wired_flow > 0,
        "no model's service reaches a flow"
    );
    assert!(
        seen.net_link_strict > 0,
        "raising a network or link never mattered"
    );
    assert!(seen.cut_cases > hand_cuts, "no random model cut a restore");
    assert!(seen.cut_strict > 0, "no raise mattered in a cut case");
    assert!(seen.restore_raise_strict > 0, "no restore raise mattered");
    assert!(seen.lost_role_cases > 0, "no role lost its data");
    assert!(seen.judge_met > 0 && seen.judge_unmet > 0 && seen.judge_waiting > 0);
}
