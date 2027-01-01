//! Outage frequency and mean duration (docs/outage.md): the BDD formulas against a brute
//! force over every state, the identity `frequency * mean = unavailability`, and the number
//! of the design's prototype.

use infracle_core::chain::long_run;
use infracle_core::circuit::{Circuit, Gate, Mode};
use infracle_core::ids::{EventId, RoleId, ServiceId};
use infracle_core::model::Node;
use infracle_core::num::{fixed, percent, Ratio};
use infracle_core::stop::Stop;
use infracle_core::{
    load, Analysis, Basis, Bounds, Checked, Counterexample, NotDecided, OutageFigures, Verdict,
};
use num_traits::{One, Zero};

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

const MTBFS: [&str; 5] = ["100h", "720h", "2000h", "8760h", "43800h"];
const MTTRS: [&str; 6] = ["0s", "5m", "45m", "1h", "4h", "30h"];
const SWITCHOVERS: [&str; 3] = ["30s", "1m", "7m"];

fn figures(rng: &mut Rng) -> String {
    format!(
        "mtbf: {}, mttr: {}",
        MTBFS[rng.between(0, MTBFS.len() - 1)],
        MTTRS[rng.between(0, MTTRS.len() - 1)]
    )
}

/// A role as drawn: with a switchover (failover, or a role that switches with `primaries`
/// serving members, 0 for every member, docs/transitions.md), or k-of-n, over members given
/// in the order the generator drew them. `requires` points at a lower role.
struct RoleSpec {
    switchover: Option<&'static str>,
    failover: bool,
    primaries: usize,
    needs: usize,
    members: Vec<usize>,
    requires: Option<(usize, bool)>,
}

/// Zones in an optional region, components placed in them, roles that are failover or k-of-n,
/// `requires` edges (some soft) pointing at lower roles, and a service over one or two roles.
/// Every event has `mtbf` and `mttr`, so at most 4 + 6 events: small enough to enumerate.
///
/// The model is drawn first and written afterwards, because a component declares the roles it
/// fulfils: a role's members come out in component order, and the first drawn member of a
/// failover role is its primary.
fn random_model(seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x1234_5678);
    let zones = rng.between(2, 3);
    let comps = rng.between(4, 6);
    let roles = rng.between(2, 3);
    let region = rng.chance(50).then(|| figures(&mut rng));
    let zone_figures: Vec<String> = (0..zones).map(|_| figures(&mut rng)).collect();
    let placed: Vec<(String, usize)> = (0..comps)
        .map(|_| (figures(&mut rng), rng.between(0, zones - 1)))
        .collect();
    let mut lowest = vec![roles; comps];
    let mut specs: Vec<RoleSpec> = Vec::new();
    for r in 0..roles {
        let size = rng.between(2, comps.min(4));
        let mut members: Vec<usize> = Vec::new();
        while members.len() < size {
            let c = rng.between(0, comps - 1);
            if !members.contains(&c) {
                members.push(c);
            }
        }
        let (switchover, needs) = if rng.chance(55) {
            (Some(SWITCHOVERS[rng.between(0, SWITCHOVERS.len() - 1)]), 1)
        } else {
            (None, rng.between(1, size))
        };
        let (failover, needs, primaries) = match switchover.map(|_| rng.between(0, 2)) {
            None => (false, needs, 0),
            Some(0) => (true, 1, 1),
            Some(1) => {
                let k = rng.between(1, size - 1);
                (false, k, k)
            }
            Some(_) => (false, rng.between(1, size - 1), 0),
        };
        for &c in &members {
            lowest[c] = lowest[c].min(r);
        }
        let requires = (r > 0 && rng.chance(35)).then(|| (rng.chance(25), rng.between(0, r - 1)));
        specs.push(RoleSpec {
            switchover,
            failover,
            primaries,
            needs,
            members,
            requires: requires.map(|(soft, to)| (to, soft)),
        });
    }
    let needing: Vec<Option<(usize, bool)>> = lowest
        .iter()
        .map(|&low| (low > 0 && rng.chance(35)).then(|| (rng.chance(25), rng.between(0, low - 1))))
        .map(|d| d.map(|(soft, to)| (to, soft)))
        .collect();
    let served: Vec<usize> = (0..roles).filter(|&r| r == 0 || rng.chance(50)).collect();

    let dep = |(to, soft): (usize, bool)| {
        if soft {
            format!("soft(R{to})")
        } else {
            format!("R{to}")
        }
    };
    let mut text = String::new();
    if let Some(f) = &region {
        text += &format!("const Reg: Region = {{ label: \"r\", {f} }}\n");
    }
    let parent = if region.is_some() { ", in: Reg" } else { "" };
    for (z, f) in zone_figures.iter().enumerate() {
        text += &format!("const Z{z}: Zone = {{ label: \"z\", {f}{parent} }}\n");
    }
    for (c, (f, zone)) in placed.iter().enumerate() {
        let fulfils: Vec<String> = specs
            .iter()
            .enumerate()
            .filter(|(_, spec)| spec.members.contains(&c))
            .map(|(r, spec)| {
                let primary = spec.members[..spec.primaries].contains(&c);
                if primary {
                    format!("primary(R{r})")
                } else {
                    format!("R{r}")
                }
            })
            .collect();
        text += &format!("const C{c}: Component = {{ label: \"c\", type: \"vm\", {f}, in: Z{zone}");
        if !fulfils.is_empty() {
            text += &format!(", fulfils: [{}]", fulfils.join(", "));
        }
        if let Some(d) = needing[c] {
            text += &format!(", requires: [{}]", dep(d));
        }
        text += " }\n";
    }
    for (r, spec) in specs.iter().enumerate() {
        text += &format!("const R{r}: Role = {{ label: \"r\", needs: {}", spec.needs);
        if spec.failover {
            text += ", mode: \"failover\"";
        }
        if let Some(sw) = spec.switchover {
            text += &format!(", switchover: {sw}");
            // `needs` serving members and spares: a third of them fail back (docs/failback.md).
            // Drawn from the seed, not `rng`, so the rest of the model stays as it was.
            if spec.primaries == spec.needs && (seed as usize + r).is_multiple_of(3) {
                text += &format!(
                    ", failback: {}",
                    SWITCHOVERS[(seed as usize + r) % SWITCHOVERS.len()]
                );
            }
        }
        if let Some(d) = spec.requires {
            text += &format!(", requires: [{}]", dep(d));
        }
        text += " }\n";
    }
    let served: Vec<String> = served.iter().map(|r| format!("R{r}")).collect();
    text += &format!(
        "const S: Service = {{ label: \"s\", requires: [{}] }}\n",
        served.join(", ")
    );
    text
}

fn hours(model: &infracle_core::Model, c: &Circuit, e: EventId) -> (Ratio, Ratio) {
    let f = model.basic_figures(c.event_node(e));
    (f.mtbf_hours.unwrap(), f.mttr_hours.unwrap())
}

/// Frequencies of the steps of the state chain, each step one up event failing at
/// `1 / mtbf`, summed over every state `x` of the service's events with the service up in
/// `x`, weighted by `P(x)`.
struct Steps {
    /// Steps that stop the service.
    stops: Ratio,
    /// Steps that stop the primary of a failover role and leave the service up, but stop it
    /// while the role switches, once per role.
    switchovers: Ratio,
    /// The same steps, each costing its role's `switchover`.
    switchover_down: Ratio,
    /// `sum P(x)`.
    availability: Ratio,
}

/// Every `k` of `items`, in order.
fn choices(items: &[usize], k: usize) -> Vec<Vec<usize>> {
    if k == 0 {
        return vec![Vec::new()];
    }
    if items.len() < k {
        return Vec::new();
    }
    let mut with: Vec<Vec<usize>> = choices(&items[1..], k - 1)
        .into_iter()
        .map(|rest| [&items[..1], &rest[..]].concat())
        .collect();
    with.extend(choices(&items[1..], k));
    with
}

/// The chance that an event leaving `rest` up, everything else up, moves a role from serving
/// set `from` to `to` (docs/failback.md): the members of `from` it stops give up their slots
/// (all of `from` when it stops none alone), the members up outside `from` take as many as they
/// can, and the slots left stay with members that held them; every choice equally likely.
fn move_chance(from: &[usize], to: &[usize], rest: &[usize]) -> Ratio {
    let spares: Vec<usize> = rest.iter().copied().filter(|m| !from.contains(m)).collect();
    let mut stopped: Vec<usize> = from.iter().copied().filter(|m| !rest.contains(m)).collect();
    if stopped.is_empty() {
        stopped = from.to_vec();
    }
    if spares.is_empty() {
        return Ratio::zero();
    }
    let took = stopped.len().min(spares.len());
    let new: Vec<usize> = to.iter().copied().filter(|m| !from.contains(m)).collect();
    let kept_stopped = to.iter().filter(|m| stopped.contains(m)).count();
    let kept_up = from
        .iter()
        .filter(|m| !stopped.contains(m))
        .all(|m| to.contains(m));
    if !kept_up || new.len() != took || !new.iter().all(|m| spares.contains(m)) {
        return Ratio::zero();
    }
    if kept_stopped != stopped.len() - took {
        return Ratio::zero();
    }
    let ways = choices(&spares, took).len() * choices(&stopped, stopped.len() - took).len();
    Ratio::one() / Ratio::from_integer(ways.into())
}

fn brute_force(model: &infracle_core::Model, c: &Circuit, s: ServiceId) -> Steps {
    let root = c.root(Node::Service(s));
    let events = c.support(root, Mode::Core);
    // Per role, the serving sets to count steps for: the declared one, or for a role that stays
    // on whoever took over, every `needs` of its members (docs/failback.md).
    let switching: Vec<_> = c
        .reach(root, Mode::Core)
        .into_iter()
        .filter_map(|g| match c.gate(g) {
            Gate::Failover {
                role,
                members,
                serving,
                untimed: false,
                ..
            } => model.role(*role).switchover_hours.clone().map(|hours| {
                let r = model.role(*role);
                let mut declared = serving.clone();
                declared.sort();
                let sets: Vec<Vec<usize>> = if r.serving_moves() && r.failback_hours.is_none() {
                    choices(&(0..members.len()).collect::<Vec<_>>(), declared.len())
                } else {
                    vec![declared.clone()]
                };
                let start = sets.iter().position(|x| *x == declared).unwrap();
                (
                    *role,
                    sets,
                    start,
                    hours,
                    members.clone(),
                    r.serving_moves(),
                )
            }),
            _ => None,
        })
        .collect();
    // Per role and serving set: (steps, steps * switchover).
    let mut counted: Vec<Vec<(Ratio, Ratio)>> = switching
        .iter()
        .map(|(_, sets, ..)| vec![(Ratio::zero(), Ratio::zero()); sets.len()])
        .collect();
    // Per role whose serving set moves and per event: the members up after it fails with all
    // else up, how often it moves the role off each set, and how often it moves the role off
    // the declared set when the service is up and a failback stops it.
    type Moves = Vec<(Vec<usize>, Vec<Ratio>, Ratio)>;
    let mut moves: Vec<Moves> = switching
        .iter()
        .map(|(_, sets, _, _, members, moving)| match moving {
            true => events
                .iter()
                .map(|&e| {
                    let rest = (0..members.len())
                        .filter(|&i| c.eval(members[i], Mode::Core, &|x| x == e, None))
                        .collect();
                    (rest, vec![Ratio::zero(); sets.len()], Ratio::zero())
                })
                .collect(),
            false => Vec::new(),
        })
        .collect();
    let p: Vec<Ratio> = events
        .iter()
        .map(|&e| {
            let (up, down) = hours(model, c, e);
            &up / (&up + down)
        })
        .collect();
    let mut steps = Steps {
        stops: Ratio::zero(),
        switchovers: Ratio::zero(),
        switchover_down: Ratio::zero(),
        availability: Ratio::zero(),
    };
    for mask in 0u32..1 << events.len() {
        let events = &events;
        let down_in = |mask: u32| {
            move |e: EventId| {
                events
                    .iter()
                    .position(|&x| x == e)
                    .is_some_and(|i| mask >> i & 1 == 1)
            }
        };
        let mut prob = Ratio::one();
        for (i, q) in p.iter().enumerate() {
            prob *= if mask >> i & 1 == 1 {
                Ratio::one() - q
            } else {
                q.clone()
            };
        }
        let service_up = c.eval(root, Mode::Core, &down_in(mask), None);
        for (k, (role, sets, _, _, members, moving)) in switching.iter().enumerate() {
            if !moving {
                continue;
            }
            let off = |r: RoleId| (r == *role).then_some(false);
            let failback_costs =
                service_up && !c.eval(root, Mode::Core, &down_in(mask), Some(&off));
            let fails_back = model.role(*role).failback_hours.is_some();
            let up_before: Vec<bool> = members
                .iter()
                .map(|&m| c.eval(m, Mode::Core, &down_in(mask), None))
                .collect();
            for (i, &e) in events.iter().enumerate() {
                if mask >> i & 1 == 1 {
                    continue;
                }
                let (up, _) = hours(model, c, e);
                let step = &prob / up;
                let after = mask | 1 << i;
                let up_after: Vec<bool> = members
                    .iter()
                    .map(|&m| c.eval(m, Mode::Core, &down_in(after), None))
                    .collect();
                let (rest, leaves, failback) = &mut moves[k][i];
                for (j, set) in sets.iter().enumerate() {
                    let moved = set.iter().all(|&m| up_before[m])
                        && set.iter().any(|&m| !up_after[m])
                        && (0..members.len()).any(|o| !set.contains(&o) && up_after[o]);
                    if !moved {
                        continue;
                    }
                    leaves[j] += &step;
                    // The primaries come back and take over again: a failback, once per event,
                    // when the spares up filled every slot the event stops alone.
                    let mut stopped = set.iter().filter(|m| !rest.contains(m)).count();
                    if stopped == 0 {
                        stopped = set.len();
                    }
                    let spares = rest.iter().filter(|m| !set.contains(m)).count();
                    if fails_back && failback_costs && spares > 0 && spares >= stopped {
                        *failback += &step;
                    }
                }
            }
        }
        if !service_up {
            continue;
        }
        for (i, &e) in events.iter().enumerate() {
            if mask >> i & 1 == 1 {
                continue;
            }
            // A failure repaired at once is no outage, and a switchover of 0 none (audit P3).
            let (up, down) = hours(model, c, e);
            let step = &prob / up;
            let after = mask | 1 << i;
            if !c.eval(root, Mode::Core, &down_in(after), None) {
                if !down.is_zero() {
                    steps.stops += step;
                }
                continue;
            }
            for (k, (role, sets, _, hours, members, _)) in switching.iter().enumerate() {
                // The role is down while it switches: a switchover costs only when that stops
                // the service (audit P1). One step that stops two serving members is one
                // switchover.
                let off = |r: RoleId| (r == *role).then_some(false);
                if hours.is_zero() || c.eval(root, Mode::Core, &down_in(after), Some(&off)) {
                    continue;
                }
                for (j, set) in sets.iter().enumerate() {
                    let stops_one = set.iter().map(|&i| members[i]).any(|m| {
                        c.eval(m, Mode::Core, &down_in(mask), None)
                            && !c.eval(m, Mode::Core, &down_in(after), None)
                    });
                    if stops_one {
                        counted[k][j].0 += &step;
                        counted[k][j].1 += &step * hours;
                    }
                }
            }
        }
        steps.availability += prob;
    }
    for (((role, sets, start, _, _, moving), counts), role_moves) in
        switching.iter().zip(counted).zip(&moves)
    {
        let fails_back = model.role(*role).failback_hours.clone();
        if !moving || fails_back.is_some() {
            // The declared set serves; with failback it takes over again after every move off it.
            let (f, down) = &counts[0];
            steps.switchovers += f;
            steps.switchover_down += down;
            if let Some(back) = fails_back.filter(|b| !b.is_zero()) {
                for (_, _, failback) in role_moves {
                    steps.switchovers += failback;
                    steps.switchover_down += failback * &back;
                }
            }
            continue;
        }
        // The time on each set: the long-run share of the chain of moves.
        let n = sets.len();
        let mut rates = vec![vec![Ratio::zero(); n]; n];
        for (rest, leaves, _) in role_moves {
            for i in 0..n {
                for j in (0..n).filter(|&j| j != i) {
                    rates[i][j] += &leaves[i] * move_chance(&sets[i], &sets[j], rest);
                }
            }
        }
        let weights = long_run(&rates, *start, &Stop::never()).unwrap();
        for ((f, down), w) in counts.iter().zip(&weights) {
            steps.switchovers += w * f;
            steps.switchover_down += w * down;
        }
    }
    steps
}

#[test]
fn the_outage_frequencies_are_the_transition_frequencies_on_random_models() {
    let (mut stopping, mut with_switchover) = (0, 0);
    let (mut failing_back, mut staying) = (0, 0);
    let (mut sets_failing_back, mut sets_staying) = (0, 0);
    for seed in 0..300u64 {
        let text = random_model(seed);
        let (model, diags) = load(vec![("m.infra".into(), text.clone())]);
        let checked = Checked::new(&model, diags)
            .unwrap_or_else(|d| panic!("seed {seed} does not check: {d:?}\n{text}"));
        let a = Analysis::new(&checked, Basis::Estimate, Bounds::default());
        let s = ServiceId(0);
        let report = a.avail(s).only();
        let figures = report
            .outages
            .figures
            .unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        let c = Circuit::build(&checked, Basis::Estimate);
        let steps = brute_force(&model, &c, s);

        assert_eq!(figures.structure, steps.stops, "seed {seed}\n{text}");
        assert_eq!(
            figures.availability, steps.availability,
            "seed {seed}\n{text}"
        );
        assert_eq!(figures.switchover, steps.switchovers, "seed {seed}\n{text}");
        let down = &steps.switchover_down;
        assert_eq!(&figures.switchover_term, down, "seed {seed}\n{text}");
        // no event carries an estimate, so avail's term uses the same probabilities
        let term = report.failover_term.clone().unwrap();
        assert_eq!(&term, down, "seed {seed}\n{text}");

        // frequency * mean duration = unavailability, from the independent figures
        let total = &steps.stops + &steps.switchovers;
        let down = (Ratio::one() - &steps.availability) + down;
        match figures.mean() {
            Some(mean) => {
                assert_eq!(&total * mean, down, "seed {seed}\n{text}");
                stopping += 1;
            }
            None => assert!(down.is_zero(), "seed {seed}: never stops yet is down"),
        }
        with_switchover += usize::from(!figures.switchover.is_zero());
        if !figures.switchover.is_zero() {
            for r in model.roles.iter().filter(|r| r.serving_moves()) {
                match (r.failback_hours.is_some(), r.needs > 1) {
                    (true, false) => failing_back += 1,
                    (false, false) => staying += 1,
                    (true, true) => sets_failing_back += 1,
                    (false, true) => sets_staying += 1,
                }
            }
        }
    }
    assert!(stopping > 250, "{stopping} models stop");
    // Both readings of docs/failback.md, in models that switch.
    assert!(failing_back > 15, "{failing_back} roles fail back");
    assert!(staying > 30, "{staying} roles stay on whoever took over");
    // And with several serving members and spares (P39).
    assert!(
        sets_failing_back > 10,
        "{sets_failing_back} k-of-n roles fail back"
    );
    assert!(
        sets_staying > 15,
        "{sets_staying} k-of-n roles stay on whoever took over"
    );
    assert!(
        with_switchover > 40,
        "{with_switchover} models have failover"
    );
}

const FAILOVER: &str = "const Reg: Region = { label: \"r\", mtbf: 1000000h, mttr: 1h }\n\
    const Z: Zone = { label: \"z\", in: Reg, mtbf: 1000000h, mttr: 1h }\n\
    const P: Component = { label: \"p\", type: \"vm\", mtbf: 100h, mttr: 100h, in: Z, fulfils: [primary(Db)] }\n\
    const S: Component = { label: \"s\", type: \"vm\", mtbf: 100h, mttr: 100h, in: Z, fulfils: [Db] }\n\
    const Db: Role = { label: \"db\", needs: 1, mode: \"failover\", switchover: 1m }\n\
    const Svc: Service = { label: \"svc\", requires: [Db] }\n";

#[test]
fn a_switchover_is_a_primary_failure_while_the_standby_is_up() {
    // P fails 43.8 times a year and S is up half the time: 21.9 switchovers. When S is down,
    // P failing stops the service, which the structure part counts.
    let (model, diags) = load(vec![("m.infra".into(), FAILOVER.into())]);
    let checked = Checked::new(&model, diags).unwrap();
    let a = Analysis::new(&checked, Basis::Estimate, Bounds::default());
    let report = a.avail(ServiceId(0)).only();
    let f = report.outages.figures.unwrap();
    assert_eq!(fixed(&OutageFigures::per_year(&f.switchover), 2), "21.90");
    let minute = Ratio::new(1.into(), 60.into());
    assert_eq!(report.failover_term.unwrap(), &f.switchover * minute);
}

#[test]
fn avail_weighs_switchovers_with_the_basis_and_outages_with_the_rates() {
    // S carries `estimate: 90`: avail's term sees S up 90% of the time, so 1/200 * 0.9 per
    // hour times one minute; the outage figures keep mtbf / (mtbf + mttr) = 0.5.
    let text = FAILOVER.replace(
        "type: \"vm\", mtbf: 100h, mttr: 100h, in: Z, fulfils: [Db]",
        "type: \"vm\", estimate: 90, mtbf: 100h, mttr: 100h, in: Z, fulfils: [Db]",
    );
    let (model, diags) = load(vec![("m.infra".into(), text)]);
    let checked = Checked::new(&model, diags).unwrap();
    let report = Analysis::new(&checked, Basis::Estimate, Bounds::default())
        .avail(ServiceId(0))
        .only();
    let term = report.failover_term.unwrap();
    // Reg and Z are up with probability 10^6 / (10^6 + 1) each
    let zones = Ratio::new(1_000_000.into(), 1_000_001.into());
    let want = Ratio::new(9.into(), 2000.into()) * &zones * &zones / Ratio::from_integer(60.into());
    assert_eq!(term, want);
    let f = report.outages.figures.unwrap();
    assert_eq!(fixed(&OutageFigures::per_year(&f.switchover), 2), "21.90");
}

#[test]
fn a_primary_that_stops_on_two_failures_switches_over_too() {
    // P needs one of A and B: neither stops it alone, yet A failing while B is down (or the
    // other way round) stops P while S takes over. `failback: 0s` keeps P the one that serves.
    let text = "const Z: Zone = { label: \"z\", mtbf: 1000000h, mttr: 1h }\n\
        const A: Component = { label: \"a\", type: \"vm\", mtbf: 100h, mttr: 100h, in: Z, fulfils: [X] }\n\
        const B: Component = { label: \"b\", type: \"vm\", mtbf: 100h, mttr: 100h, in: Z, fulfils: [X] }\n\
        const X: Role = { label: \"x\", needs: 1 }\n\
        const P: Component = { label: \"p\", type: \"vm\", mtbf: 8760h, mttr: 1h, in: Z, requires: [X], fulfils: [primary(Db)] }\n\
        const S: Component = { label: \"s\", type: \"vm\", mtbf: 8760h, mttr: 1h, in: Z, fulfils: [Db] }\n\
        const Db: Role = { label: \"db\", needs: 1, mode: \"failover\", switchover: 1m, failback: 0s }\n\
        const Svc: Service = { label: \"svc\", requires: [Db] }\n";
    let f = outages_of(text, Basis::Estimate).figures.unwrap();
    assert_eq!(fixed(&OutageFigures::per_year(&f.switchover), 2), "44.54");
}

/// The design's prototype: checkout-fixed with `mtbf: 4000h, mttr: 30m` on the parts that
/// carry only an `estimate`.
fn checkout_with_rates() -> String {
    let mut declarations: Vec<String> = Vec::new();
    for line in include_str!("../../../samples/checkout/checkout-fixed.infra").lines() {
        match declarations.last_mut() {
            // A declaration goes on over the lines that are indented.
            Some(last) if line.starts_with(' ') => {
                last.push('\n');
                last.push_str(line);
            }
            _ => declarations.push(line.to_string()),
        }
    }
    declarations
        .into_iter()
        .map(|d| {
            if d.starts_with("const ")
                && d.contains(": Component = {")
                && d.contains("estimate:")
                && !d.contains("mtbf:")
            {
                let open = d.strip_suffix(" }").expect("a declaration ends with `}`");
                format!("{open}, mtbf: 4000h, mttr: 30m }}")
            } else {
                d
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_prototype_number_of_the_design_is_reproduced() {
    let (model, diags) = load(vec![("m.infra".into(), checkout_with_rates())]);
    let checked = Checked::new(&model, diags).unwrap();
    let a = Analysis::new(&checked, Basis::Estimate, Bounds::default());
    let f = a.avail(ServiceId(0)).only().outages.figures.unwrap();
    // switchover excluded: the structure part alone
    assert_eq!(fixed(&OutageFigures::per_year(&f.structure), 4), "6.8262");
    let mean_minutes = f.structure_down() / &f.structure * Ratio::from_integer(60.into());
    assert_eq!(fixed(&mean_minutes, 1), "32.6");
    assert_eq!(percent(&f.availability), "99.95761%");
    // and the part the switchover adds: Az1 and Db1 stop the primary Db1
    assert_eq!(fixed(&OutageFigures::per_year(&f.switchover), 2), "5.37");
}

fn outages_of(text: &str, basis: Basis) -> infracle_core::OutageReport {
    let (model, diags) = load(vec![("m.infra".into(), text.into())]);
    let checked = Checked::new(&model, diags).unwrap_or_else(|d| panic!("{d:?}"));
    Analysis::new(&checked, basis, Bounds::default())
        .avail(ServiceId(0))
        .only()
        .outages
}

const ONE_PART: &str =
    "const A: Component = { label: \"a\", type: \"vm\", mtbf: 8760h, mttr: 1h, fulfils: R }\n\
    const R: Role = { label: \"r\", needs: 1 }\n";

#[test]
fn a_single_part_stops_once_per_mtbf_plus_mttr() {
    // w = 1 / 8761 per hour, so 8760 / 8761 per year; mean = mttr
    let text =
        format!("{ONE_PART}const S: Service = {{ label: \"s\", maxOutages: 1, requires: [R] }}\n");
    let report = outages_of(&text, Basis::Estimate);
    let f = report.figures.unwrap();
    assert_eq!(f.structure, Ratio::new(1.into(), 8761.into()));
    assert_eq!(f.mean(), Some(Ratio::one()));
    let verdict = report.objective.unwrap().verdict;
    assert_eq!(verdict, Verdict::Met);
}

#[test]
fn max_outages_is_met_at_the_limit_and_unmet_above_it() {
    // mtbf + mttr = 1000h: exactly 8.76 stops per year
    let part =
        "const A: Component = { label: \"a\", type: \"vm\", mtbf: 999h, mttr: 1h, fulfils: R }\n\
        const R: Role = { label: \"r\", needs: 1 }\n";
    for (limit, met) in [
        ("8.75", false),
        ("8.76", true),
        ("8.77", true),
        ("1", false),
    ] {
        let text = format!(
            "{part}const S: Service = {{ label: \"s\", maxOutages: {limit}, requires: [R] }}\n"
        );
        let report = outages_of(&text, Basis::Estimate);
        assert_eq!(report.figures.unwrap().mean(), Some(Ratio::one()));
        let want = if met {
            Verdict::Met
        } else {
            Verdict::Unmet {
                counterexample: Counterexample::TooManyOutages,
            }
        };
        assert_eq!(report.objective.unwrap().verdict, want, "limit {limit}");
    }
}

#[test]
fn a_failure_repaired_at_once_is_no_outage() {
    // Audit P3: `mttr: 0s` stops the service for no time, so `maxOutages` does not count it.
    let part =
        "const A: Component = { label: \"a\", type: \"vm\", mtbf: 1h, mttr: 0s, fulfils: R }\n\
        const R: Role = { label: \"r\", needs: 1 }\n";
    let text =
        format!("{part}const S: Service = {{ label: \"s\", maxOutages: 1, requires: [R] }}\n");
    let report = outages_of(&text, Basis::Estimate);
    let f = report.figures.unwrap();
    assert_eq!(f.frequency(), Ratio::zero());
    assert_eq!(f.mean(), None);
    assert_eq!(report.objective.unwrap().verdict, Verdict::Met);
}

#[test]
fn a_missing_rate_or_the_sla_basis_leaves_it_not_decided() {
    let text = "const A: Component = { label: \"a\", type: \"vm\", estimate: 99.9, mtbf: 100h, fulfils: R }\n\
        const B: Component = { label: \"b\", type: \"vm\", sla: 99.9, estimate: 99.9, mtbf: 100h, mttr: 1h, fulfils: R }\n\
        const R: Role = { label: \"r\", needs: 1 }\n\
        const S: Service = { label: \"s\", maxOutages: 3, requires: [R] }\n";
    let report = outages_of(text, Basis::Estimate);
    let want = NotDecided::RateMissing(vec![infracle_core::ids::Basic::Component(
        infracle_core::ids::ComponentId(0),
    )]);
    // the role needs one of two, so only A lacks an mttr
    let sla = NotDecided::NoRatesUnderSla;
    assert_eq!(report.figures.clone().unwrap_err(), want);
    assert_eq!(
        report.objective.unwrap().verdict,
        Verdict::NotDecided { reason: want }
    );
    let report = outages_of(text, Basis::Sla);
    assert_eq!(report.figures.unwrap_err(), sla);
    assert!(matches!(
        report.objective.unwrap().verdict,
        Verdict::NotDecided { .. }
    ));
}

#[test]
fn max_outages_takes_a_positive_number() {
    for bad in ["0", "0.0", "\"4\""] {
        let text = format!(
            "{ONE_PART}const S: Service = {{ label: \"s\", maxOutages: {bad}, requires: [R] }}\n"
        );
        let (_, diags) = load(vec![("m.infra".into(), text)]);
        assert!(
            diags
                .iter()
                .any(|d| d.code == infracle_core::Code::InvalidClause),
            "maxOutages {bad}: {diags:?}"
        );
    }
}

#[test]
fn a_switchover_another_site_rides_out_costs_nothing() {
    // One site behind a failover database: every primary failure that the standby takes over
    // stops the service for the switchover. With a second site carrying the service, the
    // switchover stops it only while that site is down too (audit P1).
    let site = |x: &str| {
        format!(
            "const Db{x}1: Component = {{ label: \"p\", mtbf: 1000h, mttr: 1h, scope: \"global\", fulfils: primary(Db{x}) }}\n\
             const Db{x}2: Component = {{ label: \"s\", mtbf: 1000h, mttr: 1h, scope: \"global\", fulfils: Db{x} }}\n\
             const Db{x}: Role = {{ label: \"db\", needs: 1, mode: \"failover\", switchover: 10m }}\n\
             const Site{x}: Component = {{ label: \"site\", mtbf: 1000h, mttr: 1h, scope: \"global\", fulfils: Sites, requires: [Db{x}] }}\n"
        )
    };
    let service = "const Sites: Role = { label: \"sites\", needs: 1 }\n\
        const S: Service = { label: \"s\", requires: [Sites] }\n";
    let one = outages_of(&(site("A") + service), Basis::Estimate)
        .figures
        .unwrap();
    let two = outages_of(&(site("A") + &site("B") + service), Basis::Estimate)
        .figures
        .unwrap();
    assert_eq!(fixed(&OutageFigures::per_year(&one.switchover), 2), "8.73");
    assert_eq!(fixed(&OutageFigures::per_year(&two.switchover), 2), "0.02");
}
