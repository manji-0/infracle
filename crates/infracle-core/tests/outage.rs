//! Outage frequency and mean duration (docs/outage.md): the BDD formula against a brute
//! force over every state, the identity `frequency * mean = unavailability`, and the number
//! of the design's prototype.

use infracle_core::circuit::{Circuit, SoftMode};
use infracle_core::ids::{EventId, ServiceId};
use infracle_core::model::Node;
use infracle_core::num::{fixed, percent, Ratio};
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
        " mtbf \"{}\" mttr \"{}\"",
        MTBFS[rng.between(0, MTBFS.len() - 1)],
        MTTRS[rng.between(0, MTTRS.len() - 1)]
    )
}

/// Zones in an optional region, components placed in them, roles that are failover or k-of-n,
/// `requires` edges (some soft) pointing at lower roles, and a service over one or two roles.
/// Every event has `mtbf` and `mttr`, so at most 4 + 6 events: small enough to enumerate.
fn random_model(seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x1234_5678);
    let mut text = String::new();
    let zones = rng.between(2, 3);
    let comps = rng.between(4, 6);
    let roles = rng.between(2, 3);
    if rng.chance(50) {
        text += &format!("domain Reg \"r\" level region{}\n", figures(&mut rng));
        for z in 0..zones {
            text += &format!("within(Z{z}, Reg)\n");
        }
    }
    for z in 0..zones {
        text += &format!("domain Z{z} \"z\" level zone{}\n", figures(&mut rng));
    }
    for c in 0..comps {
        text += &format!(
            "component C{c} \"c\" type vm{}\nplaced(C{c}, Z{})\n",
            figures(&mut rng),
            rng.between(0, zones - 1)
        );
    }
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
        if rng.chance(55) {
            let sw = SWITCHOVERS[rng.between(0, SWITCHOVERS.len() - 1)];
            text += &format!("role R{r} \"r\" needs 1 mode failover switchover \"{sw}\"\n");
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
    text += "service S \"s\"\n";
    for r in 0..roles {
        if r == 0 || rng.chance(50) {
            text += &format!("requires(S, R{r})\n");
        }
    }
    text
}

fn hours(model: &infracle_core::Model, c: &Circuit, e: EventId) -> (Ratio, Ratio) {
    let f = model.basic_figures(c.event_node(e));
    (f.mtbf_hours.unwrap(), f.mttr_hours.unwrap())
}

/// Over every state `x` of the service's events with the service up in `x`: `P(x)` times the
/// sum of `1 / mtbf` over the up events whose failure stops it. Returns that frequency and
/// the availability `sum P(x)`.
fn brute_force(model: &infracle_core::Model, c: &Circuit, s: ServiceId) -> (Ratio, Ratio) {
    let root = c.root(Node::Service(s));
    let events = c.support(root);
    let p: Vec<Ratio> = events
        .iter()
        .map(|&e| {
            let (up, down) = hours(model, c, e);
            &up / (&up + down)
        })
        .collect();
    let (mut frequency, mut availability) = (Ratio::zero(), Ratio::zero());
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
        if !c.eval(root, &down_in(mask), None) {
            continue;
        }
        let mut prob = Ratio::one();
        let mut rate = Ratio::zero();
        for (i, &e) in events.iter().enumerate() {
            if mask >> i & 1 == 1 {
                prob *= Ratio::one() - &p[i];
            } else {
                prob *= &p[i];
                if !c.eval(root, &down_in(mask | 1 << i), None) {
                    rate += Ratio::one() / hours(model, c, e).0;
                }
            }
        }
        frequency += &prob * rate;
        availability += prob;
    }
    (frequency, availability)
}

#[test]
fn the_structure_frequency_is_the_transition_frequency_on_random_models() {
    let (mut stopping, mut with_switchover) = (0, 0);
    for seed in 0..300u64 {
        let text = random_model(seed);
        let (model, diags) = load(vec![("m.infra".into(), text.clone())]);
        let checked = Checked::new(&model, diags)
            .unwrap_or_else(|d| panic!("seed {seed} does not check: {d:?}\n{text}"));
        let a = Analysis::new(&checked, Basis::Estimate, Bounds::default());
        let s = ServiceId(0);
        let report = a.avail(s);
        let figures = report
            .outages
            .figures
            .unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        let c = Circuit::build(&checked, Basis::Estimate, SoftMode::HardOnly);
        let (frequency, availability) = brute_force(&model, &c, s);

        assert_eq!(figures.structure, frequency, "seed {seed}\n{text}");
        assert_eq!(figures.availability, availability, "seed {seed}\n{text}");
        let term = report.failover_term.clone().unwrap();
        assert_eq!(figures.switchover_term, term, "seed {seed}");

        // frequency * mean duration = unavailability, from the independent figures
        let total = &frequency + &figures.switchover;
        let down = (Ratio::one() - &availability) + &term;
        match figures.mean() {
            Some(mean) => {
                assert_eq!(&total * mean, down, "seed {seed}\n{text}");
                stopping += 1;
            }
            None => assert!(down.is_zero(), "seed {seed}: never stops yet is down"),
        }
        with_switchover += usize::from(!figures.switchover.is_zero());
    }
    assert!(stopping > 250, "{stopping} models stop");
    assert!(
        with_switchover > 40,
        "{with_switchover} models have failover"
    );
}

/// The design's prototype: checkout-fixed with `mtbf "4000h" mttr "30m"` on the parts that
/// carry only an `estimate`.
fn checkout_with_rates() -> String {
    include_str!("../../../samples/checkout/checkout-fixed.infra")
        .lines()
        .map(|l| {
            if l.starts_with("component") && l.contains("estimate") && !l.contains("mtbf") {
                format!("{l}  mtbf \"4000h\" mttr \"30m\"")
            } else {
                l.to_string()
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
    let f = a.avail(ServiceId(0)).outages.figures.unwrap();
    // switchover excluded: the structure part alone
    assert_eq!(fixed(&OutageFigures::per_year(&f.structure), 4), "6.8262");
    let mean_minutes = f.structure_down() / &f.structure * Ratio::from_integer(60.into());
    assert_eq!(fixed(&mean_minutes, 1), "32.6");
    assert_eq!(percent(&f.availability), "99.95761%");
    // and the part the switchover adds: Az1 and Db1 stop the primary Db1
    assert_eq!(fixed(&OutageFigures::per_year(&f.switchover), 2), "5.38");
}

fn outages_of(text: &str, basis: Basis) -> infracle_core::OutageReport {
    let (model, diags) = load(vec![("m.infra".into(), text.into())]);
    let checked = Checked::new(&model, diags).unwrap_or_else(|d| panic!("{d:?}"));
    Analysis::new(&checked, basis, Bounds::default())
        .avail(ServiceId(0))
        .outages
}

const ONE_PART: &str = "component A \"a\" type vm mtbf \"8760h\" mttr \"1h\"\n\
    role R \"r\" needs 1\nfulfils(A, R)\n";

#[test]
fn a_single_part_stops_once_per_mtbf_plus_mttr() {
    // w = 1 / 8761 per hour, so 8760 / 8761 per year; mean = mttr
    let text = format!("{ONE_PART}service S \"s\" max_outages 1\nrequires(S, R)\n");
    let report = outages_of(&text, Basis::Estimate);
    let f = report.figures.unwrap();
    assert_eq!(f.structure, Ratio::new(1.into(), 8761.into()));
    assert_eq!(f.mean(), Some(Ratio::one()));
    let verdict = report.objective.unwrap().verdict;
    assert_eq!(verdict, Verdict::Met);
}

#[test]
fn max_outages_is_met_at_the_limit_and_unmet_above_it() {
    // mtbf 1000h and no repair time: exactly 8.76 stops per year
    let part = "component A \"a\" type vm mtbf \"1000h\" mttr \"0s\"\n\
        role R \"r\" needs 1\nfulfils(A, R)\n";
    for (limit, met) in [
        ("8.75", false),
        ("8.76", true),
        ("8.77", true),
        ("1", false),
    ] {
        let text = format!("{part}service S \"s\" max_outages {limit}\nrequires(S, R)\n");
        let report = outages_of(&text, Basis::Estimate);
        assert_eq!(report.figures.unwrap().mean(), Some(Ratio::zero()));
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
fn a_missing_rate_or_the_sla_basis_leaves_it_not_decided() {
    let text = "component A \"a\" type vm estimate 99.9 mtbf \"100h\"\n\
        component B \"b\" type vm sla 99.9 estimate 99.9 mtbf \"100h\" mttr \"1h\"\n\
        role R \"r\" needs 1\nfulfils(A, R)\nfulfils(B, R)\n\
        service S \"s\" max_outages 3\nrequires(S, R)\n";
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
        let text = format!("{ONE_PART}service S \"s\" max_outages {bad}\nrequires(S, R)\n");
        let (_, diags) = load(vec![("m.infra".into(), text)]);
        assert!(
            diags
                .iter()
                .any(|d| d.code == infracle_core::Code::InvalidClause),
            "max_outages {bad}: {diags:?}"
        );
    }
}
