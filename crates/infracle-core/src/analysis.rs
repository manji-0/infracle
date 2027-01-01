//! The checks themselves: exact availability, the failover term, minimal cut sets,
//! `survives` and `tolerates`. Each one reads a [`Circuit`] and returns a typed result;
//! text layout belongs to the caller.

use crate::bdd::{Bdd, CapExceeded, Ref, Scaled};
use crate::chain::long_run;
use crate::check::Checked;
pub use crate::circuit::Level;
use crate::circuit::{covered_by_contract, Basis, Circuit, Gate, Mode};
use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::loss::{service_loss, stopped_events, Loss, ServiceLoss};
use crate::model::{Assertion, Model, Node};
use crate::num::Ratio;
use crate::placements::{self, Cuts, Disagreement, Extreme, Fall, Placed, Range, Seat, Worths};
use crate::recovery::{judge_at, Judgement, Recovery};
use crate::stop::{Stop, Stopped};
use crate::twins::{self, Orbit};
use num_traits::{One, Zero};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The limits that make a check finish. Hitting one gives `NotDecided`, never a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub max_cut: usize,
    pub bdd_nodes: usize,
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds {
            max_cut: 3,
            bdd_nodes: 500_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotDecided {
    /// A basic event the service depends on has no figure under the chosen basis.
    NoFigure(Vec<Basic>),
    /// A basic event that stops a failover primary has no `mtbf`, so its rate is unknown.
    FailoverRateMissing(Vec<(RoleId, Basic)>),
    BddCapExceeded {
        cap: usize,
    },
    /// An event the service depends on lacks `mtbf` or `mttr`, so the outage frequency is unknown.
    RateMissing(Vec<Basic>),
    /// `--basis sla` has no failure rates, so there is no outage frequency.
    NoRatesUnderSla,
    /// Under `--basis sla`, a failure event the assertion injects has no effect on the
    /// service because a contract folded it away, so a `met` would say nothing.
    VacuousUnderSla(Vec<Absorbed>),
    /// Under `--basis sla`, a `.fullyUp()` check reads a role that a contract folded into one
    /// event though it writes a `degradedBelow` over its `needs`. The folded role cannot lose
    /// members, so a `met` would miss the failures that cost the service its spare.
    DegradedBelowUnderSla(Vec<RoleId>),
    /// A `meetsRpo` service that reaches no role with `replication`: no data was checked, so
    /// a loss of 0 would be a vacuous `met`.
    NoDataRole,
    /// A `meetsRpo` whose known loss is within the objective while a role fails over to an
    /// `async` standby with no `maxLag`, by role and standby: that loss is not known.
    MaxLagMissing(Vec<(RoleId, ComponentId)>),
    /// A recovery time objective that depends on the repair of events with no `maxRepair`.
    RepairUnbounded {
        /// The events waited on, by name.
        events: Vec<Basic>,
        /// The recovery time from `mttr`, when every event it needs has one.
        mean: Option<Ratio>,
    },
    /// The check is met in one placement and not in another (docs/unknown-placement.md).
    PlacementsDisagree(Disagreement),
    /// A figure or a property depends on components whose `oneOf` leaves open where they are.
    PlacementOpen(Vec<ComponentId>),
    /// A figure or a verdict on one depends on a zone that the model does not declare, where one of
    /// these components may be: it has no figure.
    ZoneNotDeclared(Vec<ComponentId>),
    /// These components can be in more places together than [`placements::MAX_PLACEMENTS`].
    TooManyPlacements(Vec<ComponentId>),
    /// A price is missing: a component or link without `monthlyCost`, or a service without
    /// `downtimeCost`. The names are the parts first, then the services.
    CostMissing(Vec<String>),
    /// The calculation was given up: the language server's deadline passed, or its result was
    /// no longer wanted. The CLI never stops.
    Stopped,
    /// The shards roles split the users into more classes than [`MAX_USERS`], this many: a mean
    /// over users is not computed (docs/shares.md).
    TooManyUsers(usize),
    /// A role without `failback` whose serving set can be any of more than
    /// [`MAX_SERVING_SETS`] sets, this many: the chain over them is not built
    /// (docs/failback.md).
    ServingSetsPastCap {
        role: RoleId,
        sets: usize,
    },
}

/// The most classes of users a mean over users enumerates.
pub const MAX_USERS: usize = 4096;

/// The most serving sets the switchover term of a role without `failback` walks: `needs: 5` of
/// 10 members is 252. Its exact chain grows as the cube of the sets, with numbers as long as its
/// determinant: seconds at 70 sets, minutes at 252 (docs/failback.md).
pub const MAX_SERVING_SETS: usize = 256;

/// A basic event that a contract (`sla`) on other nodes hides from the service's circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Absorbed {
    pub event: Basic,
    /// The collapsed nodes that cover the event, in name order.
    pub by: Vec<Basic>,
}

impl From<Stopped> for NotDecided {
    fn from(_: Stopped) -> Self {
        NotDecided::Stopped
    }
}

impl From<CapExceeded> for NotDecided {
    fn from(c: CapExceeded) -> Self {
        NotDecided::BddCapExceeded { cap: c.cap }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Counterexample {
    /// The events whose failure stops the service.
    CutSet(Vec<Basic>),
    /// The scenario leaves the service down.
    ScenarioDown,
    /// The scenario leaves the service `degraded`, and the check asked for `up`.
    NotFullyUp,
    /// The service is back, but after the objective.
    RecoversLate,
    /// Some events stop the service in each placement, and not the same ones in all: the names of
    /// those of one placement, and where the components they stop are in it.
    CutSetPlaced { cut: Vec<String>, seats: Vec<Seat> },
    /// The expected downtime exceeds the error budget.
    ExceedsBudget,
    /// The service stops more often per year than `maxOutages`.
    TooManyOutages,
    /// The scenario loses more data than the objective allows.
    DataLost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Met,
    Unmet { counterexample: Counterexample },
    NotDecided { reason: NotDecided },
}

#[derive(Debug)]
pub struct SloReport {
    pub target: Ratio,
    pub window_hours: Ratio,
    /// `(1 - availability) + failover term`.
    pub unavailability: Result<Ratio, NotDecided>,
    pub verdict: Verdict,
}

#[derive(Debug)]
pub struct AvailReport {
    /// The basic events the service structurally depends on, sorted by name.
    pub support: Vec<Basic>,
    pub availability: Result<Ratio, NotDecided>,
    pub failover_term: Result<Ratio, NotDecided>,
    /// Availability with soft dependencies counted as hard: the chance of not being degraded.
    pub full: Result<Ratio, NotDecided>,
    /// When the service reaches a shards role, the availability for every user at once; the
    /// figures above are then means over users (docs/shares.md).
    pub everyone: Option<Result<Ratio, NotDecided>>,
    pub slo: Option<SloReport>,
    pub outages: OutageReport,
}

/// Hours in the year that outage frequencies are counted over (docs/outage.md).
pub const HOURS_PER_YEAR: u32 = 8760;

/// Hours in the month that `infracle cost` prices downtime over (docs/cost.md).
pub const HOURS_PER_MONTH: u32 = HOURS_PER_YEAR / 12;

/// `(1 - availability) + failover term`: the share of time the service is down, as the `slo`
/// line and `cost` read it. Not decided for the reason of whichever figure is missing,
/// availability first.
pub fn unavailability(
    availability: &Result<Ratio, NotDecided>,
    failover_term: &Result<Ratio, NotDecided>,
) -> Result<Ratio, NotDecided> {
    match (availability, failover_term) {
        (Err(reason), _) | (_, Err(reason)) => Err(reason.clone()),
        // The first-order term counts overlapping switchovers once each, so past the whole
        // time it only says the switchovers never end: no availability is below 0 (audit P2).
        (Ok(a), Ok(fo)) => Ok(((Ratio::one() - a) + fo).min(Ratio::one())),
    }
}

/// The window of a service's `slo`, 30 days unless it writes one.
fn window_hours(svc: &crate::model::Service) -> Ratio {
    svc.window_hours
        .clone()
        .unwrap_or_else(|| Ratio::from_integer(720.into()))
}

/// The monthly cost of downtime of one service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Downtime {
    pub unavailability: Range,
    /// `downtimeCost`, per hour down.
    pub per_hour: Ratio,
    /// `unavailability * HOURS_PER_MONTH * per_hour`.
    pub per_month: Range,
    /// The components whose place is open.
    pub open: Vec<ComponentId>,
    /// Those of `open` that the ranges leave out a place of: a zone that the model does not declare.
    pub left_out: Vec<ComponentId>,
}

#[derive(Debug)]
pub struct CostReport {
    /// The sum of every price, when no component or link lacks one.
    pub infrastructure: Result<Ratio, NotDecided>,
    /// The priced parts, highest price first, then by name.
    pub parts: Vec<(String, Ratio)>,
    /// One entry per service, in model order.
    pub services: Vec<(ServiceId, Result<Downtime, NotDecided>)>,
    /// What the downtime of every service costs, each placement taken for all of them at once.
    pub downtime: Result<Range, NotDecided>,
    pub total: Result<Range, NotDecided>,
}

/// How often and how long the service stops, from the failure rates of its events. All
/// figures are exact; frequencies are per hour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutageFigures {
    /// Availability from `mtbf / (mtbf + mttr)` of every event. `estimate` plays no part.
    pub availability: Ratio,
    /// Stops per hour from the structure: `sum I(e) * w_e`.
    pub structure: Ratio,
    /// Stops per hour from failover switchovers: the sum of the failover rates.
    pub switchover: Ratio,
    /// Unavailability from switchovers: the failover term.
    pub switchover_term: Ratio,
}

impl OutageFigures {
    /// Stops per hour, structure and switchover together.
    pub fn frequency(&self) -> Ratio {
        &self.structure + &self.switchover
    }

    /// Unavailability from the structure, `1 - A`.
    pub fn structure_down(&self) -> Ratio {
        Ratio::one() - &self.availability
    }

    /// Hours down per hour, `(1 - A) + U_sw`.
    pub fn downtime(&self) -> Ratio {
        self.structure_down() + &self.switchover_term
    }

    /// Stops per year.
    pub fn per_year(rate_per_hour: &Ratio) -> Ratio {
        rate_per_hour * Ratio::from_integer(HOURS_PER_YEAR.into())
    }

    /// Mean hours per stop, `None` when the service never stops.
    pub fn mean(&self) -> Option<Ratio> {
        let f = self.frequency();
        (!f.is_zero()).then(|| self.downtime() / f)
    }
}

#[derive(Debug)]
pub struct ObjectiveReport {
    /// `maxOutages`, stops per year.
    pub max_per_year: Ratio,
    pub verdict: Verdict,
}

#[derive(Debug)]
pub struct OutageReport {
    pub figures: Result<OutageFigures, NotDecided>,
    /// Set when the service has `maxOutages`.
    pub objective: Option<ObjectiveReport>,
}

#[derive(Debug)]
pub struct AssertionReport {
    pub assertion: usize,
    pub verdict: Verdict,
    /// For `survives`, how far the service falls, for the worst user.
    pub level: Option<Level>,
    /// For `survives` of a service that reaches a shards role, the share of users it stops.
    pub users_down: Option<Ratio>,
    /// For `meetsRto` once decided, when and by what the service is back.
    pub recovery: Option<RecoveryReport>,
    /// For `meetsRpo`, how much data is lost and by what.
    pub loss: Option<LossReport>,
    /// The placements agree on the verdict and not on the rest of the report, which is of this
    /// end of them (docs/unknown-placement.md).
    pub extreme: Option<Extreme>,
}

impl AssertionReport {
    /// A verdict with nothing beside it.
    pub(crate) fn only(assertion: usize, verdict: Verdict) -> Self {
        AssertionReport {
            assertion,
            verdict,
            level: None,
            users_down: None,
            recovery: None,
            loss: None,
            extreme: None,
        }
    }
}

#[derive(Debug)]
pub struct LossReport {
    pub loss: ServiceLoss,
    pub objective: Ratio,
}

#[derive(Debug)]
pub struct RecoveryReport {
    pub recovery: Recovery,
    pub objective: Ratio,
    pub precision: Precision,
}

/// How far to trust the time of a decided `meetsRto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precision {
    Exact,
    /// A failed event without `maxRepair` could make the service recover sooner.
    Latest,
    /// A failed event without `maxRepair` could make the service recover later.
    Earliest,
}

/// What one basic event is worth to one service. All four figures are exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Importance {
    /// Availability when the event is up for certain.
    pub up: Ratio,
    /// Availability when the event is down for certain.
    pub down: Ratio,
    /// Birnbaum importance `up - down`: the availability gained per unit of the event's own
    /// availability.
    pub birnbaum: Ratio,
    /// What the service gains if the event were perfect: `up - availability`, which is
    /// `birnbaum * (1 - p_e)`.
    pub gain: Ratio,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportanceRow {
    pub event: Basic,
    /// `VacuousUnderSla` when a contract hides the event from the service's circuit.
    pub importance: Result<Importance, NotDecided>,
    /// The part of the service's failover switchover term that this event causes: `rate * switchover`
    /// summed over the failover roles whose primary it stops without stopping the service.
    pub switchover_share: Result<Ratio, NotDecided>,
}

#[derive(Debug)]
pub struct ImportanceReport {
    /// The availability the rows refine. When it is not decided, so is every row, for the
    /// same reason, and `rows` is empty.
    pub availability: Result<Ratio, NotDecided>,
    /// Decided rows by descending Birnbaum importance, ties by name; not-decided rows last,
    /// by name.
    pub rows: Vec<ImportanceRow>,
}

/// Every basic event of the model, failing alone: how each service ends up.
#[derive(Debug)]
pub struct BlastRadius {
    /// By event name. Each row lists every service, in declaration order.
    pub rows: Vec<BlastRow>,
}

#[derive(Debug)]
pub struct BlastRow {
    pub event: Basic,
    pub services: Vec<(ServiceId, Result<Fall, NotDecided>)>,
}

type CutSets = Vec<Vec<Basic>>;
/// The probability an event is up, `None` when it has no figure.
type Prob<'a> = &'a dyn Fn(Basic) -> Option<Ratio>;
/// (role, event, switchover, frequency): see `Analysis::failover_rows`.
type FailoverRow = (RoleId, Basic, Ratio, Option<Ratio>);
/// (role, event, frequency * switchover).
type FailoverCost = (RoleId, Basic, Option<Ratio>);

/// A timed failover gate the service reaches: its role, the gates of its members, which of
/// them serve, and the role's `switchover`.
#[derive(Clone)]
struct Switching {
    role: RoleId,
    gate: GateId,
    members: Vec<GateId>,
    serving: Vec<usize>,
    switchover: Ratio,
}

/// The figures a command reads, which decide what [`Analysis::perfect_sla`] warns about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reads {
    /// `avail` and `verify`: the availability of every service (hard and with soft
    /// dependencies), flow and link.
    Availability,
    /// `impact`: the importance table, read from each service's hard circuit.
    Importance,
}

pub struct Analysis<'m> {
    pub model: &'m Model,
    pub basis: Basis,
    pub bounds: Bounds,
    circuit: Circuit,
    /// Under `--basis sla`, the same circuit on the estimate basis, to see what the contracts
    /// fold away.
    uncollapsed: Option<Circuit>,
    stop: Stop,
    /// One analysis per class of users when a shards role splits them; empty without one.
    /// `Err` holds the count past [`MAX_USERS`] (docs/shares.md).
    users: Result<Vec<Analysis<'m>>, usize>,
    /// Each class's share of the users, in class order: they sum to 1.
    weights: Vec<Ratio>,
    /// The classes of `users` in orbits of twins (docs/twin-classes.md), in class order;
    /// empty without classes.
    orbits: Vec<Orbit>,
    /// [`Analysis::failover_rows`] once read, by service and figure.
    switchovers: RefCell<Switchovers>,
}

type Switchovers = HashMap<(ServiceId, Figure), Result<Vec<FailoverRow>, NotDecided>>;

/// Which probability of each event the switchover rows are read with.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Figure {
    /// [`Analysis::p_up`], for downtime.
    Up,
    /// [`Analysis::p_rate`], for how often the service stops.
    Rate,
}

impl<'m> Analysis<'m> {
    pub fn new(checked: &Checked<'m>, basis: Basis, bounds: Bounds) -> Self {
        let model = checked.model;
        let (classes, weights) = match user_classes(model) {
            Ok(classes) => {
                let (chosen, weights): (Vec<_>, _) = classes.into_iter().unzip();
                (Ok(chosen), weights)
            }
            Err(n) => (Err(n), Vec::new()),
        };
        let users: Result<Vec<Analysis<'m>>, usize> =
            classes.as_ref().map_err(|&n| n).map(|classes| {
                classes
                    .iter()
                    .map(|user| Analysis::for_user(model, basis, bounds, user))
                    .collect()
            });
        let orbits = match (&classes, &users) {
            (Ok(classes), Ok(users)) => twins::orbits(model, classes, |i| {
                let u = &users[i];
                std::iter::once(&u.circuit).chain(&u.uncollapsed).collect()
            }),
            _ => Vec::new(),
        };
        Analysis {
            users,
            weights,
            orbits,
            ..Analysis::for_user(model, basis, bounds, &HashMap::new())
        }
    }

    /// The analysis one user sees, with no users of its own; with `user` empty, what every
    /// user at once sees.
    fn for_user(
        model: &'m Model,
        basis: Basis,
        bounds: Bounds,
        user: &HashMap<RoleId, Node>,
    ) -> Self {
        Analysis {
            model,
            basis,
            bounds,
            circuit: Circuit::build_for(model, basis, user),
            uncollapsed: (basis == Basis::Sla)
                .then(|| Circuit::build_for(model, Basis::Estimate, user)),
            stop: Stop::never(),
            users: Ok(Vec::new()),
            weights: Vec::new(),
            orbits: Vec::new(),
            switchovers: RefCell::default(),
        }
    }

    /// The same analysis, giving up a check when `stop` says so: the check is then
    /// `NotDecided::Stopped`.
    pub fn stopping(mut self, stop: Stop) -> Self {
        self.stop = stop.clone();
        self.users = self.users.map(|users| {
            users
                .into_iter()
                .map(|u| u.stopping(stop.clone()))
                .collect()
        });
        self
    }

    /// Each class's importance report, in class order: a twin's is its representative's with
    /// each event renamed. When some representative's report is not decided anywhere, every
    /// class is read on its own, so each reason names its own class's events.
    fn class_importances(&self, users: &[Analysis<'m>], s: ServiceId) -> Vec<ImportanceReport> {
        let mut by_class: Vec<Option<ImportanceReport>> = users.iter().map(|_| None).collect();
        for o in &self.orbits {
            let rep = users[o.rep].importance_one(s);
            let decided = rep.availability.is_ok()
                && rep
                    .rows
                    .iter()
                    .all(|r| r.importance.is_ok() && r.switchover_share.is_ok());
            if !decided {
                return users.iter().map(|u| u.importance_one(s)).collect();
            }
            for (i, swap) in &o.others {
                by_class[*i] = Some(ImportanceReport {
                    availability: rep.availability.clone(),
                    rows: rep
                        .rows
                        .iter()
                        .map(|r| ImportanceRow {
                            event: swap.basic(r.event),
                            ..r.clone()
                        })
                        .collect(),
                });
            }
            by_class[o.rep] = Some(rep);
        }
        by_class
            .into_iter()
            .map(|r| r.expect("every class is in an orbit"))
            .collect()
    }

    /// The same analysis with every class its own orbit: each figure read over every class.
    #[cfg(test)]
    fn without_twins(mut self) -> Self {
        self.orbits = (0..self.weights.len())
            .map(|rep| Orbit {
                rep,
                others: Vec::new(),
            })
            .collect();
        self
    }

    /// The analyses of the classes of users, `None` when no shards role splits them.
    fn users(&self) -> Option<Result<&[Analysis<'m>], NotDecided>> {
        match &self.users {
            Ok(users) if users.is_empty() => None,
            Ok(users) => Some(Ok(users)),
            Err(n) => Some(Err(NotDecided::TooManyUsers(*n))),
        }
    }

    /// The share of the users the classes of `o` hold together.
    fn orbit_weight(&self, o: &Orbit) -> Ratio {
        std::iter::once(o.rep)
            .chain(o.others.iter().map(|(i, _)| *i))
            .map(|i| &self.weights[i])
            .sum()
    }

    /// The mean of `figure` over the classes of users, each weighted by its share, or `figure`
    /// of `self` when no shards role splits them.
    fn per_user(
        &self,
        figure: impl Fn(&Analysis<'m>) -> Result<Ratio, NotDecided>,
    ) -> Result<Ratio, NotDecided> {
        let Some(users) = self.users() else {
            return figure(self);
        };
        let users = users?;
        // A twin's figure is its representative's, the first class of each orbit: the first
        // class not decided is a representative, so its own reason is the one returned.
        let mut sum = Ratio::zero();
        for o in &self.orbits {
            sum += figure(&users[o.rep])? * self.orbit_weight(o);
        }
        Ok(sum)
    }

    /// Whether `node` reaches a shards role through what it requires, its roles' members and
    /// what they require.
    pub fn reaches_shards(&self, node: Node) -> bool {
        let model = self.model;
        let mut seen = std::collections::HashSet::new();
        let mut todo = vec![node];
        while let Some(n) = todo.pop() {
            if !seen.insert(n) {
                continue;
            }
            let deps = match n {
                Node::Service(s) => &model.service(s).requires,
                Node::Component(c) => &model.component(c).requires,
                Node::Role(r) => {
                    let role = model.role(r);
                    if role.shards {
                        return true;
                    }
                    todo.extend(role.members.iter().map(|&c| Node::Component(c)));
                    &role.requires
                }
                _ => continue,
            };
            todo.extend(deps.iter().map(|d| d.target.node()));
        }
        false
    }

    /// The share of users that `fails` stops at `node`, when `node` reaches a shards role.
    pub fn users_down(&self, node: Node, fails: &[Basic]) -> Option<Ratio> {
        if !self.reaches_shards(node) {
            return None;
        }
        let users = self.users()?.ok()?;
        Some(
            users
                .iter()
                .zip(&self.weights)
                .filter(|(u, _)| u.level_one(node, fails) == Level::Down)
                .map(|(_, w)| w)
                .sum(),
        )
    }

    /// Every event that a collapsed node in the service's circuit covers, with the nodes that
    /// cover it. An event the circuit still holds through another path counts too: the
    /// contract hides its effect on the covered node, so the circuit under-reports it.
    /// Empty under `--basis estimate`. `mode` picks the reading: cut sets read `Core`, the
    /// `survives` level reads `Full`.
    pub(crate) fn absorbed(&self, node: Node, mode: Mode) -> Vec<Absorbed> {
        let Some(est) = &self.uncollapsed else {
            return Vec::new();
        };
        let sla = &self.circuit;
        let reached: BTreeSet<Basic> = sla
            .support(sla.root(node), mode)
            .into_iter()
            .map(|e| sla.event_node(e))
            .collect();
        let model = self.model;
        let collapsed = (0..model.components.len() as u32)
            .map(|i| {
                (
                    Node::Component(ComponentId(i)),
                    Basic::Component(ComponentId(i)),
                )
            })
            .chain(
                (0..model.roles.len() as u32)
                    .map(|i| (Node::Role(RoleId(i)), Basic::Role(RoleId(i)))),
            )
            .chain(
                (0..model.networks.len() as u32)
                    .map(|i| (Node::Network(NetworkId(i)), Basic::Network(NetworkId(i)))),
            )
            .chain(
                (0..model.links.len() as u32)
                    .map(|i| (Node::Link(LinkId(i)), Basic::Link(LinkId(i)))),
            );
        let mut by_event: BTreeMap<Basic, BTreeSet<Basic>> = BTreeMap::new();
        for (node, own) in collapsed {
            let Some(covered) = covered_by_contract(model, node) else {
                continue;
            };
            if !reached.contains(&own) {
                continue;
            }
            for event in covered.events {
                by_event.entry(event).or_default().insert(own);
            }
            for d in covered.domains {
                for e in est.support(est.root(Node::Domain(d)), mode) {
                    by_event.entry(est.event_node(e)).or_default().insert(own);
                }
            }
        }
        let by_name = |set: BTreeSet<Basic>| {
            let mut v: Vec<Basic> = set.into_iter().collect();
            v.sort_by(|a, b| model.basic_name(*a).cmp(model.basic_name(*b)));
            v
        };
        let mut out: Vec<Absorbed> = by_event
            .into_iter()
            .map(|(event, by)| Absorbed {
                event,
                by: by_name(by),
            })
            .collect();
        out.sort_by(|a, b| model.basic_name(a.event).cmp(model.basic_name(b.event)));
        out
    }

    /// `PerfectSla` for every basic event with `sla` 100 that a figure `reads` reads under
    /// `--basis sla` depends on, one per event, in name order (docs/cloudflare.md). An event
    /// depends on it when it is in the support of the target's circuit, whether or not the
    /// figure is decided; an event a contract folds away is not. Empty under `--basis estimate`.
    pub fn perfect_sla(&self, reads: Reads) -> Vec<Diagnostic> {
        if self.basis != Basis::Sla {
            return Vec::new();
        }
        let model = self.model;
        let mut roots: Vec<(Node, Mode)> = Vec::new();
        for s in model.service_ids() {
            roots.push((Node::Service(s), Mode::Core));
            if reads == Reads::Availability {
                roots.push((Node::Service(s), Mode::Full));
            }
        }
        if reads == Reads::Availability {
            roots.extend(model.flow_ids().map(|f| (Node::Flow(f), Mode::Core)));
            roots.extend(model.link_ids().map(|l| (Node::Link(l), Mode::Core)));
        }
        let c = &self.circuit;
        let mut events: BTreeSet<Basic> = BTreeSet::new();
        for (node, mode) in roots {
            events.extend(
                c.support(c.root(node), mode)
                    .into_iter()
                    .map(|e| c.event_node(e)),
            );
        }
        let mut perfect: Vec<Basic> = events
            .into_iter()
            .filter(|&b| model.basic_figures(b).sla.is_some_and(|p| p.is_one()))
            .collect();
        perfect.sort_by(|a, b| model.basic_name(*a).cmp(model.basic_name(*b)));
        perfect
            .into_iter()
            .map(|b| {
                Diagnostic::new(
                    Code::PerfectSla,
                    model.basic_span(b),
                    format!(
                        "`{}` has sla 100: under --basis sla it never fails, so no availability figure counts its outages; a 100% SLA promises credits, not availability; write `estimate` to count them",
                        model.basic_name(b)
                    ),
                )
            })
            .collect()
    }

    /// The roles that a `Mode::Full` read of `nodes` reaches, that write a `degradedBelow` over
    /// their `needs`, and that a contract folds into one event, by name. A folded role never
    /// loses members, so no level read of the nodes sees it lose its spare. Empty under
    /// `--basis estimate`.
    fn folded_spare_roles(&self, nodes: impl Iterator<Item = Node>) -> Vec<RoleId> {
        if self.basis != Basis::Sla {
            return Vec::new();
        }
        let (model, c) = (self.model, &self.circuit);
        let read: BTreeSet<Basic> = nodes
            .flat_map(|n| c.support(c.root(n), Mode::Full))
            .map(|e| c.event_node(e))
            .collect();
        let mut folded: Vec<(&str, RoleId)> = model
            .role_ids()
            .filter(|&r| {
                let role = model.role(r);
                role.degraded_below.is_some_and(|d| d.members > role.needs)
                    && covered_by_contract(model, Node::Role(r)).is_some()
                    && read.contains(&Basic::Role(r))
            })
            .map(|r| (model.role(r).name.as_str(), r))
            .collect();
        folded.sort();
        folded.into_iter().map(|(_, r)| r).collect()
    }

    /// `DegradedBelowUnderSla` for every role that writes a `degradedBelow` over its `needs` and
    /// that a contract folds into one event, when a service reads it, one per role in name
    /// order. A level read of the service never sees the role lose its spare members. Empty
    /// under `--basis estimate`.
    pub fn degraded_below_under_sla(&self) -> Vec<Diagnostic> {
        let model = self.model;
        self.folded_spare_roles(model.service_ids().map(Node::Service))
            .into_iter()
            .map(|r| {
                let role = model.role(r);
                let clause = role.degraded_below.expect("filtered above");
                Diagnostic::new(
                    Code::DegradedBelowUnderSla,
                    clause.span,
                    format!(
                        "role `{}` has `degradedBelow` but its `sla` covers its members under --basis sla; no level read sees it lose them; use --basis estimate to count them",
                        role.name
                    ),
                )
            })
            .collect()
    }

    /// `NotDecided` when a `.fullyUp()` check of `node` reads a role its contract folded away
    /// although the role writes a `degradedBelow`.
    fn spare_unseen(&self, node: Node) -> Option<NotDecided> {
        let roles = self.folded_spare_roles(std::iter::once(node));
        (!roles.is_empty()).then_some(NotDecided::DegradedBelowUnderSla(roles))
    }

    /// `NotDecided` when an event the assertion injects (`injects`) is absorbed.
    fn vacuous(
        &self,
        node: Node,
        mode: Mode,
        injects: &dyn Fn(Basic) -> bool,
    ) -> Option<NotDecided> {
        let hits: Vec<Absorbed> = self
            .absorbed(node, mode)
            .into_iter()
            .filter(|a| injects(a.event))
            .collect();
        (!hits.is_empty()).then_some(NotDecided::VacuousUnderSla(hits))
    }

    fn p_up(&self, b: Basic) -> Option<Ratio> {
        let f = self.model.basic_figures(b);
        match self.basis {
            Basis::Sla => f.sla,
            Basis::Estimate => f.estimate.or_else(|| match (f.mtbf_hours, f.mttr_hours) {
                (Some(up), Some(down)) => Some(&up / (&up + down)),
                _ => None,
            }),
        }
    }

    pub(crate) fn sorted_by_name(&self, circuit: &Circuit, events: &[EventId]) -> Vec<Basic> {
        let mut out: Vec<Basic> = events.iter().map(|&e| circuit.event_node(e)).collect();
        out.sort_by(|a, b| self.model.basic_name(*a).cmp(self.model.basic_name(*b)));
        out
    }

    /// An empty diagram with the bound and the deadline of this analysis.
    pub(crate) fn bdd(&self) -> Bdd {
        Bdd::new(self.bounds.bdd_nodes).with_stop(self.stop.clone())
    }

    /// The function of `node` (a service, or a flow or link) in `mode`, as a BDD.
    fn function(&self, node: Node, mode: Mode) -> Result<(Bdd, Ref), NotDecided> {
        self.stop.check()?;
        self.placed(node)?;
        let circuit = &self.circuit;
        let mut bdd = self.bdd();
        let root = bdd.from_gate(circuit, mode, circuit.root(node))?;
        Ok((bdd, root))
    }

    /// The availability of `node` in `mode`: the mean over users when a shards role splits them.
    fn exact(&self, node: Node, mode: Mode) -> Result<Ratio, NotDecided> {
        self.per_user(|u| u.exact_all(node, mode))
    }

    /// The availability of `node` in `mode` read from this analysis's circuit: for every user at
    /// once in the analysis of the model.
    fn exact_all(&self, node: Node, mode: Mode) -> Result<Ratio, NotDecided> {
        self.placed(node)?;
        let circuit = &self.circuit;
        let support = circuit.support(circuit.root(node), mode);
        let missing: Vec<EventId> = support
            .iter()
            .copied()
            .filter(|&e| self.p_up(circuit.event_node(e)).is_none())
            .collect();
        if !missing.is_empty() {
            return Err(NotDecided::NoFigure(self.sorted_by_name(circuit, &missing)));
        }
        let (bdd, root) = self.function(node, mode)?;
        let p = |e: EventId| {
            self.p_up(circuit.event_node(e))
                .expect("figures were checked above")
        };
        Ok(bdd.probability(root, &p)?)
    }

    /// The switchover downtime: for each failover role the service reaches, how often a failure
    /// stops the primary and leaves the service up, times the role's `switchover`. Failures that
    /// stop the service are the exact availability's. A failure during a switchover is ignored.
    fn failover_term(&self, s: ServiceId) -> Result<Ratio, NotDecided> {
        self.per_user(|u| u.failover_term_one(s))
    }

    fn failover_term_one(&self, s: ServiceId) -> Result<Ratio, NotDecided> {
        let mut total = Ratio::zero();
        let mut missing = Vec::new();
        for (role, b, cost) in self.failover_costs(s, Figure::Up)? {
            match cost {
                Some(cost) => total += cost,
                None if self.has_no_mtbf(b) => missing.push((role, b)),
                None => {}
            }
        }
        if missing.is_empty() {
            Ok(total)
        } else {
            Err(NotDecided::FailoverRateMissing(missing))
        }
    }

    /// The terms of the failover sum, one per (role, event): `frequency * switchover`, or `None`
    /// when the event has no `mtbf`.
    fn failover_costs(
        &self,
        s: ServiceId,
        figure: Figure,
    ) -> Result<Vec<FailoverCost>, NotDecided> {
        Ok(self
            .failover_rows(s, figure)?
            .into_iter()
            .map(|(role, b, switchover, f)| (role, b, f.map(|f| f * switchover)))
            .collect())
    }

    /// The switchovers of the service before they cost: per (role, event), the role's
    /// `switchover` and how often the event's failure stops a serving member that was up,
    /// leaves the service up once a spare or the other members serve, and stops it while the
    /// role switches, `None` when the event has no `mtbf`. An event is listed when some state
    /// of the others has such a step. The frequency is the rate of those steps of the state
    /// chain, `w_e * P[∨_m (m(e up) ∧ ¬m(e down)) ∧ svc(e down) ∧ ¬off(e down)]` over the
    /// serving members `m` (docs/transitions.md), with `w_e = p_e / mtbf_e`, the others up with
    /// probability `p`, and `off` the service with the role's gate down. One step that stops
    /// two serving members of a role counts once for it. A switchover another branch rides
    /// out costs nothing (audit P1).
    fn failover_rows(&self, s: ServiceId, figure: Figure) -> Result<Vec<FailoverRow>, NotDecided> {
        self.placed(Node::Service(s))?;
        if let Some(rows) = self.switchovers.borrow().get(&(s, figure)) {
            return rows.clone();
        }
        let up = |b| self.p_up(b);
        let rate = |b| self.p_rate(b);
        let p: Prob = match figure {
            Figure::Up => &up,
            Figure::Rate => &rate,
        };
        let rows = self
            .switchover_rows(s, &[p])
            .pop()
            .expect("one set of rows per figure");
        self.switchovers
            .borrow_mut()
            .insert((s, figure), rows.clone());
        rows
    }

    /// Reads the switchover rows of both figures in one build of their diagrams, for `avail`,
    /// which reads both: the switchover term and, on the estimate basis, the outages. The
    /// readers of one figure (`impact`, `cost`) read only theirs.
    fn read_both_switchovers(&self, s: ServiceId) {
        if self.basis != Basis::Estimate || self.placed(Node::Service(s)).is_err() {
            return;
        }
        let readers: Vec<&Analysis<'m>> = match self.users() {
            Some(Ok(users)) => self.orbits.iter().map(|o| &users[o.rep]).collect(),
            Some(Err(_)) => return,
            None => vec![self],
        };
        for a in readers {
            let cached = |f| a.switchovers.borrow().contains_key(&(s, f));
            if cached(Figure::Up) || cached(Figure::Rate) {
                continue;
            }
            let up = |b| a.p_up(b);
            let rate = |b| a.p_rate(b);
            let both = a.switchover_rows(s, &[&up, &rate]);
            let mut cache = a.switchovers.borrow_mut();
            for (f, rows) in [Figure::Up, Figure::Rate].into_iter().zip(both) {
                cache.insert((s, f), rows);
            }
        }
    }

    /// [`Analysis::failover_rows`] read with each of `ps`, in their order.
    fn switchover_rows(
        &self,
        s: ServiceId,
        ps: &[Prob],
    ) -> Vec<Result<Vec<FailoverRow>, NotDecided>> {
        let c = &self.circuit;
        let root = c.root(Node::Service(s));
        let found: Vec<Switching> = c
            .reach(root, Mode::Core)
            .into_iter()
            .filter_map(|g| match c.gate(g) {
                Gate::Failover {
                    role,
                    members,
                    serving,
                    untimed: false,
                    ..
                } => {
                    (self.model.role(*role).switchover_hours.clone()).map(|switchover| Switching {
                        role: *role,
                        gate: g,
                        members: members.clone(),
                        serving: serving.clone(),
                        switchover,
                    })
                }
                _ => None,
            })
            .collect();
        // A role reached also through a grace has a second gate, a copy with fewer events
        // (docs/delayed.md). Its switchovers are one set: keep the gate with the most events.
        let events = |g: GateId| c.support(g, Mode::Core).len();
        let mut roles: Vec<Switching> = Vec::new();
        for f in &found {
            match roles.iter_mut().find(|kept| kept.role == f.role) {
                Some(kept) if events(f.gate) > events(kept.gate) => *kept = f.clone(),
                Some(_) => {}
                None => roles.push(f.clone()),
            }
        }
        if roles.is_empty() {
            return ps.iter().map(|_| Ok(Vec::new())).collect();
        }
        let support = c.support(root, Mode::Core);
        let mut out: Vec<Result<Vec<FailoverRow>, NotDecided>> = Vec::new();
        let mut read: Vec<Box<dyn Fn(EventId) -> Ratio + '_>> = Vec::new();
        for &p in ps {
            let missing: Vec<EventId> = support
                .iter()
                .copied()
                .filter(|&e| p(c.event_node(e)).is_none())
                .collect();
            if missing.is_empty() {
                out.push(Ok(Vec::new()));
                read.push(Box::new(move |e: EventId| {
                    p(c.event_node(e)).expect("figures were checked above")
                }));
            } else {
                out.push(Err(NotDecided::NoFigure(self.sorted_by_name(c, &missing))));
            }
        }
        if read.is_empty() {
            return out;
        }
        let ps: Vec<&dyn Fn(EventId) -> Ratio> = read.iter().map(|p| p.as_ref()).collect();
        let rows = self.switchover_rows_read(s, &found, roles, &support, &ps);
        let mut rows = match rows {
            Ok(rows) => rows.into_iter(),
            Err(why) => return out.into_iter().map(|r| r.and(Err(why.clone()))).collect(),
        };
        out.into_iter()
            .map(|r| r.map(|_| rows.next().expect("one set of rows per figure read")))
            .collect()
    }

    /// The rows of `roles` read with each of `ps`, every figure of the service's events
    /// known: one build of every diagram, read once per figure.
    fn switchover_rows_read(
        &self,
        s: ServiceId,
        found: &[Switching],
        roles: Vec<Switching>,
        support: &[EventId],
        ps: &[&dyn Fn(EventId) -> Ratio],
    ) -> Result<Vec<Vec<FailoverRow>>, NotDecided> {
        // Every timed gate of the role is down during a switchover. The copy read through a
        // grace at least as long as the switchover is untimed: what waits it out rides it out.
        let timed = |role: RoleId| -> Vec<GateId> {
            found
                .iter()
                .filter(|f| f.role == role)
                .map(|f| f.gate)
                .collect()
        };
        let (mut bdd, mut svc) = self.function(Node::Service(s), Mode::Core)?;
        // Every probability below is read on `bdd`, over events of the service, with each of
        // `ps` through its own scale.
        let mut scales: Vec<Scaled> = ps.iter().map(|p| Scaled::new(support, p)).collect();
        let mut rows: Vec<Vec<FailoverRow>> = ps.iter().map(|_| Vec::new()).collect();
        for Switching {
            role,
            members,
            serving,
            switchover,
            ..
        } in roles
        {
            // Each role leaves nodes no later role reads: only `svc` is carried over.
            if bdd.crowded() {
                svc = bdd.keep(&[svc])[0];
                scales.iter_mut().for_each(Scaled::forget);
            }
            let r = self.model.role(role);
            let declared: Vec<GateId> = serving.iter().map(|&i| members[i]).collect();
            let timed = timed(role);
            // Read once per role: the service while the role switches.
            let off = self.service_without(&mut bdd, svc, s, &timed)?;
            let steps = |bdd: &mut Bdd, scales: &mut [Scaled], serving_gates: &[GateId]| {
                self.switchover_steps(bdd, scales, svc, off, serving_gates, ps)
            };
            if !r.serving_moves() {
                let each = steps(&mut bdd, &mut scales, &declared)?;
                for (rows, each) in rows.iter_mut().zip(each) {
                    rows.extend(
                        each.into_iter()
                            .map(|(b, f)| (role, b, switchover.clone(), f)),
                    );
                }
                continue;
            }
            // The sets of members that can serve, each `needs` of them: only the declared one
            // with failback, every one without (docs/failback.md).
            let mut primaries = serving.clone();
            primaries.sort_unstable();
            let fails_back = r.failback_hours.is_some();
            let sets = if fails_back {
                vec![primaries.clone()]
            } else {
                let count = choose(members.len(), primaries.len());
                if count > MAX_SERVING_SETS {
                    return Err(NotDecided::ServingSetsPastCap { role, sets: count });
                }
                subsets(&(0..members.len()).collect::<Vec<_>>(), primaries.len())
            };
            let start = sets
                .iter()
                .position(|set| *set == primaries)
                .expect("the declared set is one of the sets");
            let moves = match self.moves(
                &mut bdd,
                &mut scales,
                svc,
                fails_back.then_some(off),
                &members,
                &sets,
                ps,
            )? {
                Ok(moves) => moves,
                Err(read) => {
                    // Without `mtbf` on an event that moves the role, the count is not decided,
                    // and so is every such event's share of it.
                    for rows in &mut rows {
                        rows.extend(read.iter().map(|&b| (role, b, switchover.clone(), None)));
                    }
                    continue;
                }
            };
            if let Some(failback) = &r.failback_hours {
                // The declared primaries serve, and take over again once back from any stop that
                // moved the role, whether that move cost anything or not (docs/failback.md).
                let each = steps(&mut bdd, &mut scales, &declared)?;
                for ((rows, each), moves) in rows.iter_mut().zip(each).zip(&moves) {
                    for (b, f) in each {
                        rows.push((role, b, switchover.clone(), f));
                    }
                    for m in moves {
                        if !m.failback.is_zero() {
                            rows.push((role, m.event, failback.clone(), Some(m.failback.clone())));
                        }
                    }
                }
                continue;
            }
            // Whoever took over keeps serving (docs/failback.md): the time on each set is the
            // long-run share of the chain whose steps are every event that moves the role.
            let mut weights: Vec<Vec<Ratio>> = Vec::new();
            for moves in &moves {
                weights.push(long_run(&set_rates(&sets, moves), start, &self.stop)?);
            }
            let mut by_set: Vec<Option<Vec<EventRows>>> = vec![None; sets.len()];
            for (k, set) in sets.iter().enumerate() {
                if weights.iter().all(|w| w[k].is_zero()) {
                    continue;
                }
                self.stop.check()?;
                let gates: Vec<GateId> = set.iter().map(|&i| members[i]).collect();
                by_set[k] = Some(steps(&mut bdd, &mut scales, &gates)?);
            }
            for (figure, (rows, weights)) in rows.iter_mut().zip(&weights).enumerate() {
                let each: Vec<Option<&EventRows>> = by_set
                    .iter()
                    .map(|figures| figures.as_ref().map(|f| &f[figure]))
                    .collect();
                rows.extend(self.kept_serving(role, &switchover, weights, &each));
            }
        }
        Ok(rows)
    }

    /// The rows of a role whose members that took over keep serving: each event's frequency
    /// over the serving sets, weighted by the long-run share of time each serves. `each` is
    /// read only for the sets with a share.
    fn kept_serving(
        &self,
        role: RoleId,
        switchover: &Ratio,
        weights: &[Ratio],
        each: &[Option<&EventRows>],
    ) -> Vec<FailoverRow> {
        let read: Vec<(&EventRows, &Ratio)> = each
            .iter()
            .zip(weights)
            .filter(|(_, w)| !w.is_zero())
            .map(|(rows, w)| (rows.expect("a set with a share is read"), w))
            .collect();
        let mut events: Vec<Basic> = read
            .iter()
            .flat_map(|(rows, _)| rows.iter().map(|(b, _)| *b))
            .collect();
        events.sort_by(|a, b| self.model.basic_name(*a).cmp(self.model.basic_name(*b)));
        events.dedup();
        let mut rows = Vec::new();
        for b in events {
            let mut f = Ratio::zero();
            for (rows_s, w) in &read {
                if let Some((_, Some(fs))) = rows_s.iter().find(|(e, _)| *e == b) {
                    f += *w * fs;
                }
            }
            rows.push((role, b, switchover.clone(), Some(f)));
        }
        rows
    }

    /// The service `svc` with the gates `timed` down, as while a role switches. When some
    /// events reach the service only through these gates and stop them all, that is `svc`
    /// with those events down, with no second build of the circuit.
    fn service_without(
        &self,
        bdd: &mut Bdd,
        svc: Ref,
        s: ServiceId,
        timed: &[GateId],
    ) -> Result<Ref, CapExceeded> {
        let c = &self.circuit;
        let root = c.root(Node::Service(s));
        let outside = c.support_without(root, Mode::Core, timed);
        let mut own: Vec<EventId> = timed
            .iter()
            .flat_map(|&g| c.support(g, Mode::Core))
            .filter(|e| outside.binary_search(e).is_err())
            .collect();
        own.sort();
        own.dedup();
        let down = |bdd: &mut Bdd, mut f: Ref| -> Result<Ref, CapExceeded> {
            for &e in &own {
                f = bdd.restrict(f, e, false)?;
            }
            Ok(f)
        };
        if !own.is_empty() {
            let mut stopped = true;
            for &g in timed {
                let gate = bdd.from_gate(c, Mode::Core, g)?;
                stopped &= down(bdd, gate)? == crate::bdd::FALSE;
            }
            if stopped {
                return down(bdd, svc);
            }
        }
        bdd.from_gate_without(c, Mode::Core, root, timed)
    }

    fn has_no_mtbf(&self, b: Basic) -> bool {
        self.model.basic_figures(b).mtbf_hours.is_none()
    }

    /// For a role whose serving set moves, each event that can stop a member: which members it
    /// leaves up when everything else is up (the ones the role can move to, docs/failback.md),
    /// how often it moves the role off each of `sets`, and, with `off` (the service while the
    /// role switches, read only when it fails back), how often it moves the role off its
    /// declared set, `sets[0]`, at a moment the return costs a failback; once per figure of
    /// `ps`. Or, when one of them has no `mtbf`, all the events read.
    #[allow(clippy::too_many_arguments)]
    fn moves(
        &self,
        bdd: &mut Bdd,
        scales: &mut [Scaled],
        svc: Ref,
        off: Option<Ref>,
        members: &[GateId],
        sets: &[Vec<usize>],
        ps: &[&dyn Fn(EventId) -> Ratio],
    ) -> Result<Result<Vec<Vec<Move>>, Vec<Basic>>, NotDecided> {
        let c = &self.circuit;
        let gates = members
            .iter()
            .map(|&g| bdd.from_gate(c, Mode::Core, g))
            .collect::<Result<Vec<_>, _>>()?;
        let mut support: Vec<EventId> = members
            .iter()
            .flat_map(|&g| c.support(g, Mode::Core))
            .collect();
        support.sort();
        support.dedup();
        let mut out: Vec<Vec<Move>> = ps.iter().map(|_| Vec::new()).collect();
        let (mut read, mut missing) = (Vec::new(), false);
        for b in self.sorted_by_name(c, &support) {
            self.stop.check()?;
            let e = c.event_of(b).expect("support events exist");
            let rest: Vec<usize> = (0..members.len())
                .filter(|&i| c.eval(members[i], Mode::Core, &|x| x == e, None))
                .collect();
            let (mut up, mut after, mut not_after) = (Vec::new(), Vec::new(), Vec::new());
            for &g in &gates {
                up.push(bdd.restrict(g, e, true)?);
                let a = bdd.restrict(g, e, false)?;
                after.push(a);
                not_after.push(bdd.not(a)?);
            }
            // Moved off set `S` by `e`: every member of `S` up before it fails, one down after,
            // with a member outside `S` up to take over.
            let mut flips = Vec::new();
            for set in sets {
                self.stop.check()?;
                let (mut all_up, mut one_down, mut other) =
                    (crate::bdd::TRUE, crate::bdd::FALSE, crate::bdd::FALSE);
                for (i, &a) in after.iter().enumerate() {
                    if set.contains(&i) {
                        all_up = bdd.and(all_up, up[i])?;
                        one_down = bdd.or(one_down, not_after[i])?;
                    } else {
                        other = bdd.or(other, a)?;
                    }
                }
                let flip = bdd.and(all_up, one_down)?;
                flips.push(bdd.and(flip, other)?);
            }
            if flips.iter().all(|&f| f == crate::bdd::FALSE) {
                continue;
            }
            read.push(b);
            let Some(mtbf) = self.model.basic_figures(b).mtbf_hours.clone() else {
                missing = true;
                continue;
            };
            // The primaries come back to a service that is up, and taking over again stops
            // it. Only when the spares up took every slot the event stopped: a role left short
            // is down until they are back, and serves again from them at no cost.
            let serves_on = Takeover::new(&sets[0], &rest).is_some_and(|t| t.covers());
            let step = match off.filter(|_| serves_on) {
                Some(off) => {
                    let svc_up = bdd.restrict(svc, e, true)?;
                    let off_up = bdd.restrict(off, e, true)?;
                    let costs = bdd.not(off_up)?;
                    let step = bdd.and(flips[0], svc_up)?;
                    Some(bdd.and(step, costs)?)
                }
                None => None,
            };
            for ((out, scale), p) in out.iter_mut().zip(scales.iter_mut()).zip(ps) {
                let rate = p(e) / &mtbf;
                let mut leaves = Vec::new();
                if off.is_none() {
                    for &f in &flips {
                        leaves.push(&rate * bdd.probability_in(f, scale)?);
                    }
                }
                let failback = match step {
                    Some(step) => &rate * bdd.probability_in(step, scale)?,
                    None => Ratio::zero(),
                };
                out.push(Move {
                    event: b,
                    rest: rest.clone(),
                    leaves,
                    failback,
                });
            }
        }
        Ok(if missing { Err(read) } else { Ok(out) })
    }

    /// For one set of serving members, each event whose failure stops one of them while the
    /// service stays up once the role switches but `off`, the service while it switches, does
    /// not, and how often (`None` without `mtbf`), once per figure of `ps`; see
    /// [`Self::failover_rows`].
    #[allow(clippy::too_many_arguments)]
    fn switchover_steps(
        &self,
        bdd: &mut Bdd,
        scales: &mut [Scaled],
        svc: Ref,
        off: Ref,
        serving_gates: &[GateId],
        ps: &[&dyn Fn(EventId) -> Ratio],
    ) -> Result<Vec<EventRows>, NotDecided> {
        let c = &self.circuit;
        let serving = serving_gates
            .iter()
            .map(|&g| bdd.from_gate(c, Mode::Core, g))
            .collect::<Result<Vec<_>, _>>()?;
        let mut support: Vec<EventId> = serving_gates
            .iter()
            .flat_map(|&g| c.support(g, Mode::Core))
            .collect();
        support.sort();
        support.dedup();
        let mut out: Vec<EventRows> = ps.iter().map(|_| Vec::new()).collect();
        for b in self.sorted_by_name(c, &support) {
            self.stop.check()?;
            let e = c.event_of(b).expect("support events exist");
            let svc_down = bdd.restrict(svc, e, false)?;
            let off_down = bdd.restrict(off, e, false)?;
            let stops = bdd.not(off_down)?;
            let svc_down = bdd.and(svc_down, stops)?;
            // Failing `e` stops some serving member that was up.
            let mut stopped = crate::bdd::FALSE;
            for &m in &serving {
                let up = bdd.restrict(m, e, true)?;
                let down = bdd.restrict(m, e, false)?;
                let not_down = bdd.not(down)?;
                let flips = bdd.and(up, not_down)?;
                stopped = bdd.or(stopped, flips)?;
            }
            let step = bdd.and(stopped, svc_down)?;
            if step == crate::bdd::FALSE {
                continue;
            }
            let mtbf = self.model.basic_figures(b).mtbf_hours.clone();
            for ((out, scale), p) in out.iter_mut().zip(scales.iter_mut()).zip(ps) {
                let flips = bdd.probability_in(step, scale)?;
                let frequency = mtbf.as_ref().map(|mtbf| p(e) / mtbf * flips);
                out.push((b, frequency));
            }
        }
        Ok(out)
    }

    /// The figures of a service, in every placement where the model leaves one open.
    pub fn avail(&self, s: ServiceId) -> Placed<AvailReport> {
        placements::avail(self, s)
    }

    /// The report of a service whose placements are too many to try.
    pub(crate) fn undecided_avail(&self, s: ServiceId, why: &NotDecided) -> AvailReport {
        let svc = self.model.service(s);
        let verdict = || Verdict::NotDecided {
            reason: why.clone(),
        };
        let c = &self.circuit;
        AvailReport {
            support: self.sorted_by_name(c, &c.support(c.root(Node::Service(s)), Mode::Core)),
            availability: Err(why.clone()),
            failover_term: Err(why.clone()),
            full: Err(why.clone()),
            everyone: self
                .reaches_shards(Node::Service(s))
                .then(|| Err(why.clone())),
            slo: svc.slo.clone().map(|target| SloReport {
                target,
                window_hours: window_hours(svc),
                unavailability: Err(why.clone()),
                verdict: verdict(),
            }),
            outages: OutageReport {
                figures: Err(why.clone()),
                objective: svc.max_outages.clone().map(|max_per_year| ObjectiveReport {
                    max_per_year,
                    verdict: verdict(),
                }),
            },
        }
    }

    /// [`Analysis::avail`] of a model that says where everything is.
    pub(crate) fn settled_avail(&self, s: ServiceId) -> AvailReport {
        let svc = self.model.service(s);
        let availability = self.exact(Node::Service(s), Mode::Core);
        self.read_both_switchovers(s);
        let failover_term = self.failover_term(s);
        let full = self.exact(Node::Service(s), Mode::Full);
        let everyone = self
            .reaches_shards(Node::Service(s))
            .then(|| self.exact_all(Node::Service(s), Mode::Core));
        let slo = svc.slo.clone().map(|target| {
            let unavailability = unavailability(&availability, &failover_term);
            let verdict = match &unavailability {
                Err(reason) => Verdict::NotDecided {
                    reason: reason.clone(),
                },
                Ok(u) if *u <= Ratio::one() - &target => Verdict::Met,
                Ok(_) => Verdict::Unmet {
                    counterexample: Counterexample::ExceedsBudget,
                },
            };
            SloReport {
                target,
                window_hours: window_hours(svc),
                unavailability,
                verdict,
            }
        });
        let c = &self.circuit;
        let events = c.support(c.root(Node::Service(s)), Mode::Core);
        let outages = self.outages(s);
        AvailReport {
            support: self.sorted_by_name(c, &events),
            availability,
            failover_term,
            full,
            everyone,
            slo,
            outages,
        }
    }

    /// What the parts cost per month and what downtime costs, from `monthlyCost` and
    /// `downtimeCost` (docs/cost.md).
    pub fn cost(&self) -> CostReport {
        let m = self.model;
        let mut parts = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        let priced = m
            .components
            .iter()
            .map(|c| (&c.name, &c.monthly_cost, !c.is_right_to_call()))
            .chain(m.links.iter().map(|l| (&l.name, &l.monthly_cost, true)))
            // A network without a price is not counted, nor is a right to call.
            .chain(m.networks.iter().map(|n| (&n.name, &n.monthly_cost, false)));
        for (name, price, required) in priced {
            match price {
                Some(p) => parts.push((name.clone(), p.clone())),
                None if required => missing.push(name.clone()),
                None => {}
            }
        }
        parts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let priced_sum = parts.iter().map(|(_, p)| p).sum::<Ratio>();
        let infrastructure = if missing.is_empty() {
            Ok(priced_sum.clone())
        } else {
            Err(NotDecided::CostMissing(missing.clone()))
        };
        let services: Vec<_> = m
            .service_ids()
            .map(|s| {
                let Some(per_hour) = m.service(s).downtime_cost.clone() else {
                    missing.push(m.service(s).name.clone());
                    return (
                        s,
                        Err(NotDecided::CostMissing(vec![m.service(s).name.clone()])),
                    );
                };
                let figure = |a: &Analysis| a.settled_unavailability(s);
                let month = Ratio::from_integer(HOURS_PER_MONTH.into()) * &per_hour;
                let downtime = placements::over(self, &[Node::Service(s)], figure).and_then(|u| {
                    let unavailability = u.range(Clone::clone)?;
                    Ok(Downtime {
                        per_month: Range {
                            low: &unavailability.low * &month,
                            high: &unavailability.high * &month,
                        },
                        unavailability,
                        per_hour,
                        left_out: u.leaves_out(Clone::clone).to_vec(),
                        open: u.open,
                    })
                });
                (s, downtime)
            })
            .collect();
        // The first service without a figure says why; the placements of all of them at once may be
        // too many though those of each are not.
        let alone: Result<Vec<(ServiceId, Range)>, NotDecided> = services
            .iter()
            .map(|(s, d)| Ok((*s, d.as_ref().map_err(Clone::clone)?.per_month.clone())))
            .collect();
        let downtime = alone.and_then(|alone| {
            placements::sum_over(self, &alone, |a, s| {
                let per_hour = a.model.service(s).downtime_cost.as_ref();
                let per_hour = per_hour.expect("a service without it has no figure");
                Ok(a.settled_unavailability(s)?
                    * Ratio::from_integer(HOURS_PER_MONTH.into())
                    * per_hour)
            })
        });
        let total = if missing.is_empty() {
            downtime.clone().map(|d| Range {
                low: &priced_sum + d.low,
                high: &priced_sum + d.high,
            })
        } else {
            Err(NotDecided::CostMissing(missing))
        };
        CostReport {
            infrastructure,
            parts,
            services,
            downtime,
            total,
        }
    }

    fn settled_unavailability(&self, s: ServiceId) -> Result<Ratio, NotDecided> {
        unavailability(
            &self.exact(Node::Service(s), Mode::Core),
            &self.failover_term(s),
        )
    }

    /// `mtbf / (mtbf + mttr)`: the probability the outage figures use, whatever `estimate` says.
    fn p_rate(&self, b: Basic) -> Option<Ratio> {
        let f = self.model.basic_figures(b);
        match (f.mtbf_hours, f.mttr_hours) {
            (Some(up), Some(down)) => Some(&up / (&up + down)),
            _ => None,
        }
    }

    /// How often the service stops and for how long, docs/outage.md. The structure part is
    /// `sum I(e) * w_e` with `w_e = 1 / (mtbf + mttr)`; the switchover part is the frequency of
    /// the failover rows with the same probabilities.
    fn outage_figures(&self, s: ServiceId) -> Result<OutageFigures, NotDecided> {
        let Some(users) = self.users() else {
            return self.outage_figures_one(s);
        };
        let users = users?;
        let mut mean = OutageFigures {
            availability: Ratio::zero(),
            structure: Ratio::zero(),
            switchover: Ratio::zero(),
            switchover_term: Ratio::zero(),
        };
        for o in &self.orbits {
            let f = users[o.rep].outage_figures_one(s)?;
            let share = self.orbit_weight(o);
            mean.availability += f.availability * &share;
            mean.structure += f.structure * &share;
            mean.switchover += f.switchover * &share;
            mean.switchover_term += f.switchover_term * &share;
        }
        Ok(mean)
    }

    fn outage_figures_one(&self, s: ServiceId) -> Result<OutageFigures, NotDecided> {
        if self.basis == Basis::Sla {
            return Err(NotDecided::NoRatesUnderSla);
        }
        self.placed(Node::Service(s))?;
        let c = &self.circuit;
        let support = c.support(c.root(Node::Service(s)), Mode::Core);
        let missing: Vec<EventId> = support
            .iter()
            .copied()
            .filter(|&e| self.p_rate(c.event_node(e)).is_none())
            .collect();
        if !missing.is_empty() {
            return Err(NotDecided::RateMissing(self.sorted_by_name(c, &missing)));
        }
        let (bdd, root) = self.function(Node::Service(s), Mode::Core)?;
        let p = |e: EventId| {
            self.p_rate(c.event_node(e))
                .expect("figures were checked above")
        };
        let mut structure = Ratio::zero();
        let importances = bdd.importances(root, &p)?;
        for &e in &support {
            self.stop.check()?;
            let importance = importances.get(&e).cloned().unwrap_or_else(Ratio::zero);
            let f = self.model.basic_figures(c.event_node(e));
            let (up, down) = (f.mtbf_hours.unwrap(), f.mttr_hours.unwrap());
            // A failure repaired at once stops nothing for any time: no outage (audit P3).
            if !down.is_zero() {
                structure += importance / (up + down);
            }
        }
        let (mut switchover, mut switchover_term) = (Ratio::zero(), Ratio::zero());
        for (_, _, hours, frequency) in self.failover_rows(s, Figure::Rate)? {
            let frequency = frequency.expect("every support event has an mtbf");
            if hours.is_zero() {
                continue;
            }
            switchover_term += &frequency * hours;
            switchover += frequency;
        }
        Ok(OutageFigures {
            availability: bdd.probability(root, &p)?,
            structure,
            switchover,
            switchover_term,
        })
    }

    fn outages(&self, s: ServiceId) -> OutageReport {
        let figures = self.outage_figures(s);
        let objective = self.model.service(s).max_outages.clone().map(|max| {
            let verdict = match &figures {
                Err(reason) => Verdict::NotDecided {
                    reason: reason.clone(),
                },
                Ok(f) if OutageFigures::per_year(&f.frequency()) <= max => Verdict::Met,
                Ok(_) => Verdict::Unmet {
                    counterexample: Counterexample::TooManyOutages,
                },
            };
            ObjectiveReport {
                max_per_year: max,
                verdict,
            }
        });
        OutageReport { figures, objective }
    }

    /// Minimal sets of events whose failure makes `mode` read the node false, by increasing
    /// size up to `max_size`, each in name order. `Core` is the sets that stop the service,
    /// `Full` the sets that stop it or leave it degraded. `only` limits the candidate events.
    fn cut_sets(
        &self,
        node: Node,
        mode: Mode,
        max_size: usize,
        only: &dyn Fn(Basic) -> bool,
    ) -> Result<CutSets, NotDecided> {
        let (bdd, root) = self.function(node, mode)?;
        let c = &self.circuit;
        let events = c.support(c.root(node), mode);
        let names = self.sorted_by_name(c, &events);
        let candidates: Vec<Basic> = names.into_iter().filter(|&b| only(b)).collect();
        self.minimal_sets(&bdd, c, root, &candidates, max_size)
    }

    /// The minimal sets of `candidates`, in name order, whose failure makes `root` false.
    pub(crate) fn minimal_sets(
        &self,
        bdd: &Bdd,
        c: &Circuit,
        root: Ref,
        candidates: &[Basic],
        max_size: usize,
    ) -> Result<CutSets, NotDecided> {
        let position: HashMap<EventId, usize> = candidates
            .iter()
            .enumerate()
            .map(|(i, &b)| (c.event_of(b).expect("support events exist"), i))
            .collect();
        let mut cuts = bdd.minimal_false_sets(root, max_size, &|e| position.get(&e).copied())?;
        cuts.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        Ok(cuts
            .into_iter()
            .map(|c| c.into_iter().map(|i| candidates[i]).collect())
            .collect())
    }

    /// The first of the minimal cut sets [`Self::cut_sets`] lists, of any size, found without
    /// listing them: near the middle of a large k-of-n there are millions of one size.
    fn first_cut(
        &self,
        node: Node,
        mode: Mode,
        only: &dyn Fn(Basic) -> bool,
    ) -> Result<Option<Vec<Basic>>, NotDecided> {
        let (bdd, root) = self.function(node, mode)?;
        let c = &self.circuit;
        let events = c.support(c.root(node), mode);
        let candidates: Vec<Basic> = self
            .sorted_by_name(c, &events)
            .into_iter()
            .filter(|&b| only(b))
            .collect();
        let position: HashMap<EventId, usize> = candidates
            .iter()
            .enumerate()
            .map(|(i, &b)| (c.event_of(b).expect("support events exist"), i))
            .collect();
        let first = bdd.first_false_set(root, &|e| position.get(&e).copied(), candidates.len())?;
        Ok(first.map(|set| set.into_iter().map(|i| candidates[i]).collect()))
    }

    /// Minimal cut sets up to `bounds.max_cut`. A set of size 1 is a single point of failure.
    pub fn cuts(&self, s: ServiceId) -> Result<Cuts, NotDecided> {
        placements::cuts(self, Node::Service(s))
    }

    /// [`Analysis::cuts`] of a model that says where everything is.
    pub(crate) fn settled_cuts(&self, node: Node) -> Result<CutSets, NotDecided> {
        self.cut_sets(node, Mode::Core, self.bounds.max_cut, &|_| true)
    }

    /// The availability of a flow, end to end: up when some path is. Read from the same hard
    /// circuit as the services, so a zone or a circuit that two paths share is counted once.
    pub fn flow_avail(&self, f: FlowId) -> Placed<Result<Ratio, NotDecided>> {
        self.node_avail(Node::Flow(f))
    }

    /// The availability of a link alone: its own event and the domains it is in.
    pub fn link_avail(&self, l: LinkId) -> Placed<Result<Ratio, NotDecided>> {
        self.node_avail(Node::Link(l))
    }

    fn node_avail(&self, node: Node) -> Placed<Result<Ratio, NotDecided>> {
        placements::over(self, &[node], |a| a.exact(node, Mode::Core))
            .unwrap_or_else(|why| Placed::settled(Err(why)))
    }

    /// Minimal cut sets of a flow up to `bounds.max_cut`.
    pub fn flow_cuts(&self, f: FlowId) -> Result<Cuts, NotDecided> {
        placements::cuts(self, Node::Flow(f))
    }

    /// How `node` ends up when `fails` fail: for the worst user when a shards role splits them.
    fn level_failing(&self, node: Node, fails: &[Basic]) -> Level {
        match self.users() {
            Some(Ok(users)) if self.reaches_shards(node) => users
                .iter()
                .map(|u| u.level_one(node, fails))
                .min()
                .unwrap_or(Level::Up),
            _ => self.level_one(node, fails),
        }
    }

    fn level_one(&self, node: Node, fails: &[Basic]) -> Level {
        let c = &self.circuit;
        let down = |e: EventId| fails.contains(&c.event_node(e));
        c.level(c.root(node), &down)
    }

    /// What every basic event is worth to a service, over the placements where the model leaves one
    /// open.
    pub fn importance(&self, s: ServiceId) -> Worths {
        placements::importance(self, s)
    }

    /// Birnbaum importance of every basic event in the service's support, from the BDD of the
    /// hard circuit. `I(e) = A(e up) - A(e down)`; both are the same BDD with `p_e` set to 1
    /// or 0, so `A = A(e down) + p_e * I(e)` holds exactly.
    /// With a shards role, each figure is the mean over users; an event a user does not reach
    /// counts for that user as an importance of 0 (docs/shares.md).
    pub(crate) fn settled_importance(&self, s: ServiceId) -> ImportanceReport {
        let users = match self.users() {
            None => return self.importance_one(s),
            Some(Ok(users)) => users,
            Some(Err(why)) => {
                return ImportanceReport {
                    availability: Err(why),
                    rows: Vec::new(),
                }
            }
        };
        let reports = self.class_importances(users, s);
        if let Some(r) = reports.iter().find(|r| r.availability.is_err()) {
            return ImportanceReport {
                availability: r.availability.clone(),
                rows: Vec::new(),
            };
        }
        let mut hidden: BTreeMap<Basic, ImportanceRow> = BTreeMap::new();
        let mut decided: BTreeSet<Basic> = BTreeSet::new();
        for row in reports.iter().flat_map(|r| &r.rows) {
            match row.importance {
                Ok(_) => {
                    decided.insert(row.event);
                }
                Err(_) => {
                    hidden.entry(row.event).or_insert_with(|| row.clone());
                }
            }
        }
        let mut rows: Vec<ImportanceRow> = Vec::new();
        for event in decided.into_iter().filter(|e| !hidden.contains_key(e)) {
            let mut mean = Importance {
                up: Ratio::zero(),
                down: Ratio::zero(),
                birnbaum: Ratio::zero(),
                gain: Ratio::zero(),
            };
            let mut share = Ok(Ratio::zero());
            for (r, w) in reports.iter().zip(&self.weights) {
                let a = r.availability.as_ref().expect("checked above");
                let row = r.rows.iter().find(|row| row.event == event);
                let (imp, sh) = match row {
                    Some(row) => (
                        row.importance.clone().expect("hidden rows are left out"),
                        row.switchover_share.clone(),
                    ),
                    None => (
                        Importance {
                            up: a.clone(),
                            down: a.clone(),
                            birnbaum: Ratio::zero(),
                            gain: Ratio::zero(),
                        },
                        Ok(Ratio::zero()),
                    ),
                };
                mean.up += imp.up * w;
                mean.down += imp.down * w;
                mean.birnbaum += imp.birnbaum * w;
                mean.gain += imp.gain * w;
                share = match (share, sh) {
                    (Ok(total), Ok(x)) => Ok(total + x * w),
                    (Err(e), _) | (_, Err(e)) => Err(e),
                };
            }
            rows.push(ImportanceRow {
                event,
                importance: Ok(mean),
                switchover_share: share,
            });
        }
        self.sort_rows(&mut rows);
        let mut hidden: Vec<ImportanceRow> = hidden.into_values().collect();
        hidden.sort_by(|x, y| {
            self.model
                .basic_name(x.event)
                .cmp(self.model.basic_name(y.event))
        });
        rows.extend(hidden);
        ImportanceReport {
            availability: self.exact(Node::Service(s), Mode::Core),
            rows,
        }
    }

    /// Decided rows by descending Birnbaum importance, ties by name.
    fn sort_rows(&self, rows: &mut [ImportanceRow]) {
        rows.sort_by(|x, y| {
            let key = |r: &ImportanceRow| r.importance.as_ref().ok().map(|i| i.birnbaum.clone());
            key(y).cmp(&key(x)).then_with(|| {
                self.model
                    .basic_name(x.event)
                    .cmp(self.model.basic_name(y.event))
            })
        });
    }

    fn importance_one(&self, s: ServiceId) -> ImportanceReport {
        let c = &self.circuit;
        let availability = self.exact(Node::Service(s), Mode::Core);
        let Ok(a) = &availability else {
            return ImportanceReport {
                availability,
                rows: Vec::new(),
            };
        };
        let (bdd, root) = match self.function(Node::Service(s), Mode::Core) {
            Ok(built) => built,
            Err(why) => {
                return ImportanceReport {
                    availability: Err(why),
                    rows: Vec::new(),
                }
            }
        };
        let p = |e: EventId| {
            self.p_up(c.event_node(e))
                .expect("figures were checked above")
        };
        let mut costs: BTreeMap<Basic, Result<Ratio, Vec<(RoleId, Basic)>>> = BTreeMap::new();
        let failover = self.failover_costs(s, Figure::Up);
        // A share without a figure names the events of its role that have no `mtbf`.
        let why = |role: RoleId| -> Vec<(RoleId, Basic)> {
            failover
                .iter()
                .flatten()
                .filter(|(r, x, cost)| *r == role && cost.is_none() && self.has_no_mtbf(*x))
                .map(|&(r, x, _)| (r, x))
                .collect()
        };
        for &(role, b, ref cost) in failover.iter().flatten() {
            let entry = costs.entry(b).or_insert_with(|| Ok(Ratio::zero()));
            match (entry, cost) {
                (Ok(total), Some(cost)) => *total += cost,
                (Ok(_), None) => {
                    costs.insert(b, Err(why(role)));
                }
                (Err(missing), None) => {
                    for pair in why(role) {
                        if !missing.contains(&pair) {
                            missing.push(pair);
                        }
                    }
                }
                (Err(_), Some(_)) => {}
            }
        }
        let absorbed = self.absorbed(Node::Service(s), Mode::Core);
        let importances = match bdd.importances(root, &p) {
            Ok(all) => all,
            Err(stopped) => {
                return ImportanceReport {
                    availability: Err(stopped.into()),
                    rows: Vec::new(),
                }
            }
        };
        let mut rows: Vec<ImportanceRow> = Vec::new();
        let mut seen: BTreeSet<Basic> = BTreeSet::new();
        for e in c.support(c.root(Node::Service(s)), Mode::Core) {
            let b = c.event_node(e);
            if absorbed.iter().any(|h| h.event == b) {
                continue;
            }
            seen.insert(b);
            // `A = p_e * up + (1 - p_e) * down`, so `down = A - p_e * I` and `up = down + I`.
            let birnbaum = importances.get(&e).cloned().unwrap_or_else(Ratio::zero);
            let down = a - p(e) * &birnbaum;
            let up = &down + &birnbaum;
            let importance = Importance {
                birnbaum,
                gain: &up - a,
                up,
                down,
            };
            let switchover_share = match costs.remove(&b) {
                None => failover
                    .as_ref()
                    .map(|_| Ratio::zero())
                    .map_err(Clone::clone),
                Some(Ok(total)) => Ok(total),
                Some(Err(missing)) => Err(NotDecided::FailoverRateMissing(missing)),
            };
            rows.push(ImportanceRow {
                event: b,
                importance: Ok(importance),
                switchover_share,
            });
        }
        self.sort_rows(&mut rows);
        let mut hidden: Vec<ImportanceRow> = absorbed
            .into_iter()
            .map(|hit| {
                let reason = NotDecided::VacuousUnderSla(vec![hit.clone()]);
                ImportanceRow {
                    event: hit.event,
                    importance: Err(reason.clone()),
                    switchover_share: Err(reason),
                }
            })
            .collect();
        hidden.sort_by(|x, y| {
            self.model
                .basic_name(x.event)
                .cmp(self.model.basic_name(y.event))
        });
        rows.extend(hidden);
        ImportanceReport { availability, rows }
    }

    /// The basic events a table of failures ranges over: every fault domain, component and
    /// link, every network that carries a figure, and under `--basis sla` every role with a
    /// contract, by name.
    fn failure_events(&self) -> Vec<Basic> {
        let m = self.model;
        let mut events: Vec<Basic> = (0..m.domains.len() as u32)
            .map(|i| Basic::Domain(DomainId(i)))
            .chain((0..m.components.len() as u32).map(|i| Basic::Component(ComponentId(i))))
            .chain(
                (0..m.networks.len() as u32)
                    .filter(|&i| m.networks[i as usize].has_event())
                    .map(|i| Basic::Network(NetworkId(i))),
            )
            .chain(
                (0..m.links.len() as u32)
                    .filter(|&i| m.links[i as usize].has_event())
                    .map(|i| Basic::Link(LinkId(i))),
            )
            .collect();
        if self.basis == Basis::Sla {
            events.extend(
                (0..m.roles.len() as u32)
                    .filter(|&i| covered_by_contract(m, Node::Role(RoleId(i))).is_some())
                    .map(|i| Basic::Role(RoleId(i))),
            );
        }
        events.sort_by(|a, b| m.basic_name(*a).cmp(m.basic_name(*b)));
        events
    }

    /// For each basic event failing alone, whether each service is down, degraded or up. It
    /// is `survives` against a one-event scenario, so an event a contract hides from a
    /// service is `VacuousUnderSla` for it, as there.
    pub fn blast_radius(&self) -> BlastRadius {
        let absorbed: Vec<(ServiceId, Vec<Absorbed>)> = self
            .model
            .service_ids()
            .map(|s| (s, self.absorbed(Node::Service(s), Mode::Full)))
            .collect();
        let mut events = self.failure_events();
        for role in placements::folded_somewhere(self) {
            let role = Basic::Role(role);
            if !events.contains(&role) {
                events.push(role);
            }
        }
        events.sort_by_key(|&b| self.model.basic_name(b));
        let open: Vec<(ServiceId, Basic)> = self
            .model
            .service_ids()
            .flat_map(|s| {
                let open = placements::open_below(self.model, Node::Service(s));
                // Under `--basis sla` where the members are decides whether a role folds, so any
                // event may matter in one placement and not in another.
                let matters = move |e: &Basic| match self.basis {
                    Basis::Sla => !open.is_empty(),
                    Basis::Estimate => open
                        .iter()
                        .any(|&c| placements::tells_apart(self.model, c, &[*e])),
                };
                events.iter().copied().filter(matters).map(move |e| (s, e))
            })
            .collect();
        let falls = placements::falls(self, &open);
        let rows = events
            .into_iter()
            .map(|event| BlastRow {
                event,
                services: absorbed
                    .iter()
                    .map(|(s, hidden)| {
                        let fall = match falls.get(&(*s, event)) {
                            Some(fall) => fall.clone(),
                            None => self.settled_fall(*s, event, hidden),
                        };
                        (*s, fall)
                    })
                    .collect(),
            })
            .collect();
        BlastRadius { rows }
    }

    /// How service `s` ends up when `event` fails, in a model that says where everything is. `hidden`
    /// is what contracts hide from it.
    pub(crate) fn settled_fall(
        &self,
        s: ServiceId,
        event: Basic,
        hidden: &[Absorbed],
    ) -> Result<Fall, NotDecided> {
        if let Some(hit) = hidden.iter().find(|h| h.event == event) {
            return Err(NotDecided::VacuousUnderSla(vec![hit.clone()]));
        }
        let level = self.level_failing(Node::Service(s), &[event]);
        let users = self.users_down(Node::Service(s), &[event]);
        Ok(Fall {
            worst: level,
            best: level,
            users: users.and_then(|share| Range::of([share])),
        })
    }

    /// The verdict of check `index`, over every placement where the model leaves one open
    /// (docs/unknown-placement.md).
    pub fn assertion(&self, index: usize) -> AssertionReport {
        placements::judge(self, index).unwrap_or_else(|| self.settled_assertion(index))
    }

    pub(crate) fn stop(&self) -> &Stop {
        &self.stop
    }

    /// `NotDecided` when `node` reaches a component whose place is open: a figure is of one
    /// placement.
    fn placed(&self, node: Node) -> Result<(), NotDecided> {
        let open = placements::open_below(self.model, node);
        if open.is_empty() {
            Ok(())
        } else {
            Err(NotDecided::PlacementOpen(open))
        }
    }

    /// [`Analysis::assertion`] of a check that reaches no component with `oneOf`.
    pub(crate) fn settled_assertion(&self, index: usize) -> AssertionReport {
        match &self.model.assertions[index] {
            Assertion::Survives {
                subject,
                scenario,
                fully_up,
                ..
            } => {
                let stopped = stopped_events(self.model, self.model.scenario(*scenario));
                let hidden = self
                    .vacuous(subject.node(), Mode::Full, &|b| stopped.contains(&b))
                    .or_else(|| {
                        fully_up
                            .then(|| self.spare_unseen(subject.node()))
                            .flatten()
                    });
                if let Some(reason) = hidden {
                    return AssertionReport::only(index, Verdict::NotDecided { reason });
                }
                let level = self.level_failing(subject.node(), &stopped);
                let verdict = match level {
                    Level::Down => Verdict::Unmet {
                        counterexample: Counterexample::ScenarioDown,
                    },
                    Level::Degraded if *fully_up => Verdict::Unmet {
                        counterexample: Counterexample::NotFullyUp,
                    },
                    Level::Degraded | Level::Up => Verdict::Met,
                };
                AssertionReport {
                    level: Some(level),
                    users_down: self.users_down(subject.node(), &stopped),
                    ..AssertionReport::only(index, verdict)
                }
            }
            Assertion::Tolerates {
                subject,
                n,
                over,
                fully_up,
                ..
            } => {
                let mode = if *fully_up { Mode::Full } else { Mode::Core };
                let in_level = |b: Basic| match (over, b) {
                    (None, _) => true,
                    (Some(level), Basic::Domain(d)) => {
                        self.model.domain(d).level.as_deref() == Some(level.as_str())
                    }
                    _ => false,
                };
                let hidden = self.vacuous(subject.node(), mode, &in_level).or_else(|| {
                    fully_up
                        .then(|| self.spare_unseen(subject.node()))
                        .flatten()
                });
                if let Some(reason) = hidden {
                    return AssertionReport::only(index, Verdict::NotDecided { reason });
                }
                let verdict = match self.first_cut(subject.node(), mode, &in_level) {
                    Ok(Some(cut)) if cut.len() <= *n as usize => Verdict::Unmet {
                        counterexample: Counterexample::CutSet(cut),
                    },
                    Ok(_) => Verdict::Met,
                    Err(reason) => Verdict::NotDecided { reason },
                };
                AssertionReport::only(index, verdict)
            }
            Assertion::MeetsRto { .. } => meets_rto(self.model, index),
            Assertion::MeetsRpo { .. } => meets_rpo(self.model, index),
        }
    }
}

/// `meetsRto`, check `index` of a model that says where every component is.
pub(crate) fn meets_rto(model: &Model, index: usize) -> AssertionReport {
    let Assertion::MeetsRto {
        service, scenario, ..
    } = &model.assertions[index]
    else {
        unreachable!("the caller matched it")
    };
    let objective = model
        .service(*service)
        .rto_hours
        .clone()
        .expect("resolve rejects `meetsRto` on a service without `rto`");
    let sc = model.scenario(*scenario);
    let judged = judge_at(
        model,
        *service,
        &sc.fails,
        &|b| sc.time_of(b),
        &sc.destroys,
        sc.corruption(),
        &objective,
    );
    let (verdict, recovery) = match judged {
        Judgement::Met { recovery, exact } => (
            Verdict::Met,
            Some(RecoveryReport {
                recovery,
                objective,
                precision: if exact {
                    Precision::Exact
                } else {
                    Precision::Latest
                },
            }),
        ),
        Judgement::Unmet { recovery, exact } => (
            Verdict::Unmet {
                counterexample: Counterexample::RecoversLate,
            },
            Some(RecoveryReport {
                recovery,
                objective,
                precision: if exact {
                    Precision::Exact
                } else {
                    Precision::Earliest
                },
            }),
        ),
        Judgement::Waiting { events, mean } => (
            Verdict::NotDecided {
                reason: NotDecided::RepairUnbounded { events, mean },
            },
            None,
        ),
    };
    AssertionReport {
        recovery,
        ..AssertionReport::only(index, verdict)
    }
}

/// `meetsRpo`, check `index` of a model that says where every component is.
pub(crate) fn meets_rpo(model: &Model, index: usize) -> AssertionReport {
    let Assertion::MeetsRpo {
        service, scenario, ..
    } = &model.assertions[index]
    else {
        unreachable!("the caller matched it")
    };
    let objective = model
        .service(*service)
        .rpo_hours
        .clone()
        .expect("resolve rejects `meetsRpo` on a service without `rpo`");
    let sc = model.scenario(*scenario);
    let loss = service_loss(
        model,
        *service,
        &sc.fails,
        &|b| sc.time_of(b),
        &sc.destroys,
        sc.corruption(),
    );
    // A loss over the objective is unmet whatever the unknown lags add to it.
    let verdict = if loss.loss > Loss::Bounded(objective.clone()) {
        Verdict::Unmet {
            counterexample: Counterexample::DataLost,
        }
    } else if !loss.lag_unknown.is_empty() {
        Verdict::NotDecided {
            reason: NotDecided::MaxLagMissing(loss.lag_unknown.clone()),
        }
    } else if loss.cause.is_none() {
        Verdict::NotDecided {
            reason: NotDecided::NoDataRole,
        }
    } else {
        Verdict::Met
    };
    // A loss that is not decided is not reported as one.
    let reported = loss.cause.is_some() && !matches!(verdict, Verdict::NotDecided { .. });
    AssertionReport {
        loss: reported.then_some(LossReport { loss, objective }),
        ..AssertionReport::only(index, verdict)
    }
}

/// Per event, how often it costs a switchover, `None` without `mtbf`.
type EventRows = Vec<(Basic, Option<Ratio>)>;

/// An event that can stop a member of a role whose serving set moves; see [`Analysis::moves`].
struct Move {
    event: Basic,
    /// The members up after it fails, everything else up.
    rest: Vec<usize>,
    /// How often it moves the role off each serving set; empty for a role that fails back.
    leaves: Vec<Ratio>,
    /// How often it moves the role off the declared set at a moment a failback costs.
    failback: Ratio,
}

/// What an event that fails alone does to a serving set (docs/failback.md): the members of the
/// set it stops give up their slots, and the members up outside the set take them, as many as
/// there are, with equal chance over which ones. The slots no one takes stay with members that
/// held them, with equal chance over which ones, who serve again once back.
struct Takeover {
    keep: Vec<usize>,
    stopped: Vec<usize>,
    taking: Vec<usize>,
}

impl Takeover {
    /// `None` when no member outside `set` is up in `rest`: the role does not move. An event
    /// that stops members of `set` only along with other failures stops none of them alone; it
    /// is read as stopping the whole set, as with one serving member.
    fn new(set: &[usize], rest: &[usize]) -> Option<Takeover> {
        let taking: Vec<usize> = rest.iter().copied().filter(|i| !set.contains(i)).collect();
        if taking.is_empty() {
            return None;
        }
        let mut stopped: Vec<usize> = set.iter().copied().filter(|i| !rest.contains(i)).collect();
        if stopped.is_empty() {
            stopped = set.to_vec();
        }
        let keep = set
            .iter()
            .copied()
            .filter(|i| !stopped.contains(i))
            .collect();
        Some(Takeover {
            keep,
            stopped,
            taking,
        })
    }

    /// Whether the members that take over fill every slot the event stopped.
    fn covers(&self) -> bool {
        self.taking.len() >= self.stopped.len()
    }

    /// The sets the role moves to, each with its chance.
    fn targets(&self) -> Vec<(Vec<usize>, Ratio)> {
        let took = self.stopped.len().min(self.taking.len());
        let gots = subsets(&self.taking, took);
        let holds = subsets(&self.stopped, self.stopped.len() - took);
        let chance = Ratio::one() / Ratio::from_integer((gots.len() * holds.len()).into());
        let mut out = Vec::new();
        for got in &gots {
            for hold in &holds {
                let mut to: Vec<usize> = self.keep.iter().chain(got).chain(hold).copied().collect();
                to.sort_unstable();
                out.push((to, chance.clone()));
            }
        }
        out
    }
}

/// The rates of the chain over the serving `sets`: each move off a set, spread over the sets
/// it moves to.
fn set_rates(sets: &[Vec<usize>], moves: &[Move]) -> Vec<Vec<Ratio>> {
    let index: HashMap<&[usize], usize> = sets
        .iter()
        .enumerate()
        .map(|(k, set)| (set.as_slice(), k))
        .collect();
    let mut rates = vec![vec![Ratio::zero(); sets.len()]; sets.len()];
    for m in moves {
        for (k, set) in sets.iter().enumerate() {
            if m.leaves[k].is_zero() {
                continue;
            }
            let Some(takeover) = Takeover::new(set, &m.rest) else {
                continue;
            };
            for (to, chance) in takeover.targets() {
                rates[k][index[to.as_slice()]] += &m.leaves[k] * chance;
            }
        }
    }
    rates
}

/// Every `k` of `items`, in lexicographic order of position.
fn subsets(items: &[usize], k: usize) -> Vec<Vec<usize>> {
    if k == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for (at, &first) in items
        .iter()
        .enumerate()
        .take((items.len() + 1).saturating_sub(k))
    {
        for mut tail in subsets(&items[at + 1..], k - 1) {
            tail.insert(0, first);
            out.push(tail);
        }
    }
    out
}

/// `n` choose `k`, `usize::MAX` past it.
fn choose(n: usize, k: usize) -> usize {
    let mut c: usize = 1;
    for i in 0..k.min(n - k) {
        c = match c.checked_mul(n - i) {
            Some(m) => m / (i + 1),
            None => return usize::MAX,
        };
    }
    c
}

/// A class of users: the member it chooses of each shards role, and its share of the users.
type Class = (HashMap<RoleId, Node>, Ratio);

/// Every class of users: one member of each shards role, in model order, with its share of
/// the users, the product over the roles of its member's share of the role. Empty when the
/// model has no shards role; `Err` holds the count past [`MAX_USERS`] (docs/shares.md).
fn user_classes(model: &Model) -> Result<Vec<Class>, usize> {
    let mut classes = vec![(HashMap::new(), Ratio::one())];
    let mut count: usize = 1;
    for r in model.role_ids().filter(|&r| model.role(r).shards) {
        let members = model.role(r).shard_members();
        count = count.saturating_mul(members.len().max(1));
        if count > MAX_USERS {
            continue;
        }
        classes = classes
            .into_iter()
            .flat_map(|(class, weight): Class| {
                let members = &members;
                members.iter().map(move |(m, share)| {
                    let mut class = class.clone();
                    class.insert(r, *m);
                    (class, &weight * share)
                })
            })
            .collect();
    }
    match count {
        _ if count > MAX_USERS => Err(count),
        _ if classes.len() == 1 && classes[0].0.is_empty() => Ok(Vec::new()),
        _ => Ok(classes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::{load, load_reading};

    fn model_of(text: &str) -> Model {
        let (model, diags) = load(vec![("t.infra".into(), text.into())]);
        assert!(diags.is_empty(), "{diags:?}");
        model
    }

    /// A shards role over `zones.len()` failover shards, shard `i` with its primary and replica
    /// in `zones[i]`, `mtbf[i]` hours between failures, and a sidecar of its own when `sidecar[i]`.
    fn shards_model(
        zones: &[(&str, &str)],
        mtbf: &[u32],
        sidecar: &[bool],
        quorum: bool,
    ) -> String {
        let q = if quorum {
            r#", quorum: "majority""#
        } else {
            ""
        };
        let mut out = format!(
            r#"const Za: Zone = {{ label: "a", mtbf: 8760h, mttr: 4h }}
const Zb: Zone = {{ label: "b", mtbf: 8760h, mttr: 4h }}
const Zc: Zone = {{ label: "c", mtbf: 8760h, mttr: 4h }}
const G: Role = {{ label: "g", mode: "shards"{q} }}
const Svc: Service = {{ label: "svc", slo: 99.9, requires: [G] }}
"#
        );
        for (i, ((p, r), m)) in zones.iter().zip(mtbf).enumerate() {
            let needs = if sidecar[i] {
                out += &format!(
                    "const XR{i}: Role = {{ label: \"xr\", needs: 1 }}\nconst X{i}: Component = {{ label: \"x\", in: {p}, mtbf: 5000h, mttr: 1h, fulfils: XR{i} }}\n"
                );
                format!(", requires: [XR{i}]")
            } else {
                String::new()
            };
            out += &format!(
                r#"const S{i}: Role = {{ label: "s", needs: 1, mode: "failover", switchover: 30s, fulfils: G }}
const P{i}: Component = {{ label: "p", in: {p}, mtbf: {m}h, mttr: 1h, sla: 99.9, fulfils: primary(S{i}){needs} }}
const R{i}: Component = {{ label: "r", in: {r}, mtbf: {m}h, mttr: 1h, sla: 99.9, fulfils: S{i} }}
"#
            );
        }
        out
    }

    fn orbits_of(text: &str) -> Vec<usize> {
        let model = model_of(text);
        let checked = Checked::new(&model, Vec::new()).unwrap();
        let a = Analysis::new(&checked, Basis::Estimate, Bounds::default());
        a.orbits.iter().map(|o| 1 + o.others.len()).collect()
    }

    #[test]
    fn a_figure_a_sidecar_or_a_zone_keeps_two_shards_apart() {
        let za = ("Za", "Zb");
        let alike = shards_model(&[za, za, za], &[2000; 3], &[false; 3], true);
        assert_eq!(orbits_of(&alike), [3]);
        let figure = shards_model(&[za, za, za], &[2000, 2000, 3000], &[false; 3], true);
        assert_eq!(orbits_of(&figure), [2, 1]);
        let sidecar = shards_model(&[za, za, za], &[2000; 3], &[false, true, false], true);
        assert_eq!(orbits_of(&sidecar), [2, 1]);
        let zone = shards_model(&[za, ("Zb", "Zc"), za], &[2000; 3], &[false; 3], true);
        assert_eq!(orbits_of(&zone), [2, 1]);
        // A swapped primary and replica is a zone difference too.
        let turned = shards_model(&[za, ("Zb", "Za")], &[2000; 2], &[false; 2], false);
        assert_eq!(orbits_of(&turned), [1, 1]);
    }

    /// Random shards roles whose shards are often alike, now and then with `failback` and a
    /// second shards role of components: the figures read through orbits are the figures read
    /// over every class, to the digit, on either basis.
    #[test]
    fn twin_classes_read_the_figures_of_every_class() {
        use crate::circuit::random::Rng;
        let zones = ["Za", "Zb", "Zc"];
        let mut twinned = 0;
        let mut unequal = 0;
        for seed in 0..40 {
            let mut rng = Rng(seed);
            let n = rng.between(2, 5);
            let placed: Vec<(&str, &str)> = (0..n)
                .map(|_| {
                    let p = rng.between(0, 1);
                    (zones[p], zones[p + 1])
                })
                .collect();
            let mtbf: Vec<u32> = (0..n)
                .map(|_| [2000, 2000, 3000][rng.between(0, 2)])
                .collect();
            let sidecar: Vec<bool> = (0..n).map(|_| rng.between(0, 4) == 0).collect();
            let mut text = shards_model(&placed, &mtbf, &sidecar, rng.between(0, 1) == 1);
            if rng.between(0, 2) == 0 {
                text = text.replace("switchover: 30s", "switchover: 30s, failback: 1m");
            }
            let m = if rng.between(0, 1) == 0 {
                1
            } else {
                rng.between(2, 3)
            };
            if m > 1 {
                text += "const H: Role = { label: \"h\", mode: \"shards\" }\n";
                for j in 0..m {
                    let z = zones[rng.between(0, 1)];
                    text += &format!("const C{j}: Component = {{ label: \"c\", in: {z}, mtbf: 1000h, mttr: 1h, sla: 99.9, fulfils: H }}\n");
                }
                text = text.replace("requires: [G]", "requires: [G, H]");
            }
            // A share on some members (docs/shares.md, P40): twins may differ in weight.
            let weight = |rng: &mut Rng| [1, 2, 3, 5][rng.between(0, 3)];
            for i in 0..n {
                let w = weight(&mut rng);
                text = text.replace(
                    &format!("fulfils: G }}\nconst P{i}:"),
                    &format!("fulfils: share(G, {w}) }}\nconst P{i}:"),
                );
            }
            let shares: Vec<u32> = (0..m).map(|_| weight(&mut rng)).collect();
            text = text
                .lines()
                .map(|line| {
                    let j = (0..m).find(|j| line.starts_with(&format!("const C{j}:")));
                    match j {
                        Some(j) => {
                            line.replace("fulfils: H", &format!("fulfils: share(H, {})", shares[j]))
                        }
                        None => line.to_string(),
                    }
                })
                .map(|line| line + "\n")
                .collect();
            let model = model_of(&text);
            let checked = Checked::new(&model, Vec::new()).unwrap();
            let s = ServiceId(0);
            for basis in [Basis::Estimate, Basis::Sla] {
                let twins = Analysis::new(&checked, basis, Bounds::default());
                if basis == Basis::Estimate && twins.orbits.len() < n * m {
                    twinned += 1;
                }
                let weighs = |i: usize| &twins.weights[i];
                if basis == Basis::Estimate
                    && twins
                        .orbits
                        .iter()
                        .any(|o| o.others.iter().any(|(i, _)| weighs(*i) != weighs(o.rep)))
                {
                    unequal += 1;
                }
                // The orbits' mean is each class's own figure weighted by its share.
                let users = twins.users.as_ref().unwrap();
                let direct: Result<Ratio, NotDecided> = users
                    .iter()
                    .zip(&twins.weights)
                    .map(|(u, w)| Ok(u.exact_all(Node::Service(s), Mode::Core)? * w))
                    .sum();
                assert_eq!(
                    format!("{:?}", twins.exact(Node::Service(s), Mode::Core)),
                    format!("{direct:?}"),
                    "seed {seed}\n{text}"
                );
                let every = Analysis::new(&checked, basis, Bounds::default()).without_twins();
                assert_eq!(every.orbits.len(), n * m, "seed {seed}");
                assert_eq!(
                    format!("{:?}", twins.settled_avail(s)),
                    format!("{:?}", every.settled_avail(s)),
                    "seed {seed}\n{text}"
                );
                assert_eq!(
                    format!("{:?}", twins.settled_importance(s)),
                    format!("{:?}", every.settled_importance(s)),
                    "seed {seed}\n{text}"
                );
            }
        }
        assert!(twinned >= 15, "only {twinned} of 40 models have twins");
        assert!(
            unequal >= 20,
            "only {unequal} of 40 models have twins of unequal shares"
        );
    }

    #[test]
    fn the_bdd_agrees_with_the_circuit_on_every_failure_set() {
        let text = include_str!("../../../samples/checkout/checkout-fixed.infra");
        let model = model_of(text);
        for basis in [Basis::Estimate, Basis::Sla] {
            let checked = Checked::new(&model, Vec::new()).unwrap();
            let a = Analysis::new(&checked, basis, Bounds::default());
            let s = ServiceId(0);
            let (bdd, root) = a.function(Node::Service(s), Mode::Core).unwrap();
            let gate = a.circuit.root(Node::Service(s));
            let events = a.circuit.support(gate, Mode::Core);
            for mask in 0u32..1 << events.len() {
                let down = |e: EventId| {
                    events
                        .iter()
                        .position(|&x| x == e)
                        .is_some_and(|i| mask >> i & 1 == 1)
                };
                assert_eq!(
                    bdd.eval(root, &|e| !down(e)),
                    a.circuit.eval(gate, Mode::Core, &down, None),
                    "{basis:?} mask {mask:b}"
                );
            }
        }
    }

    /// Every sample model that loads without errors, by path.
    fn sample_models() -> Vec<(String, Model)> {
        /// A model is a `.infra` file, or a directory with a file named `MODEL`, whose files
        /// are loaded together.
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            if dir.join("MODEL").exists() {
                out.push(dir.to_path_buf());
                return;
            }
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|x| x == "infra")
                    // A generated file outside a model directory is a model through the file
                    // that extends it; alone, it may not check.
                    && !std::fs::read_to_string(&path)
                        .unwrap()
                        .starts_with("// generated by infracle import terraform")
                {
                    out.push(path);
                }
            }
        }
        fn sources(model: &std::path::Path) -> Vec<(String, String)> {
            let mut files = vec![model.to_path_buf()];
            if model.is_dir() {
                files = std::fs::read_dir(model)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.extension().is_some_and(|x| x == "infra"))
                    .collect();
                files.sort();
            }
            files
                .into_iter()
                .map(|f| {
                    let text = std::fs::read_to_string(&f).unwrap();
                    (f.display().to_string(), text)
                })
                .collect()
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
        let mut paths = Vec::new();
        walk(&root, &mut paths);
        paths.sort();
        let models: Vec<_> = paths
            .into_iter()
            .map(|p| {
                // A library under the model's directory is read when imported, not loaded as a member.
                let read = |f: &str| std::fs::read_to_string(f).ok();
                let (model, diags) = load_reading(sources(&p), crate::presets::MODULES, &read);
                assert!(diags.iter().all(|d| d.severity() != crate::Severity::Error));
                (p.display().to_string(), model)
            })
            .collect();
        assert!(models.len() >= 10, "samples were found");
        models
    }

    #[test]
    fn importance_obeys_the_birnbaum_identity_for_every_event_of_every_sample() {
        let mut events = 0;
        for (name, model) in sample_models() {
            for basis in [Basis::Estimate, Basis::Sla] {
                let checked = Checked::new(&model, Vec::new()).unwrap();
                let a = Analysis::new(&checked, basis, Bounds::default());
                for s in model.service_ids() {
                    let report = a.settled_importance(s);
                    let avail = a.settled_avail(s);
                    let ctx = format!("{name} {basis:?} {}", model.service(s).name);
                    assert_eq!(report.availability, avail.availability, "{ctx}");
                    let Ok(whole) = &report.availability else {
                        assert!(report.rows.is_empty(), "{ctx}");
                        continue;
                    };
                    let mut decided: Vec<Basic> = Vec::new();
                    for row in &report.rows {
                        let Ok(i) = &row.importance else { continue };
                        let p = a.p_up(row.event).unwrap();
                        let ctx = format!("{ctx} {}", model.basic_name(row.event));
                        assert_eq!(whole, &(&i.down + &p * &i.birnbaum), "{ctx}");
                        assert_eq!(i.birnbaum, &i.up - &i.down, "{ctx}");
                        assert_eq!(i.gain, &i.up - whole, "{ctx}");
                        assert_eq!(i.gain, &i.birnbaum * (Ratio::one() - &p), "{ctx}");
                        assert!(i.birnbaum >= Ratio::zero(), "monotone: {ctx}");
                        decided.push(row.event);
                        events += 1;
                    }
                    if basis == Basis::Estimate {
                        decided.sort_by_key(|&b| model.basic_name(b).to_string());
                        assert_eq!(decided, avail.support, "{ctx}: one row per support event");
                    }
                    let order: Vec<_> = report
                        .rows
                        .iter()
                        .filter_map(|r| r.importance.as_ref().ok().map(|i| i.birnbaum.clone()))
                        .collect();
                    assert!(order.windows(2).all(|w| w[0] >= w[1]), "{ctx}: sorted");
                }
            }
        }
        assert!(events > 100, "{events} events were checked");
    }

    /// The precondition of the cut set extraction (Lean `stops_upward_closed`): in every
    /// sample, on both bases, the BDD of every service and flow in both modes has no node whose
    /// `lo` (its event down) is true where its `hi` (the event up) is false. Failing one more
    /// event never brings a stopped service or flow up.
    #[test]
    fn every_bdd_node_of_every_sample_is_monotone() {
        let (mut functions, mut flows) = (0, 0);
        for (name, mut model) in sample_models() {
            // One placement of each: the parts of a store in zones of their own.
            for (n, c) in model.components.iter_mut().enumerate() {
                if let Some(places) = c.one_of.take() {
                    c.placed = vec![places.written[n % places.written.len()]];
                }
            }
            for basis in [Basis::Estimate, Basis::Sla] {
                let checked = Checked::new(&model, Vec::new()).unwrap();
                let a = Analysis::new(&checked, basis, Bounds::default());
                let services = model.service_ids().map(Node::Service);
                for node in services.chain(model.flow_ids().map(Node::Flow)) {
                    for mode in [Mode::Core, Mode::Full] {
                        let (mut bdd, root) = a.function(node, mode).unwrap();
                        let bad = bdd.non_monotone_nodes(root);
                        assert!(
                            bad.is_empty(),
                            "{name} {basis:?} {node:?} {mode:?}: {bad:?}"
                        );
                        functions += 1;
                        flows += usize::from(matches!(node, Node::Flow(_)));
                    }
                }
            }
        }
        assert!(functions > 100, "{functions} functions were checked");
        assert!(flows > 10, "{flows} flow functions were checked");
    }

    #[test]
    fn the_switchover_shares_add_up_to_the_failover_term() {
        let mut with_failover = 0;
        for (name, model) in sample_models() {
            let checked = Checked::new(&model, Vec::new()).unwrap();
            let a = Analysis::new(&checked, Basis::Estimate, Bounds::default());
            for s in model.service_ids() {
                let report = a.settled_importance(s);
                let (Ok(term), Ok(_)) = (a.settled_avail(s).failover_term, &report.availability)
                else {
                    continue;
                };
                let sum = report
                    .rows
                    .iter()
                    .map(|r| r.switchover_share.clone().unwrap())
                    .fold(Ratio::zero(), |acc, x| acc + x);
                assert_eq!(sum, term, "{name}");
                with_failover += usize::from(!term.is_zero());
            }
        }
        assert!(with_failover >= 2, "samples with a failover term");
    }

    #[test]
    fn a_role_override_replaces_the_member_count() {
        let text = include_str!("../../../samples/checkout/checkout-fixed.infra");
        let model = model_of(text);
        let checked = Checked::new(&model, Vec::new()).unwrap();
        let a = Analysis::new(&checked, Basis::Estimate, Bounds::default());
        let c = &a.circuit;
        let root = c.root(Node::Service(ServiceId(0)));
        let database = RoleId(
            model
                .roles
                .iter()
                .position(|r| r.name == "Database")
                .unwrap() as u32,
        );
        let none_down = |_: EventId| false;
        assert!(c.eval(root, Mode::Core, &none_down, None));
        assert!(!c.eval(
            root,
            Mode::Core,
            &none_down,
            Some(&|r| (r == database).then_some(false))
        ));
    }

    #[test]
    fn downtime_cost_is_the_unavailability_of_the_slo_line_over_a_month() {
        let model = model_of(include_str!("../../../samples/cost/shop.infra"));
        let checked = Checked::new(&model, Vec::new()).unwrap();
        for basis in [Basis::Estimate, Basis::Sla] {
            let a = Analysis::new(&checked, basis, Bounds::default());
            let report = a.cost();
            let mut sum = Ratio::zero();
            for (s, downtime) in &report.services {
                let avail = a.settled_avail(*s);
                let u = (Ratio::one() - avail.availability.unwrap()) + avail.failover_term.unwrap();
                if let Some(slo) = avail.slo {
                    assert_eq!(slo.unavailability, Ok(u.clone()));
                }
                let d = downtime.as_ref().expect("priced and decided");
                let one = |x: Ratio| Range::of([x]).unwrap();
                assert_eq!(d.unavailability, one(u.clone()));
                let per_hour = model.service(*s).downtime_cost.clone().unwrap();
                let per_month = &u * Ratio::from_integer(730.into()) * per_hour;
                assert_eq!(d.per_month, one(per_month.clone()));
                sum += per_month;
            }
            let infra = report.infrastructure.clone().unwrap();
            assert_eq!(report.total.unwrap(), Range::of([infra + sum]).unwrap());
        }
    }
}
