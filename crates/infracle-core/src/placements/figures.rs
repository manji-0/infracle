//! The figures of a model that does not say where every component is: each is read in every
//! placement and shown as the range over them (docs/unknown-placement.md, Figures).
//!
//! A verdict on a figure is folded from the verdicts of the placements, never from the ends of two
//! ranges: the placement with the lowest availability need not be the one that switches the most.

use super::*;
use crate::analysis::{AvailReport, Importance, ImportanceRow};
use crate::circuit::{covered_by_contract, Circuits, Mode};
use crate::model::{Scenario, Subject};
use crate::num::Ratio;
use num_traits::Zero;

/// The lowest and the highest value of a figure over the placements. They are one value where the
/// model says where everything is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub low: Ratio,
    pub high: Ratio,
}

impl Range {
    pub fn of(values: impl IntoIterator<Item = Ratio>) -> Option<Range> {
        values.into_iter().fold(None, |range, x| {
            Some(match range {
                None => Range {
                    low: x.clone(),
                    high: x,
                },
                Some(Range { low, high }) => Range {
                    low: low.min(x.clone()),
                    high: high.max(x),
                },
            })
        })
    }

    /// The range of a sum whose parts do not depend on each other.
    pub fn plus(self, other: &Range) -> Range {
        Range {
            low: self.low + &other.low,
            high: self.high + &other.high,
        }
    }
}

/// What one placement gives.
#[derive(Debug)]
pub struct Seated<T> {
    pub seats: Vec<Seat>,
    pub of: T,
}

/// What every placement gives: one entry, with no seats, where the model says where everything is.
#[derive(Debug)]
pub struct Placed<T> {
    pub each: Vec<Seated<T>>,
    /// The components whose place is open.
    pub open: Vec<ComponentId>,
    /// Those of `open` that may be in a zone that the model does not declare.
    pub nowhere: Vec<ComponentId>,
    /// How many domains the model declares. An id past them stands for a zone that it does not.
    declared: usize,
}

impl<T> Placed<T> {
    pub(crate) fn settled(of: T) -> Placed<T> {
        Placed {
            each: vec![Seated {
                seats: Vec::new(),
                of,
            }],
            open: Vec::new(),
            nowhere: Vec::new(),
            declared: usize::MAX,
        }
    }

    /// What a model gives that says where everything is.
    ///
    /// # Panics
    ///
    /// When the model leaves a place open.
    pub fn only(mut self) -> T {
        assert!(self.open.is_empty(), "the model leaves a place open");
        self.each.remove(0).of
    }

    /// Whether `b` is an event of the model, and not of a zone that it does not declare.
    pub fn declares(&self, b: Basic) -> bool {
        !matches!(b, Basic::Domain(d) if d.index() >= self.declared)
    }

    /// Whether a figure is missing for a zone that the model does not declare.
    fn undeclared(&self, why: &NotDecided) -> bool {
        match why {
            NotDecided::NoFigure(events) | NotDecided::RateMissing(events) => {
                events.iter().any(|&b| !self.declares(b))
            }
            NotDecided::FailoverRateMissing(pairs) => pairs.iter().any(|&(_, b)| !self.declares(b)),
            _ => false,
        }
    }

    /// The figure `f` in each placement. A placement with a part in a zone that the model does not
    /// declare has none and is left out; any other that has none leaves the figure not decided.
    pub fn values<U>(&self, f: impl Fn(&T) -> Result<U, NotDecided>) -> Result<Vec<U>, NotDecided> {
        let mut of = Vec::new();
        let mut missing: Option<NotDecided> = None;
        for one in &self.each {
            match f(&one.of) {
                Ok(x) => of.push(x),
                Err(why) if self.undeclared(&why) => {}
                Err(why) => match &mut missing {
                    None => missing = Some(why),
                    Some(first) => join(first, why),
                },
            }
        }
        match missing {
            Some(why) => Err(why),
            None if of.is_empty() => Err(NotDecided::ZoneNotDeclared(self.nowhere.clone())),
            None => Ok(of),
        }
    }

    pub fn range(&self, f: impl Fn(&T) -> Result<Ratio, NotDecided>) -> Result<Range, NotDecided> {
        Ok(Range::of(self.values(f)?).expect("there is a value"))
    }

    /// The components that the figure `f` leaves out a place of: a zone that the model does not
    /// declare, which has no figure.
    pub fn leaves_out<U>(&self, f: impl Fn(&T) -> Result<U, NotDecided>) -> &[ComponentId] {
        let without = |one: &Seated<T>| matches!(f(&one.of), Err(why) if self.undeclared(&why));
        match self.each.iter().any(without) {
            true => &self.nowhere,
            false => &[],
        }
    }

    /// The verdict that every placement gives. One where a part is in a zone that the model does
    /// not declare gives none, which leaves the check not decided.
    pub fn verdict(&self, f: impl Fn(&T) -> Verdict) -> Verdict {
        let mut decided: Vec<(Verdict, &[Seat])> = Vec::new();
        let (mut missing, mut left_out) = (None::<NotDecided>, false);
        for one in &self.each {
            match f(&one.of) {
                Verdict::NotDecided { reason } if self.undeclared(&reason) => left_out = true,
                Verdict::NotDecided { reason } => match &mut missing {
                    None => missing = Some(reason),
                    Some(first) => join(first, reason),
                },
                v => decided.push((v, &one.seats)),
            }
        }
        let met = |v: &Verdict| matches!(v, Verdict::Met);
        let unmet = decided.iter().find(|(v, _)| !met(v));
        if let Some(reason) = missing {
            return Verdict::NotDecided { reason };
        }
        if let Some((_, bad)) = unmet {
            let differ = |good: &[Seat]| -> Vec<Seat> {
                let pairs = bad.iter().zip(good);
                pairs
                    .filter(|(b, g)| b != g)
                    .map(|(b, _)| b.clone())
                    .collect()
            };
            let good = decided.iter().filter(|(v, _)| met(v));
            // The placement that is met and the most like it: what differs is what matters.
            if let Some(seats) = good.map(|(_, g)| differ(g)).min_by_key(|seats| seats.len()) {
                return Verdict::NotDecided {
                    reason: NotDecided::PlacementsDisagree(Disagreement {
                        seats,
                        unmet: true,
                        cut: Vec::new(),
                    }),
                };
            }
        }
        if left_out {
            return Verdict::NotDecided {
                reason: NotDecided::ZoneNotDeclared(self.nowhere.clone()),
            };
        }
        let (v, _) = decided.into_iter().next().expect("a placement");
        v
    }
}

/// Adds the events of `more` to those of `why`, when both lack the same figure.
fn join(why: &mut NotDecided, more: NotDecided) {
    fn add<X: PartialEq>(to: &mut Vec<X>, more: Vec<X>) {
        for x in more {
            if !to.contains(&x) {
                to.push(x);
            }
        }
    }
    match (why, more) {
        (NotDecided::NoFigure(a), NotDecided::NoFigure(b))
        | (NotDecided::RateMissing(a), NotDecided::RateMissing(b)) => add(a, b),
        (NotDecided::FailoverRateMissing(a), NotDecided::FailoverRateMissing(b)) => add(a, b),
        _ => {}
    }
}

/// The components with `oneOf` that some of `nodes` reaches, by name.
fn open_of(model: &Model, nodes: &[Node]) -> Vec<ComponentId> {
    let mut open: Vec<ComponentId> = nodes.iter().flat_map(|&n| open_below(model, n)).collect();
    open.sort_by_key(|c| &model.component(*c).name);
    open.dedup();
    open
}

/// Those of `open` that may be in a zone that the model does not declare.
fn nowhere(model: &Model, open: &[ComponentId]) -> Vec<ComponentId> {
    let may = |c: &ComponentId| {
        let one_of = model.component(*c).one_of.as_ref();
        one_of.is_some_and(|o| o.spots.iter().any(|s| matches!(s, Spot::Unnamed(_))))
    };
    open.iter().copied().filter(may).collect()
}

/// The world, and the placements that differ in where a component of `open` is.
fn placements_of(
    a: &Analysis,
    open: &[ComponentId],
) -> Result<(World, Vec<Assignment>), NotDecided> {
    let groups: Vec<Group> = groups(a.model)
        .into_iter()
        .filter(|g| g.parts.iter().any(|c| open.contains(c)))
        .collect();
    let mut world = World::new(a.model, 0);
    let too_many = || NotDecided::TooManyPlacements(open.to_vec());
    // A contract holds or not by which parts share a zone. A figure without one is left out for a part
    // in a zone that is not declared, whichever it is, and no cut set names such a zone.
    let unnamed = match a.basis {
        Basis::Estimate => Unnamed::Own(0),
        Basis::Sla => Unnamed::Shared,
    };
    let mut all = world.every(&groups, unnamed).ok_or_else(too_many)?;
    let seen_at = |at: &Assignment| -> Assignment {
        let seen = at.iter().filter(|(c, _)| open.contains(c));
        seen.copied().collect()
    };
    let mut seen = HashSet::new();
    all.retain(|at| seen.insert(seen_at(at)));
    Ok((world, all))
}

/// `f` of the analysis of every placement of what `nodes` reach.
pub(crate) fn over<T>(
    a: &Analysis,
    nodes: &[Node],
    f: impl Fn(&Analysis) -> T,
) -> Result<Placed<T>, NotDecided> {
    let open = open_of(a.model, nodes);
    if open.is_empty() {
        return Ok(Placed::settled(f(a)));
    }
    let (mut world, all) = placements_of(a, &open)?;
    let mut each = Vec::new();
    for at in &all {
        a.stop().check()?;
        world.put(at);
        let of = f(&here(a, &world));
        let held: Assignment = at
            .iter()
            .filter(|(c, _)| open.contains(c))
            .copied()
            .collect();
        each.push(Seated {
            seats: seats(&world, a.model.domains.len(), &held),
            of,
        });
    }
    Ok(Placed {
        each,
        nowhere: nowhere(a.model, &open),
        open,
        declared: a.model.domains.len(),
    })
}

/// [`World::seats`], with the zones that the model does not declare told apart from each other.
fn seats(world: &World, declared: usize, at: &Assignment) -> Vec<Seat> {
    let mut others: Vec<DomainId> = Vec::new();
    let mut seats = world.seats(at);
    for (seat, &(_, d)) in seats.iter_mut().zip(at) {
        if d.index() < declared {
            continue;
        }
        let i = others.iter().position(|&x| x == d).unwrap_or_else(|| {
            others.push(d);
            others.len() - 1
        });
        if i > 0 {
            seat.place = format!("{} ({})", seat.place, i + 1);
        }
    }
    seats
}

/// The analysis of `world` as it is now, with the basis and the bounds of `a`.
fn here<'w>(a: &Analysis, world: &'w World) -> Analysis<'w> {
    let checked = Checked {
        model: &world.model,
        warnings: Vec::new(),
    };
    Analysis::new(&checked, a.basis, a.bounds).stopping(a.stop().clone())
}

/// The figures of service `s`.
pub(crate) fn avail(a: &Analysis, s: ServiceId) -> Placed<AvailReport> {
    over(a, &[Node::Service(s)], |a| a.settled_avail(s))
        .unwrap_or_else(|why| Placed::settled(a.undecided_avail(s, &why)))
}

/// What an event is worth to a service, over the placements.
#[derive(Debug)]
pub struct Worth {
    pub event: Basic,
    /// The Birnbaum importance and the gain.
    pub importance: Result<(Range, Range), NotDecided>,
    pub switchover_share: Result<Range, NotDecided>,
}

/// The importance of every event to a service: a row for each event that matters in some
/// placement, by the highest importance it has in one. Where it does not matter it is worth 0.
#[derive(Debug)]
pub struct Worths {
    pub rows: Result<Vec<Worth>, NotDecided>,
    pub open: Vec<ComponentId>,
    /// The components that some placement without a figure has in a zone that the model does not
    /// declare.
    pub left_out: Vec<ComponentId>,
}

pub(crate) fn importance(a: &Analysis, s: ServiceId) -> Worths {
    let undecided = |why, open| Worths {
        rows: Err(why),
        open,
        left_out: Vec::new(),
    };
    let placed = match over(a, &[Node::Service(s)], |a| a.settled_importance(s)) {
        Ok(placed) => placed,
        Err(why) => return undecided(why, Vec::new()),
    };
    let left_out = placed.leaves_out(|r| r.availability.clone()).to_vec();
    if let Err(why) = placed.range(|r| r.availability.clone()) {
        return undecided(why, placed.open);
    }
    let by_event: Vec<HashMap<Basic, &ImportanceRow>> = placed
        .each
        .iter()
        .filter(|one| one.of.availability.is_ok())
        .map(|one| one.of.rows.iter().map(|r| (r.event, r)).collect())
        .collect();
    let events: BTreeSet<Basic> = by_event
        .iter()
        .flat_map(|rows| rows.keys().copied())
        .filter(|&b| placed.declares(b))
        .collect();
    let nothing = Importance {
        up: Ratio::zero(),
        down: Ratio::zero(),
        birnbaum: Ratio::zero(),
        gain: Ratio::zero(),
    };
    let mut rows: Vec<Worth> = events
        .into_iter()
        .map(|event| {
            let of = || by_event.iter().map(|rows| rows.get(&event));
            let importances: Result<Vec<Importance>, NotDecided> = of()
                .map(|r| r.map_or(Ok(nothing.clone()), |r| r.importance.clone()))
                .collect();
            let shares: Result<Vec<Ratio>, NotDecided> = of()
                .map(|r| r.map_or(Ok(Ratio::zero()), |r| r.switchover_share.clone()))
                .collect();
            let range = |values: Vec<Ratio>| Range::of(values).expect("a placement");
            Worth {
                event,
                importance: importances.map(|all| {
                    (
                        range(all.iter().map(|i| i.birnbaum.clone()).collect()),
                        range(all.iter().map(|i| i.gain.clone()).collect()),
                    )
                }),
                switchover_share: shares.map(range),
            }
        })
        .collect();
    let highest = |w: &Worth| w.importance.as_ref().ok().map(|(b, _)| b.high.clone());
    rows.sort_by_cached_key(|w| {
        let name = a.model.basic_name(w.event).to_string();
        (std::cmp::Reverse(highest(w)), name)
    });
    Worths {
        rows: Ok(rows),
        open: placed.open,
        left_out,
    }
}

/// A set of events that stops a service or a flow, or some of its users.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cut {
    pub events: Vec<Basic>,
    /// With a shards role, the share of the users it stops.
    pub users: Option<Range>,
}

/// The minimal cut sets, by size and then by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cuts {
    /// The minimal sets that stop it in every placement.
    pub sure: Vec<Cut>,
    /// The minimal sets that stop it in some placement, without those that do in every one.
    pub possible: Vec<Cut>,
    pub open: Vec<ComponentId>,
    /// Those of `open` that may be in a zone that the model does not declare, which no set names.
    pub nowhere: Vec<ComponentId>,
}

pub(crate) fn cuts(a: &Analysis, node: Node) -> Result<Cuts, NotDecided> {
    let max = a.bounds.max_cut;
    let open = open_of(a.model, &[node]);
    if open.is_empty() {
        let sure = a.settled_cuts(node)?.into_iter().map(|events| Cut {
            users: a
                .users_down(node, &events)
                .and_then(|share| Range::of([share])),
            events,
        });
        return Ok(Cuts {
            sure: sure.collect(),
            possible: Vec::new(),
            open,
            nowhere: Vec::new(),
        });
    }
    let (mut world, all) = placements_of(a, &open)?;
    let mut circuits = Circuits::new(a.basis);
    let mut roots = BTreeSet::new();
    for at in &all {
        a.stop().check()?;
        world.put(at);
        roots.insert(circuits.add(&world.model, node));
    }
    let circuit = circuits.finish();
    let mut bdd = a.bdd();
    let (mut every, mut some) = (crate::bdd::FALSE, crate::bdd::TRUE);
    let mut events = BTreeSet::new();
    for &root in &roots {
        a.stop().check()?;
        let up = bdd.from_gate(&circuit, Mode::Core, root)?;
        // Down in every placement: up in none. Down in some: not up in all.
        every = bdd.or(every, up)?;
        some = bdd.and(some, up)?;
        if bdd.crowded() {
            let kept = bdd.keep(&[every, some]);
            (every, some) = (kept[0], kept[1]);
        }
        events.extend(circuit.support(root, Mode::Core));
    }
    let declared = a.model.domains.len();
    let events: Vec<EventId> = events
        .into_iter()
        .filter(|&e| !matches!(circuit.event_node(e), Basic::Domain(d) if d.index() >= declared))
        .collect();
    let names = a.sorted_by_name(&circuit, &events);
    let sure = a.minimal_sets(&bdd, &circuit, every, &names, max)?;
    let mut possible = a.minimal_sets(&bdd, &circuit, some, &names, max)?;
    possible.retain(|cut| !sure.contains(cut));
    let mut shares: Vec<Vec<Ratio>> = vec![Vec::new(); sure.len() + possible.len()];
    if a.reaches_shards(node) {
        for at in &all {
            a.stop().check()?;
            world.put(at);
            let here = here(a, &world);
            for (cut, shares) in sure.iter().chain(&possible).zip(&mut shares) {
                shares.extend(here.users_down(node, cut));
            }
        }
    }
    let mut shares = shares.into_iter().map(Range::of);
    let mut with_share = |cuts: Vec<Vec<Basic>>| -> Vec<Cut> {
        cuts.into_iter()
            .map(|events| Cut {
                events,
                users: shares.next().expect("one for each cut"),
            })
            .collect()
    };
    Ok(Cuts {
        sure: with_share(sure),
        possible: with_share(possible),
        nowhere: nowhere(a.model, &open),
        open,
    })
}

/// How a service ends up when an event fails, in the placement where it does worst and in the one
/// where it does best.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fall {
    pub worst: Level,
    pub best: Level,
    /// With a shards role, the share of the users that it stops.
    pub users: Option<Range>,
}

/// The roles that a contract folds into one event in some placement, among those that a service with
/// an open place needs. Empty under `--basis estimate`, and where there are too many placements.
pub(crate) fn folded_somewhere(a: &Analysis) -> BTreeSet<RoleId> {
    let mut out = BTreeSet::new();
    if a.basis != Basis::Sla {
        return out;
    }
    for s in a.model.service_ids() {
        if open_below(a.model, Node::Service(s)).is_empty() {
            continue;
        }
        let folded = |a: &Analysis| -> Vec<RoleId> {
            let folds = |r: &RoleId| covered_by_contract(a.model, Node::Role(*r)).is_some();
            a.model.role_ids().filter(folds).collect()
        };
        if let Ok(placed) = over(a, &[Node::Service(s)], folded) {
            out.extend(placed.each.into_iter().flat_map(|one| one.of));
        }
    }
    out
}

/// How each `(service, event)` ends up over the placements.
pub(crate) fn falls(
    a: &Analysis,
    of: &[(ServiceId, Basic)],
) -> HashMap<(ServiceId, Basic), Result<Fall, NotDecided>> {
    match a.basis {
        _ if of.is_empty() => HashMap::new(),
        Basis::Estimate => asked_falls(a, of),
        Basis::Sla => read_falls(a, of),
    }
}

/// [`falls`] read in each placement, since a contract holds or not by where the members are.
fn read_falls(
    a: &Analysis,
    of: &[(ServiceId, Basic)],
) -> HashMap<(ServiceId, Basic), Result<Fall, NotDecided>> {
    let mut out = HashMap::new();
    for of in of.chunk_by(|(s, _), (t, _)| s == t) {
        let (s, _) = of[0];
        let each = over(
            a,
            &[Node::Service(s)],
            |a| -> Vec<Result<Fall, NotDecided>> {
                let hidden = a.absorbed(Node::Service(s), Mode::Full);
                of.iter()
                    .map(|&(s, event)| a.settled_fall(s, event, &hidden))
                    .collect()
            },
        );
        for (i, &key) in of.iter().enumerate() {
            let fall = each.as_ref().map_err(Clone::clone).and_then(|placed| {
                let all = placed.values(|falls| falls[i].clone())?;
                Ok(Fall {
                    worst: all.iter().map(|f| f.worst).min().expect("a placement"),
                    best: all.iter().map(|f| f.best).max().expect("a placement"),
                    users: Range::of(
                        all.into_iter()
                            .filter_map(|f| f.users)
                            .flat_map(|users| [users.low, users.high]),
                    ),
                })
            });
            out.insert(key, fall);
        }
    }
    out
}

/// [`falls`] asked as `survives` and `survives(...).fullyUp()`, which try few placements.
fn asked_falls(
    a: &Analysis,
    of: &[(ServiceId, Basic)],
) -> HashMap<(ServiceId, Basic), Result<Fall, NotDecided>> {
    let mut asked = bare(a.model);
    asked.assertions.clear();
    for &(s, event) in of {
        let scenario = ScenarioId(asked.scenarios.len() as u32);
        let span = a.model.service(s).span;
        asked.scenarios.push(Scenario {
            name: String::new(),
            label: String::new(),
            span,
            fails: vec![event],
            destroys: Vec::new(),
            corrupts: Vec::new(),
            max_detection: None,
            at: Vec::new(),
            eventless: Vec::new(),
        });
        asked
            .assertions
            .extend([false, true].map(|fully_up| Assertion::Survives {
                subject: Subject::Service(s),
                scenario,
                fully_up,
                span,
            }));
    }
    let checked = Checked {
        model: &asked,
        warnings: Vec::new(),
    };
    let asking = Analysis::new(&checked, a.basis, a.bounds).stopping(a.stop().clone());
    // Met, unmet, or `None` where the placements disagree.
    let answer = |index| match asking.assertion(index).verdict {
        Verdict::Met => Ok(Some(true)),
        Verdict::Unmet { .. } => Ok(Some(false)),
        Verdict::NotDecided {
            reason: NotDecided::PlacementsDisagree(d),
        } if d.unmet => Ok(None),
        Verdict::NotDecided { reason } => Err(reason),
    };
    let fall = |i: usize, s: ServiceId, event: Basic| -> Result<Fall, NotDecided> {
        let serves = answer(2 * i)?;
        let fully = answer(2 * i + 1)?;
        let users = match a.reaches_shards(Node::Service(s)) {
            true => {
                let down = |a: &Analysis| a.users_down(Node::Service(s), &[event]);
                let each = over(a, &[Node::Service(s)], down)?.each;
                Range::of(each.into_iter().filter_map(|one| one.of))
            }
            false => None,
        };
        Ok(Fall {
            worst: match (serves, fully) {
                (Some(true), Some(true)) => Level::Up,
                (Some(true), _) => Level::Degraded,
                _ => Level::Down,
            },
            best: match (serves, fully) {
                (Some(false), _) => Level::Down,
                (_, Some(false)) => Level::Degraded,
                _ => Level::Up,
            },
            users,
        })
    };
    of.iter()
        .enumerate()
        .map(|(i, &(s, event))| ((s, event), fall(i, s, event)))
        .collect()
}

/// The range of the sum of `f` over services, each placement taken for all of them at once. `alone` is
/// the range of each service by itself. Services that share no group of open components do not
/// depend on each other, so their ranges add up.
pub(crate) fn sum_over(
    a: &Analysis,
    alone: &[(ServiceId, Range)],
    f: impl Fn(&Analysis, ServiceId) -> Result<Ratio, NotDecided>,
) -> Result<Range, NotDecided> {
    let groups = groups(a.model);
    let mut clusters: Vec<(Vec<ServiceId>, BTreeSet<usize>, Range)> = Vec::new();
    for (s, range) in alone {
        let open = open_below(a.model, Node::Service(*s));
        let held = |&i: &usize| groups[i].parts.iter().any(|c| open.contains(c));
        let mut joined = (
            vec![*s],
            (0..groups.len()).filter(held).collect::<BTreeSet<_>>(),
            range.clone(),
        );
        clusters.retain_mut(|(services, groups, _)| {
            let apart = groups.is_disjoint(&joined.1);
            if !apart {
                joined.0.append(services);
                joined.1.append(groups);
            }
            apart
        });
        clusters.push(joined);
    }
    let mut total = Range {
        low: Ratio::zero(),
        high: Ratio::zero(),
    };
    for (services, _, alone) in clusters {
        let range = match services.len() {
            1 => alone,
            _ => {
                let nodes: Vec<Node> = services.iter().map(|&s| Node::Service(s)).collect();
                over(a, &nodes, |a| services.iter().map(|&s| f(a, s)).sum())?
                    .range(|sum: &Result<Ratio, NotDecided>| sum.clone())?
            }
        };
        total = total.plus(&range);
    }
    Ok(total)
}
