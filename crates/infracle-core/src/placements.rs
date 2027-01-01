//! Checks on a model that does not say where every component is: `in: oneOf(A, B)` and `apart`
//! (docs/unknown-placement.md).
//!
//! A **placement** is one place for every such component that satisfies every `apart`. A check is
//! met when it is met in each placement, unmet when it is unmet in each, and else not decided.
//! Each placement is a model of its own, a [`World`], that every rule reads as it reads any other.
//!
//! Three things keep the number of placements down, and none changes a verdict:
//!
//! - A scenario tells two places apart only by which of its domains they are in.
//! - A group of components that the rest of the model sees through one role alone is read at its
//!   worst and its best, since each check on one failure set is monotone in how that role does
//!   ([`Judge::extremes`]).
//! - `tolerates(...).over(L)` is asked failure set by failure set.

mod figures;

pub(crate) use figures::{avail, cuts, falls, folded_somewhere, importance, over, sum_over};
pub use figures::{Cut, Cuts, Fall, Placed, Range, Seated, Worth, Worths};

use crate::analysis::{
    meets_rpo, meets_rto, Analysis, AssertionReport, Counterexample, Level, NotDecided, Precision,
    Verdict,
};
use crate::check::{edges, Checked};
use crate::circuit::{Basis, Circuit};
use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::loss::{role_outcome, stopped_events};
use crate::model::{Assertion, Domain, Figures, Hold, Model, Node, Spot};
use crate::recovery::{node_bounds, recover_node, Time};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The most placements one check tries. Past it the check is not decided.
pub const MAX_PLACEMENTS: usize = 4096;

/// The most assignments of one group that are listed to find the ones a scenario tells apart.
const MAX_LISTED: usize = 1 << 16;

/// Where a component is taken to be, for a message: `OrdersPrimary in ZoneB`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    pub component: ComponentId,
    /// The name of a domain, or what stands for a zone that the model does not declare.
    pub place: String,
}

/// What a check that placements disagree on rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disagreement {
    /// Where the components it depends on are in `example`.
    pub seats: Vec<Seat>,
    /// Whether the check is unmet there; if not, it is not decided there either.
    pub unmet: bool,
    /// For `tolerates`, what fails there.
    pub cut: Vec<String>,
}

/// Which of the placements a report shows, when they agree on the verdict and not on the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extreme {
    Worst,
    Best,
    /// The figures agree, and what sets them does not.
    One,
}

/// A place for each of some components.
type Assignment = Vec<(ComponentId, DomainId)>;

/// The nodes that `from` reaches: what decides whether it is up, when it is back and what it loses.
fn reach(model: &Model, from: Node) -> HashSet<Node> {
    let mut seen = HashSet::new();
    let mut todo = vec![from];
    while let Some(n) = todo.pop() {
        if !seen.insert(n) {
            continue;
        }
        todo.extend(edges(model, n));
        if let Node::Role(r) = n {
            todo.extend(model.role(r).backups.iter().map(|&b| Node::Component(b)));
        }
    }
    seen
}

fn is_open(model: &Model, c: ComponentId) -> bool {
    model.component(c).one_of.is_some()
}

/// The components with `oneOf` that `from` reaches, by name.
pub fn open_below(model: &Model, from: Node) -> Vec<ComponentId> {
    if model.components.iter().all(|c| c.one_of.is_none()) {
        return Vec::new();
    }
    let mut out: Vec<ComponentId> = reach(model, from)
        .into_iter()
        .filter_map(|n| match n {
            Node::Component(c) if is_open(model, c) => Some(c),
            _ => None,
        })
        .collect();
    out.sort_by(|a, b| model.component(*a).name.cmp(&model.component(*b).name));
    out
}

/// The domains of `c` that it is in wherever it is: the ones every place of its `oneOf` is within.
pub fn sure_domains(model: &Model, c: ComponentId) -> Vec<DomainId> {
    let comp = model.component(c);
    let Some(one_of) = &comp.one_of else {
        return comp.placed.clone();
    };
    let mut common: Option<BTreeSet<DomainId>> = None;
    for spot in &one_of.spots {
        let (Spot::In(d) | Spot::Unnamed(d)) = spot;
        let within = model.domain_and_above(*d);
        common = Some(match common {
            None => within,
            Some(c) => c.intersection(&within).copied().collect(),
        });
    }
    common.unwrap_or_default().into_iter().collect()
}

/// Whether the failure of `fails` stops `c` in some place of its `oneOf` and not in another.
pub(crate) fn tells_apart(model: &Model, c: ComponentId, fails: &[Basic]) -> bool {
    let Some(one_of) = &model.component(c).one_of else {
        return false;
    };
    let hit = |spot: &Spot| {
        let (Spot::In(d) | Spot::Unnamed(d)) = spot;
        model
            .domain_and_above(*d)
            .into_iter()
            .any(|d| fails.contains(&Basic::Domain(d)))
    };
    let hits = one_of.spots.iter().filter(|s| hit(s)).count();
    hits > 0 && hits < one_of.spots.len()
}

/// Components whose places depend on each other, through the roles that keep them apart.
#[derive(Clone, Debug)]
struct Group {
    parts: Vec<ComponentId>,
    rules: Vec<RoleId>,
}

/// The groups of the components with `oneOf`. One that no role keeps apart is a group of its own.
fn groups(model: &Model) -> Vec<Group> {
    let mut out: Vec<Group> = (0..model.components.len() as u32)
        .map(ComponentId)
        .filter(|&c| is_open(model, c))
        .map(|c| Group {
            parts: vec![c],
            rules: Vec::new(),
        })
        .collect();
    for (r, role) in model.role_ids().zip(&model.roles) {
        let spreads = role.replicas.as_ref().is_some_and(|x| x.spread.is_some());
        if role.apart.is_none() && !spreads {
            continue;
        }
        let (held, mut rest): (Vec<Group>, Vec<Group>) = out
            .into_iter()
            .partition(|g| g.parts.iter().any(|c| role.members.contains(c)));
        let joined = held.into_iter().reduce(|mut a, b| {
            a.parts.extend(b.parts);
            a.rules.extend(b.rules);
            a
        });
        if let Some(mut g) = joined {
            g.rules.push(r);
            rest.push(g);
        }
        out = rest;
    }
    for g in &mut out {
        g.parts.sort();
    }
    out.sort_by_key(|g| g.parts[0]);
    out
}

/// Whether role `r` keeps its members as it says: with `apart` no one domain of the level holds
/// them all, and with `spreadOver` they are in enough domains to hold the copies. A member in no
/// domain of the level may be in any.
fn keeps(model: &Model, r: RoleId) -> bool {
    let role = model.role(r);
    if let Some(level) = &role.apart {
        let mut shared: Option<BTreeSet<DomainId>> = None;
        for &c in &role.members {
            let at = model.domains_at(c, level);
            shared = Some(match shared {
                None => at,
                Some(s) => s.intersection(&at).copied().collect(),
            });
        }
        if shared.is_some_and(|s| !s.is_empty()) {
            return false;
        }
    }
    match &role.replicas {
        Some(x) if x.spread.is_some() => model.quorum(r).units.len() >= x.count as usize,
        _ => true,
    }
}

/// How the zones that the model does not declare are told apart.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unnamed {
    /// Each component has one of its own, or is in one of the `n` that may fail. Enough to ask about
    /// one failure set: two such zones that stay up are alike.
    Own(usize),
    /// Every way in which some of them may be the same.
    Shared,
}

/// What the checks on failures read of a model, and nothing else.
fn bare(of: &Model) -> Model {
    Model {
        domains: of.domains.clone(),
        components: of.components.clone(),
        roles: of.roles.clone(),
        services: of.services.clone(),
        scenarios: of.scenarios.clone(),
        networks: of.networks.clone(),
        links: of.links.clone(),
        flows: of.flows.clone(),
        assertions: of.assertions.clone(),
        ..Model::default()
    }
}

/// A model in which each component is in one place, with zones that stand for the ones the model
/// does not declare. It holds what the checks on failures read and nothing else.
struct World {
    model: Model,
    /// The places of each component with `oneOf` in the model this stands for.
    spots: BTreeMap<ComponentId, Vec<Spot>>,
    /// The stand-ins by region: first the ones that may fail, then one for each component.
    pool: BTreeMap<DomainId, Vec<DomainId>>,
    failing: usize,
}

impl World {
    fn new(of: &Model, failing: usize) -> World {
        let mut model = bare(of);
        let mut spots = BTreeMap::new();
        for (i, c) in model.components.iter_mut().enumerate() {
            if let Some(one_of) = c.one_of.take() {
                spots.insert(ComponentId(i as u32), one_of.spots);
            }
        }
        let regions: BTreeSet<DomainId> = spots
            .values()
            .flatten()
            .filter_map(|s| match s {
                Spot::Unnamed(r) => Some(*r),
                Spot::In(_) => None,
            })
            .collect();
        let mut pool = BTreeMap::new();
        for r in regions {
            let region = model.domain(r).clone();
            let mut ids = Vec::new();
            for _ in 0..failing + spots.len() {
                ids.push(DomainId(model.domains.len() as u32));
                model.domains.push(Domain {
                    name: format!("another zone of {}", region.name),
                    level: Some("zone".to_string()),
                    figures: Figures::default(),
                    parents: vec![r],
                    ..region.clone()
                });
            }
            pool.insert(r, ids);
        }
        let mut world = World {
            model,
            spots,
            pool,
            failing,
        };
        // Any place will do for a component that no check asks about.
        let all: Vec<ComponentId> = world.spots.keys().copied().collect();
        for c in all {
            let first = world.places(c, Unnamed::Own(0), &BTreeMap::new())[0];
            world.put(&[(c, first)]);
        }
        world
    }

    fn put(&mut self, at: &[(ComponentId, DomainId)]) {
        for &(c, d) in at {
            self.model.components[c.index()].placed = vec![d];
        }
    }

    /// The places `c` may be in. `used` counts, for [`Unnamed::Shared`], the stand-ins of each
    /// region that the components before it are in.
    fn places(
        &self,
        c: ComponentId,
        unnamed: Unnamed,
        used: &BTreeMap<DomainId, usize>,
    ) -> Vec<DomainId> {
        let mut out = Vec::new();
        for spot in &self.spots[&c] {
            match spot {
                Spot::In(d) => out.push(*d),
                Spot::Unnamed(r) => {
                    let pool = &self.pool[r];
                    match unnamed {
                        Unnamed::Own(failing) => {
                            out.extend(&pool[..failing]);
                            let own = self.spots.keys().position(|x| *x == c);
                            out.push(pool[self.failing + own.expect("it is open")]);
                        }
                        Unnamed::Shared => {
                            let used = used.get(r).copied().unwrap_or(0);
                            out.extend(&pool[..(used + 1).min(pool.len())]);
                        }
                    }
                }
            }
        }
        out
    }

    /// Calls `each` with every assignment of `parts` that `rules` allow, until it says to stop.
    /// `alike` gives the part of a place that matters for a component that no rule reads: one
    /// place of each kind is enough. `Err` after `limit` assignments, allowed or not.
    fn assignments(
        &mut self,
        group: &Group,
        unnamed: Unnamed,
        limit: usize,
        alike: &dyn Fn(&Model, ComponentId, DomainId) -> Option<Key>,
        each: &mut dyn FnMut(&mut World, &Assignment) -> bool,
    ) -> Result<(), ()> {
        let ruled: HashSet<ComponentId> = group
            .rules
            .iter()
            .flat_map(|&r| self.model.role(r).members.clone())
            .collect();
        let mut left = limit;
        self.extend(
            group,
            unnamed,
            &ruled,
            alike,
            &mut left,
            &mut Vec::new(),
            each,
        )
        .map(|_| ())
    }

    /// Every placement of `groups`, or `None` past the limit. They are listed first, since the world is
    /// read as a whole for each.
    fn every(&mut self, groups: &[Group], unnamed: Unnamed) -> Option<Vec<Assignment>> {
        let group = Group {
            parts: groups.iter().flat_map(|g| g.parts.clone()).collect(),
            rules: groups.iter().flat_map(|g| g.rules.clone()).collect(),
        };
        let mut all = Vec::new();
        let listed = self.assignments(
            &group,
            unnamed,
            MAX_LISTED,
            &|_, _, _| None,
            &mut |_, at| {
                all.push(at.clone());
                all.len() <= MAX_PLACEMENTS
            },
        );
        (listed.is_ok() && all.len() <= MAX_PLACEMENTS).then_some(all)
    }

    /// One more component of [`World::assignments`]. `Ok(false)`: `each` said to stop.
    #[allow(clippy::too_many_arguments)]
    fn extend(
        &mut self,
        group: &Group,
        unnamed: Unnamed,
        ruled: &HashSet<ComponentId>,
        alike: &dyn Fn(&Model, ComponentId, DomainId) -> Option<Key>,
        left: &mut usize,
        at: &mut Assignment,
        each: &mut dyn FnMut(&mut World, &Assignment) -> bool,
    ) -> Result<bool, ()> {
        // A rule is read as soon as the last of its parts has a place, and no placement beyond one
        // that it refuses is listed.
        if let Some(&last) = at.last() {
            let open = &group.parts[at.len()..];
            let settled = |r: &RoleId| {
                let members = &self.model.role(*r).members;
                members.contains(&last.0) && !open.iter().any(|c| members.contains(c))
            };
            let rules: Vec<RoleId> = group.rules.iter().copied().filter(settled).collect();
            if !rules.is_empty() {
                self.put(at);
                if !rules.into_iter().all(|r| keeps(&self.model, r)) {
                    *left = left.checked_sub(1).ok_or(())?;
                    return Ok(true);
                }
            }
        }
        let Some(&c) = group.parts.get(at.len()) else {
            *left = left.checked_sub(1).ok_or(())?;
            self.put(at);
            return Ok(each(self, at));
        };
        let mut used: BTreeMap<DomainId, usize> = BTreeMap::new();
        for (r, pool) in &self.pool {
            let taken = at
                .iter()
                .filter_map(|(_, d)| pool.iter().position(|p| p == d));
            used.insert(*r, taken.max().map_or(0, |i| i + 1));
        }
        let mut seen = HashSet::new();
        for d in self.places(c, unnamed, &used) {
            if !ruled.contains(&c) {
                if let Some(key) = alike(&self.model, c, d) {
                    if !seen.insert(key) {
                        continue;
                    }
                }
            }
            at.push((c, d));
            let more = self.extend(group, unnamed, ruled, alike, left, at, each)?;
            at.pop();
            if !more {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn seats(&self, at: &Assignment) -> Vec<Seat> {
        at.iter()
            .map(|&(component, d)| Seat {
                component,
                place: self.model.domain(d).name.clone(),
            })
            .collect()
    }
}

/// What a failure set tells of a place: which of its domains the place is in, and the place itself
/// for a member of a role with `spreadOver`, which counts the domains of its members.
type Key = (Vec<DomainId>, Option<DomainId>);

fn key(model: &Model, named: &BTreeSet<DomainId>, c: ComponentId, d: DomainId) -> Key {
    let counted = model.roles.iter().any(|role| {
        role.replicas.as_ref().is_some_and(|x| x.spread.is_some()) && role.members.contains(&c)
    });
    let hit = model
        .domain_and_above(d)
        .into_iter()
        .filter(|d| named.contains(d))
        .collect();
    (hit, counted.then_some(d))
}

/// The roles whose `apart` no placement satisfies, or that name a level that no domain has.
pub(crate) fn apart_broken(model: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for role in &model.roles {
        let Some(level) = &role.apart else { continue };
        let declared = model
            .domains
            .iter()
            .any(|d| d.level.as_ref() == Some(level));
        let unnamed = level == "zone"
            && model
                .components
                .iter()
                .filter_map(|c| c.one_of.as_ref())
                .any(|o| o.spots.iter().any(|s| matches!(s, Spot::Unnamed(_))));
        if !declared && !unnamed {
            out.push(Diagnostic::new(
                Code::ApartBroken,
                role.span,
                format!(
                    "role `{}` keeps its members apart by \"{level}\", but no domain has that level",
                    role.name
                ),
            ));
        }
    }
    let all = groups(model);
    let broken = |r: RoleId, why: &str| {
        let role = model.role(r);
        match &role.apart {
            Some(level) => Diagnostic::new(
                Code::ApartBroken,
                role.span,
                format!("role `{}` has `apart: \"{level}\"`, but {why}", role.name),
            ),
            None => Diagnostic::new(
                Code::RoleUnderfilled,
                role.span,
                format!(
                    "role `{}` spreads its replicas over more domains than its members can be in",
                    role.name
                ),
            ),
        }
    };
    for (r, role) in model.role_ids().zip(&model.roles) {
        let settled = !role.members.iter().any(|&c| is_open(model, c));
        // `check` reports a role with `spreadOver` and no `oneOf` by itself.
        if settled && role.apart.is_some() && !role.members.is_empty() && !keeps(model, r) {
            out.push(broken(r, "one domain of that level holds all its members"));
        }
    }
    let mut world = World::new(model, 0);
    for g in all.iter().filter(|g| !g.rules.is_empty()) {
        let possible = |world: &mut World, rules: &[RoleId]| {
            let group = Group {
                parts: g.parts.clone(),
                rules: rules.to_vec(),
            };
            let mut found = false;
            let listed = world.assignments(
                &group,
                Unnamed::Own(0),
                MAX_LISTED,
                &|_, _, _| None,
                &mut |_, _| {
                    found = true;
                    false
                },
            );
            // Too many to list: each check over them says so.
            found || listed.is_err()
        };
        let alone: Vec<RoleId> = g
            .rules
            .iter()
            .copied()
            .filter(|&r| !possible(&mut world, &[r]))
            .collect();
        if !alone.is_empty() {
            out.extend(alone.into_iter().map(|r| {
                broken(
                    r,
                    "wherever its members are, one domain of that level holds them all",
                )
            }));
        } else if !possible(&mut world, &g.rules) {
            let names: Vec<String> = g
                .rules
                .iter()
                .map(|&r| format!("`{}`", model.role(r).name))
                .collect();
            out.push(broken(
                g.rules[0],
                &format!(
                    "no placement of the members keeps {} apart at once",
                    names.join(" and ")
                ),
            ));
        }
    }
    out
}

/// The verdict of check `index` over every placement, `None` when it reaches no component with
/// `oneOf`.
pub(crate) fn judge(a: &Analysis, index: usize) -> Option<AssertionReport> {
    let model = a.model;
    if model.components.iter().all(|c| c.one_of.is_none()) {
        return None;
    }
    let subject = match &model.assertions[index] {
        Assertion::Survives { subject, .. } | Assertion::Tolerates { subject, .. } => {
            subject.node()
        }
        Assertion::MeetsRto { service, .. } | Assertion::MeetsRpo { service, .. } => {
            Node::Service(*service)
        }
    };
    let reached = reach(model, subject);
    let groups: Vec<Group> = groups(model)
        .into_iter()
        .filter(|g| {
            g.parts
                .iter()
                .any(|&c| reached.contains(&Node::Component(c)))
        })
        .collect();
    if groups.is_empty() {
        return None;
    }
    let parts: usize = groups.iter().map(|g| g.parts.len()).sum();
    let failing = match &model.assertions[index] {
        Assertion::Tolerates { n, .. } => parts.min(*n as usize),
        _ => 0,
    };
    let mut judge = Judge {
        a,
        index,
        subject,
        reached,
        groups,
        world: World::new(model, failing),
    };
    let report = match &model.assertions[index] {
        Assertion::Tolerates {
            n,
            over: Some(level),
            fully_up,
            ..
        } if a.basis == Basis::Estimate => judge.tolerates(*n as usize, level, *fully_up),
        Assertion::Tolerates { .. } => judge.every_placement(),
        // A contract holds or not by where the members are, so places are not alike by the
        // scenario alone.
        _ if a.basis == Basis::Sla => judge.every_placement(),
        _ => judge.on_one_failure_set(),
    };
    Some(report.unwrap_or_else(|reason| undecided(index, reason)))
}

fn undecided(index: usize, reason: NotDecided) -> AssertionReport {
    AssertionReport::only(index, Verdict::NotDecided { reason })
}

/// A verdict without what it says: the same kind in each placement is the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Met,
    Unmet,
    Undecided,
}

impl Kind {
    fn of(v: &Verdict) -> Kind {
        match v {
            Verdict::Met => Kind::Met,
            Verdict::Unmet { .. } => Kind::Unmet,
            Verdict::NotDecided { .. } => Kind::Undecided,
        }
    }
}

/// How a role does with its members in some places, for a comparison between them.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Does {
    Level(Level),
    /// When it is back with what has no bound never back, and at once.
    Back(Time, Time),
    /// What it loses, whether a `maxLag` is missing for that, and whether it stops.
    Loses(Option<crate::loss::Loss>, bool, bool),
}

/// The places of a group that are left to try.
struct Choice {
    /// The one index that stands for the worst and for the best, when one role shows it all.
    extremes: Option<(usize, usize)>,
    of: Vec<Assignment>,
}

struct Judge<'a, 'm> {
    a: &'a Analysis<'m>,
    index: usize,
    subject: Node,
    reached: HashSet<Node>,
    groups: Vec<Group>,
    world: World,
}

impl Judge<'_, '_> {
    /// The check in the present placement, without what only that placement says.
    fn report(&self) -> AssertionReport {
        let mut report = self.report_here();
        let model = self.a.model;
        // The path of a recovery goes through the zone a component is in, which is open.
        if let Some(r) = &mut report.recovery {
            let steps = &mut r.recovery.path.steps;
            let mut open = false;
            // The last step is what the time waits for, and no place on the way.
            let mut left = steps.len();
            steps.retain(|s| {
                left -= 1;
                let place = open && left > 0 && matches!(s.node, Node::Domain(_));
                open = place || matches!(s.node, Node::Component(c) if is_open(model, c));
                !place
            });
        }
        // A zone that the model does not declare has no name there: its region stands for it.
        if let Verdict::NotDecided {
            reason: NotDecided::VacuousUnderSla(hits),
        } = &mut report.verdict
        {
            for hit in hits.iter_mut() {
                if let Basic::Domain(d) = &mut hit.event {
                    if d.index() >= model.domains.len() {
                        *d = self.world.model.domain(*d).parents[0];
                    }
                }
            }
            hits.dedup();
        }
        report
    }

    fn report_here(&self) -> AssertionReport {
        let world = &self.world.model;
        match &world.assertions[self.index] {
            Assertion::MeetsRto { .. } => meets_rto(world, self.index),
            Assertion::MeetsRpo { .. } => meets_rpo(world, self.index),
            _ => {
                let checked = Checked {
                    model: world,
                    warnings: Vec::new(),
                };
                Analysis::new(&checked, self.a.basis, self.a.bounds)
                    .stopping(self.a.stop().clone())
                    .settled_assertion(self.index)
            }
        }
    }

    /// The level of `node` in the present placement once `fails` fail, for every user at once.
    fn level(&self, node: Node, fails: &[Basic]) -> Level {
        let circuit = Circuit::build_unchecked(&self.world.model, Basis::Estimate);
        circuit.level(circuit.root(node), &|e| {
            fails.contains(&circuit.event_node(e))
        })
    }

    /// The level of role `r`, which is all that a level above it reads, unless a grace
    /// (`soft(X, 1h)`) reads the role again when some of the events are over.
    fn does_level(&self, r: RoleId, fails: &[Basic]) -> Option<Does> {
        let m = &self.world.model;
        let grace = self.reached.iter().any(|n| {
            let deps = match n {
                Node::Service(s) => &m.service(*s).requires,
                Node::Role(r) => &m.role(*r).requires,
                Node::Component(c) => &m.component(*c).requires,
                _ => return false,
            };
            deps.iter().any(|d| matches!(d.hold, Hold::SoftFor(_)))
        });
        (!grace).then(|| Does::Level(self.level(Node::Role(r), fails)))
    }

    /// `survives`, `meetsRto` and `meetsRpo`.
    fn on_one_failure_set(&mut self) -> Result<AssertionReport, NotDecided> {
        let model = self.a.model;
        let (Assertion::Survives { scenario, .. }
        | Assertion::MeetsRto { scenario, .. }
        | Assertion::MeetsRpo { scenario, .. }) = &model.assertions[self.index]
        else {
            unreachable!("`tolerates` has no scenario")
        };
        let sc = model.scenario(*scenario);
        let named = domains_of(sc.fails.iter().chain(&sc.destroys));
        let assertion = model.assertions[self.index].clone();
        let does = |judge: &Judge, r: RoleId| {
            let world = &judge.world.model;
            match &assertion {
                Assertion::Survives { .. } => judge.does_level(r, &stopped_events(world, sc)),
                // An outage that starts later may be told by more than when a role is back.
                _ if sc.timed() => None,
                Assertion::MeetsRto { .. } => {
                    let (bound, free) = node_bounds(world, Node::Role(r), sc);
                    Some(Does::Back(bound, free))
                }
                _ => {
                    let (loss, unknown) = role_outcome(world, r, sc);
                    let stops = recover_node(world, Node::Role(r), &|b| {
                        if sc.fails.contains(&b) {
                            Time::Never
                        } else {
                            Time::zero()
                        }
                    }) != Time::zero();
                    Some(Does::Loses(loss, unknown, stops))
                }
            }
        };
        let choices = self.choices(&named, Unnamed::Own(0), &does)?;
        let mut fold = Fold::default();
        self.each_choice(&choices, |judge, at| {
            let report = judge.report();
            Ok(fold.add(report, at))
        })?;
        self.finish(fold, &named)
    }

    /// Every placement as it is, up to the limit.
    fn every_placement(&mut self) -> Result<AssertionReport, NotDecided> {
        let mut fold = Fold::default();
        // The events of the first counterexample, where it is, and whether it is that of all.
        let mut cuts: Option<(Vec<Basic>, Assignment, bool)> = None;
        self.each_placement(|judge, at| {
            let report = judge.report();
            if let Verdict::Unmet {
                counterexample: Counterexample::CutSet(cut),
            } = &report.verdict
            {
                match &mut cuts {
                    None => cuts = Some((cut.clone(), at.clone(), true)),
                    Some((first, _, same)) => *same &= first == cut,
                }
            }
            fold.add(report, at)
        })?;
        let everything = (0..self.world.model.domains.len() as u32).map(DomainId);
        let mut report = self.finish(fold, &everything.collect())?;
        if let (Verdict::Unmet { counterexample }, Some((cut, at, same))) =
            (&mut report.verdict, cuts)
        {
            let declared = |b: &Basic| match b {
                Basic::Domain(d) => d.index() < self.a.model.domains.len(),
                _ => true,
            };
            if !same || !cut.iter().all(declared) {
                *counterexample = self.placed_cut(&cut, at);
            }
        }
        Ok(report)
    }

    /// The counterexample `cut` of placement `at`, by name, with where what it stops is.
    fn placed_cut(&self, cut: &[Basic], at: Assignment) -> Counterexample {
        let m = &self.world.model;
        let held: Assignment = at
            .into_iter()
            .filter(|(_, d)| {
                let above = m.domain_and_above(*d);
                above.iter().any(|d| cut.contains(&Basic::Domain(*d)))
            })
            .collect();
        Counterexample::CutSetPlaced {
            cut: cut.iter().map(|&b| m.basic_name(b).to_string()).collect(),
            seats: self.world.seats(&held),
        }
    }

    fn each_placement(
        &mut self,
        mut f: impl FnMut(&Self, &Assignment) -> bool,
    ) -> Result<(), NotDecided> {
        let Some(all) = self.world.every(&self.groups, Unnamed::Shared) else {
            return Err(self.too_many());
        };
        for at in &all {
            self.a.stop().check()?;
            self.world.put(at);
            if !f(self, at) {
                break;
            }
        }
        Ok(())
    }

    fn too_many(&self) -> NotDecided {
        let model = self.a.model;
        let mut parts: Vec<ComponentId> = self
            .groups
            .iter()
            .flat_map(|g| g.parts.iter().copied())
            .collect();
        parts.sort_by(|a, b| model.component(*a).name.cmp(&model.component(*b).name));
        NotDecided::TooManyPlacements(parts)
    }

    /// The places of each group that `named` tells apart. A group that only one role shows to the
    /// rest keeps its worst and its best, by what `does` says of that role.
    fn choices(
        &mut self,
        named: &BTreeSet<DomainId>,
        unnamed: Unnamed,
        does: &dyn Fn(&Judge, RoleId) -> Option<Does>,
    ) -> Result<Vec<Choice>, NotDecided> {
        let mut out = Vec::new();
        for g in self.groups.clone() {
            let mut seen = HashSet::new();
            let mut of: Vec<Assignment> = Vec::new();
            let listed = self.world.assignments(
                &g,
                unnamed,
                MAX_LISTED,
                &|m, c, d| Some(key(m, named, c, d)),
                &mut |world, at| {
                    let keys: Vec<Key> = at
                        .iter()
                        .map(|&(c, d)| key(&world.model, named, c, d))
                        .collect();
                    if seen.insert(keys) {
                        of.push(at.clone());
                    }
                    true
                },
            );
            if listed.is_err() {
                return Err(self.too_many());
            }
            self.world.put(&of[0]);
            out.push(Choice { extremes: None, of });
        }
        for i in 0..out.len() {
            if out[i].of.len() < 2 {
                continue;
            }
            self.a.stop().check()?;
            let others: HashSet<ComponentId> = (0..out.len())
                .filter(|&j| j != i && out[j].of.len() > 1)
                .flat_map(|j| self.groups[j].parts.clone())
                .collect();
            if let Some(r) = self.shown_by(&self.groups[i], &others) {
                out[i].extremes = self.extremes(r, &out[i].of, does);
            }
            self.world.put(&out[i].of[0]);
        }
        Ok(out)
    }

    /// The role through which alone the rest of the model sees `g`: every component of the group
    /// is a member of it and of nothing else, and what the role needs holds none of `others`, no
    /// shards role and not the role itself. What the places of the group do is then how that role
    /// does, whatever the other groups do.
    fn shown_by(&self, g: &Group, others: &HashSet<ComponentId>) -> Option<RoleId> {
        let m = &self.world.model;
        let in_group = |n: &Node| matches!(n, Node::Component(c) if g.parts.contains(c));
        let mut only = None;
        for (r, role) in m.role_ids().zip(&m.roles) {
            if role.backups.iter().any(|b| g.parts.contains(b)) {
                return None;
            }
            if role.members.iter().any(|c| g.parts.contains(c)) && only.replace(r).is_some() {
                return None;
            }
        }
        let r = only?;
        if !g.parts.iter().all(|c| m.role(r).members.contains(c)) {
            return None;
        }
        let elsewhere = self
            .reached
            .iter()
            .filter(|&&n| n != Node::Role(r))
            .any(|&n| edges(m, n).iter().any(in_group));
        if elsewhere {
            return None;
        }
        let mut below = HashSet::new();
        for n in edges(m, Node::Role(r))
            .into_iter()
            .chain(m.role(r).backups.iter().map(|&b| Node::Component(b)))
        {
            if !below.contains(&n) {
                below.extend(reach(m, n));
            }
        }
        let clear = !m.role(r).shards
            && below.iter().all(|n| match n {
                Node::Component(c) => !others.contains(c),
                Node::Role(x) => *x != r && !m.role(*x).shards,
                _ => true,
            });
        clear.then_some(r)
    }

    /// The places in which role `r` does worst and best: every check on one failure set gets no
    /// better for a service when a role it reaches does worse. `None` when no place is the worst
    /// in everything that the check reads of the role, or none the best.
    fn extremes(
        &mut self,
        r: RoleId,
        of: &[Assignment],
        does: &dyn Fn(&Judge, RoleId) -> Option<Does>,
    ) -> Option<(usize, usize)> {
        let mut all = Vec::new();
        for at in of {
            self.world.put(at);
            all.push(does(self, r)?);
        }
        let at_least_as_bad = |x: &Does, y: &Does| match (x, y) {
            (Does::Level(x), Does::Level(y)) => x <= y,
            (Does::Back(x, _), Does::Back(y, _)) => x >= y,
            (Does::Loses(a, b, c), Does::Loses(x, y, z)) => a >= x && b >= y && c >= z,
            _ => unreachable!("one check asks one thing"),
        };
        let at_least_as_good = |x: &Does, y: &Does| match (x, y) {
            (Does::Back(_, x), Does::Back(_, y)) => x <= y,
            _ => at_least_as_bad(y, x),
        };
        let worst = (0..all.len()).find(|&i| all.iter().all(|y| at_least_as_bad(&all[i], y)))?;
        // The last of equal ones: with the first of the worst, a report sees that they differ.
        let best = (0..all.len()).rfind(|&i| all.iter().all(|y| at_least_as_good(&all[i], y)))?;
        Some((worst, best))
    }

    /// Calls `f` with each combination of the choices: every group with extremes at its worst, and
    /// then at its best, with each combination of the others. `f` says whether to go on.
    fn each_choice(
        &mut self,
        choices: &[Choice],
        mut f: impl FnMut(&mut Self, &Assignment) -> Result<bool, NotDecided>,
    ) -> Result<(), NotDecided> {
        let free: Vec<&Choice> = choices.iter().filter(|c| c.extremes.is_none()).collect();
        let count = free
            .iter()
            .try_fold(1usize, |n, c| n.checked_mul(c.of.len()))
            .filter(|&n| n <= MAX_PLACEMENTS);
        let Some(count) = count else {
            return Err(self.too_many());
        };
        let ends: &[bool] = match free.len() == choices.len() {
            true => &[true],
            false => &[true, false],
        };
        for &worst in ends {
            for mut n in 0..count {
                self.a.stop().check()?;
                let mut at = Assignment::new();
                for c in choices {
                    let i = match c.extremes {
                        Some((w, b)) => match worst {
                            true => w,
                            false => b,
                        },
                        None => {
                            let i = n % c.of.len();
                            n /= c.of.len();
                            i
                        }
                    };
                    at.extend(&c.of[i]);
                }
                self.world.put(&at);
                if !f(self, &at)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The report of placements that agree, or what they disagree on.
    fn finish(
        &mut self,
        fold: Fold,
        named: &BTreeSet<DomainId>,
    ) -> Result<AssertionReport, NotDecided> {
        let Some((other, other_at)) = fold.other else {
            return Ok(fold.shown.expect("a checked model has a placement"));
        };
        let (kind, at) = fold.first.expect("there is a second");
        // The example is the one that fails: unmet before not decided before met.
        let rank = |k: Kind| match k {
            Kind::Unmet => 0,
            Kind::Undecided => 1,
            Kind::Met => 2,
        };
        let (bad, mut bad_at, good_at) = match rank(kind) < rank(other) {
            true => (kind, at, other_at),
            false => (other, other_at, at),
        };
        // Each group that can be where it is in the other placement does not matter.
        for g in self.groups.clone() {
            let moved: Assignment = bad_at
                .iter()
                .map(|&(c, d)| match g.parts.contains(&c) {
                    true => *good_at.iter().find(|(x, _)| *x == c).expect("same parts"),
                    false => (c, d),
                })
                .collect();
            self.a.stop().check()?;
            self.world.put(&moved);
            if Kind::of(&self.report().verdict) == bad {
                bad_at = moved;
            }
        }
        let m = &self.world.model;
        let differ: Assignment = bad_at
            .iter()
            .zip(&good_at)
            .filter(|((c, d), (_, g))| key(m, named, *c, *d) != key(m, named, *c, *g))
            .map(|(x, _)| *x)
            .collect();
        Err(NotDecided::PlacementsDisagree(Disagreement {
            seats: self.world.seats(&differ),
            unmet: bad == Kind::Unmet,
            cut: Vec::new(),
        }))
    }

    /// `tolerates(subject, n).over(level)`: met when no `n` domains of the level stop the subject in
    /// any placement, and unmet when some do in every one. Else a placement that no such set stops
    /// is looked for, and without one the check is unmet by another set in each.
    fn tolerates(
        &mut self,
        n: usize,
        level: &str,
        fully_up: bool,
    ) -> Result<AssertionReport, NotDecided> {
        let m = &self.world.model;
        let mut fail: Vec<DomainId> = self
            .reached
            .iter()
            .filter_map(|n| match n {
                Node::Domain(d) if m.domain(*d).level.as_deref() == Some(level) => Some(*d),
                _ => None,
            })
            .collect();
        fail.sort_by(|a, b| m.domain(*a).name.cmp(&m.domain(*b).name));
        if level == "zone" {
            let regions: BTreeSet<DomainId> = self
                .groups
                .iter()
                .flat_map(|g| &g.parts)
                .flat_map(|c| &self.world.spots[c])
                .filter_map(|s| match s {
                    Spot::Unnamed(r) => Some(*r),
                    Spot::In(_) => None,
                })
                .collect();
            for r in regions {
                fail.extend(&self.world.pool[&r][..self.world.failing]);
            }
        }
        let fails = |level: Level| level == Level::Down || (fully_up && level != Level::Up);
        let subject = self.subject;
        let mut example: Option<(Vec<DomainId>, Assignment)> = None;
        let mut tried = 0;
        for size in 0..=n.min(fail.len()) {
            for set in subsets(&fail, size) {
                tried += 1;
                if tried > MAX_PLACEMENTS {
                    return Err(self.too_many());
                }
                let events: Vec<Basic> = set.iter().map(|&d| Basic::Domain(d)).collect();
                let named: BTreeSet<DomainId> = set.iter().copied().collect();
                let does = |judge: &Judge, r: RoleId| judge.does_level(r, &events);
                let own = Unnamed::Own(self.world.failing);
                let choices = self.choices(&named, own, &does)?;
                let (mut some, mut all) = (false, true);
                self.each_choice(&choices, |judge, at| {
                    let down = fails(judge.level(subject, &events));
                    if down && example.is_none() {
                        example = Some((set.clone(), at.clone()));
                    }
                    some |= down;
                    all &= down;
                    Ok(!some || all)
                })?;
                if all {
                    return Ok(AssertionReport::only(
                        self.index,
                        Verdict::Unmet {
                            counterexample: Counterexample::CutSet(events),
                        },
                    ));
                }
            }
        }
        let Some((set, at)) = example else {
            return Ok(AssertionReport::only(self.index, Verdict::Met));
        };
        let m = &self.world.model;
        let cut = set.iter().map(|&d| m.domain(d).name.clone()).collect();
        let held: Assignment = at
            .into_iter()
            .filter(|(_, d)| m.domain_and_above(*d).iter().any(|d| set.contains(d)))
            .collect();
        let disagree = NotDecided::PlacementsDisagree(Disagreement {
            seats: self.world.seats(&held),
            unmet: true,
            cut,
        });
        let mut stopped = None;
        let mut shown: Option<(Vec<Basic>, Assignment)> = None;
        let all = self.each_placement(|judge, at| {
            match judge.report().verdict {
                Verdict::Unmet {
                    counterexample: Counterexample::CutSet(cut),
                } => {
                    shown.get_or_insert_with(|| (cut, at.clone()));
                    return true;
                }
                Verdict::NotDecided { reason } => stopped = Some(reason),
                _ => stopped = Some(disagree.clone()),
            }
            false
        });
        match (all, stopped) {
            (Err(why), _) | (_, Some(why)) => Err(why),
            _ => {
                let (cut, at) = shown.expect("a checked model has a placement");
                let counterexample = self.placed_cut(&cut, at);
                Ok(AssertionReport::only(
                    self.index,
                    Verdict::Unmet { counterexample },
                ))
            }
        }
    }
}

fn domains_of<'a>(events: impl Iterator<Item = &'a Basic>) -> BTreeSet<DomainId> {
    events
        .filter_map(|b| match b {
            Basic::Domain(d) => Some(*d),
            _ => None,
        })
        .collect()
}

/// Every subset of `size` of `of`, in the order of `of`.
fn subsets(of: &[DomainId], size: usize) -> Box<dyn Iterator<Item = Vec<DomainId>> + '_> {
    if size == 0 {
        return Box::new(std::iter::once(Vec::new()));
    }
    Box::new((0..of.len()).flat_map(move |i| {
        subsets(&of[i + 1..], size - 1).map(move |mut rest| {
            rest.insert(0, of[i]);
            rest
        })
    }))
}

/// The reports of the placements so far.
#[derive(Default)]
struct Fold {
    first: Option<(Kind, Assignment)>,
    /// The first placement with another verdict than the first.
    other: Option<(Kind, Assignment)>,
    /// What to show while they agree.
    shown: Option<AssertionReport>,
}

impl Fold {
    /// Whether to go on: two verdicts are enough.
    fn add(&mut self, report: AssertionReport, at: &Assignment) -> bool {
        let kind = Kind::of(&report.verdict);
        match &self.first {
            None => self.first = Some((kind, at.clone())),
            Some((first, _)) if *first != kind => {
                self.other = Some((kind, at.clone()));
                return false;
            }
            Some(_) => {}
        }
        self.shown = Some(match self.shown.take() {
            None => report,
            Some(shown) => further(shown, report, kind),
        });
        true
    }
}

/// Of two reports with one verdict, the one that says how far it holds: the worst of those that
/// are met, and the best of those that are not. It says so when they differ.
fn further(a: AssertionReport, b: AssertionReport, kind: Kind) -> AssertionReport {
    if kind == Kind::Undecided {
        return a;
    }
    let bad = |r: &AssertionReport| {
        (
            r.level.map(std::cmp::Reverse),
            r.users_down.clone(),
            r.recovery.as_ref().map(|r| r.recovery.length()),
            r.loss.as_ref().map(|l| l.loss.loss.clone()),
        )
    };
    let when = |r: &AssertionReport| r.recovery.as_ref().map(|r| r.recovery.time.clone());
    let ends = |r: &AssertionReport| r.extreme.is_some_and(|e| e != Extreme::One);
    let differ = bad(&a) != bad(&b) || when(&a) != when(&b) || ends(&a) || ends(&b);
    let why = |r: &AssertionReport| {
        let path = r.recovery.as_ref().map(|r| r.recovery.path.clone());
        (path, r.loss.as_ref().map(|l| l.loss.cause.clone()))
    };
    let told_apart = why(&a) != why(&b) || a.extreme.is_some();
    let take_b = match kind {
        Kind::Met => bad(&b) > bad(&a),
        _ => bad(&b) < bad(&a),
    };
    let mut out = if take_b { b } else { a };
    if told_apart {
        out.extreme = Some(Extreme::One);
    }
    if differ {
        let met = kind == Kind::Met;
        out.extreme = Some(if met { Extreme::Worst } else { Extreme::Best });
        if let Some(r) = &mut out.recovery {
            r.precision = if met {
                Precision::Latest
            } else {
                Precision::Earliest
            };
        }
    }
    out
}
