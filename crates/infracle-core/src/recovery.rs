//! Recovery times: when each node is up again after some basic events fail together at time
//! 0 (docs/rto.md). A closed form over the structure, evaluated in exact hours.
//!
//! The structure is the `estimate` one: nodes follow placement, `within`, membership and hard
//! `requires`, whatever `--basis` says. Soft dependencies do not count.
//!
//! A role with `replication` whose data every member lost, or that the scenario corrupts, is
//! back only after a restore from a usable backup (`loss::usable_backups`), so its members
//! wait for `restore` as well as for their repair.

use crate::ids::*;
use crate::loss::{data_members, destroyed_components, majority_lost, usable_backups};
use crate::model::{Corruption, Dep, Hold, Model, Node, Replication};
use crate::num::Ratio;
use num_traits::Zero;
use std::collections::{HashMap, HashSet};

/// A time in hours, or never.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Time {
    At(Ratio),
    Never,
}

impl Time {
    pub fn zero() -> Self {
        Time::At(Ratio::zero())
    }

    fn is_zero(&self) -> bool {
        matches!(self, Time::At(t) if t.is_zero())
    }

    fn plus(&self, hours: &Ratio) -> Time {
        match self {
            Time::At(t) => Time::At(t + hours),
            Time::Never => Time::Never,
        }
    }
}

/// What set a node's time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cause {
    /// The time is 0: nothing waits.
    Nothing,
    /// The node's own repair.
    Repair,
    /// The input with the largest time, or the k-th smallest member, or the primary.
    Input(Node),
    /// A role that switches took over once this node was up: a standby or spare, the member
    /// whose arrival let a share move, or a `start(X)` target the takeover waited for.
    Takeover(Node),
    /// The role's data was restored from this backup.
    Restore { role: RoleId, backup: ComponentId },
    /// The role's data was restored from this backup onto the component, which the restore
    /// waited for: its own repair (`None`) or the input that set its time.
    RestoreOnto {
        role: RoleId,
        backup: ComponentId,
        waited: Option<Node>,
    },
}

/// How a path ends at the node that set the time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The time is 0.
    Nothing,
    /// The repair of a failed domain or component.
    Repair(Basic),
    /// A failover role promoted a standby that was already up.
    Switchover(RoleId),
    /// A role restored its data from a backup that was already up.
    Restore(RoleId, ComponentId),
    /// A component was repaired, and then the role's data was restored onto it.
    RepairThenRestore(Basic, RoleId, ComponentId),
}

/// One node on the path from the service to the node that set its time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub node: Node,
    /// For a failover role whose standby was repaired first: the switchover that followed.
    pub switchover: Option<Ratio>,
    /// For a member that waited for a restore onto it: which role, from which backup, and how
    /// long the restore takes when the backup declares it.
    pub restore: Option<StepRestore>,
}

/// A restore a member of a path waited for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepRestore {
    pub role: RoleId,
    pub backup: ComponentId,
    pub took: Option<Ratio>,
}

/// The chain of nodes that decided the recovery time, service first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub steps: Vec<Step>,
    pub end: End,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub time: Time,
    pub path: Path,
}

/// What a scenario that destroys or corrupts data adds to the recovery time.
pub struct Restore<'a> {
    /// The components whose stored data is gone (`loss::destroyed_components`).
    pub destroyed: &'a HashSet<ComponentId>,
    /// The roles the scenario corrupts, and how long it takes to notice. A corrupted role
    /// restores like one whose every copy is gone, from the backups that outlive detection.
    pub corruption: Option<Corruption<'a>>,
    /// How long restoring from a backup takes once it is up: its `maxRestore`, or the
    /// caller's stand-in for one that has none.
    pub time: &'a dyn Fn(ComponentId) -> Time,
}

/// When the service is up again if each basic event `b` is back at `repair(b)`: `At(0)` for an
/// event that did not fail. With `restore`, a role that lost every copy of its data waits for
/// a backup.
pub fn recover(
    model: &Model,
    service: ServiceId,
    repair: &dyn Fn(Basic) -> Time,
    restore: Option<&Restore>,
) -> Recovery {
    let mut solver = Solver::new(model, repair, restore);
    let root = Node::Service(service);
    let (time, ..) = solver.solve(root);
    Recovery {
        time,
        path: solver.path(root),
    }
}

/// When `node` is up again: `At(0)` for a node that never stopped. The same rules as
/// `recover`, for any node.
pub fn recover_node(model: &Model, node: Node, repair: &dyn Fn(Basic) -> Time) -> Time {
    Solver::new(model, repair, None).solve(node).0
}

/// A node's time, what set it, and how many steps lie below the node on that path.
type Entry = (Time, Cause, usize);

struct Solver<'a> {
    model: &'a Model,
    repair: &'a dyn Fn(Basic) -> Time,
    restore: Option<&'a Restore<'a>>,
    /// The roles with `replication` whose every data member is destroyed, or that are corrupted.
    lost: Vec<RoleId>,
    memo: HashMap<Node, Entry>,
    restored: HashMap<RoleId, Vec<(ComponentId, Time, usize)>>,
    /// The roles whose restore is being worked out, to cut a restore that waits on itself.
    active: Vec<RoleId>,
    /// How many restores were cut. A result that depends on a cut is not remembered.
    cuts: usize,
}

/// The largest candidate. Of equal ones the shortest path wins, then the first. Zero means
/// nothing waits.
fn largest(candidates: Vec<Entry>) -> Entry {
    let mut best = (Time::zero(), Cause::Nothing, 0);
    for (t, c, depth) in candidates {
        if t > best.0 || (t == best.0 && !t.is_zero() && depth < best.2) {
            best = (t, c, depth);
        }
    }
    best
}

impl<'a> Solver<'a> {
    fn new(
        model: &'a Model,
        repair: &'a dyn Fn(Basic) -> Time,
        restore: Option<&'a Restore<'a>>,
    ) -> Self {
        let lost = restore.map_or_else(Vec::new, |rs| {
            (0..model.roles.len() as u32)
                .map(RoleId)
                .filter(|&r| {
                    let role = model.role(r);
                    // A ring that lost writes does not restore them: what was backed up is
                    // read where it is, and the ring serves again once its members are back
                    // (docs/replicas.md). A corrupted one does, as any role.
                    // A consensus role restores once its majority lost the data
                    // (docs/consensus.md).
                    role.replication.is_some()
                        && (rs.corruption.is_some_and(|c| c.detection_of(r).is_some())
                            || majority_lost(model, r, rs.destroyed)
                            || (role.replicas.is_none()
                                && !role.consensus
                                && data_members(role).iter().all(|c| rs.destroyed.contains(c))))
                })
                .collect()
        });
        Solver {
            model,
            repair,
            restore,
            lost,
            memo: HashMap::new(),
            restored: HashMap::new(),
            active: Vec::new(),
            cuts: 0,
        }
    }

    fn solve(&mut self, n: Node) -> Entry {
        if let Some(hit) = self.memo.get(&n) {
            return hit.clone();
        }
        let cuts = self.cuts;
        let m = self.model;
        let mut candidates: Vec<Entry> = Vec::new();
        let result = match n {
            Node::Domain(d) => {
                candidates.push((self.own(Basic::Domain(d)), Cause::Repair, 0));
                for &p in &m.domain(d).parents {
                    candidates.push(self.input(Node::Domain(p)));
                }
                largest(candidates)
            }
            Node::Component(c) => {
                candidates.push((self.own(Basic::Component(c)), Cause::Repair, 0));
                for &d in &m.component(c).placed {
                    candidates.push(self.input(Node::Domain(d)));
                }
                // Down itself, it starts again only once its `start(X)` targets are up.
                if !largest(candidates.clone()).0.is_zero() {
                    candidates.push(self.starts(&m.component(c).requires));
                }
                self.hard(&m.component(c).requires, &mut candidates);
                // A member of a role that lost all its data is back with the data: the restore
                // onto it starts once both it and the backup are up.
                let (base, cause, depth) = largest(candidates.clone());
                for r in self.lost.clone() {
                    if m.role(r).members.contains(&c) {
                        candidates.push(self.restore_onto(r, &base, cause, depth));
                    }
                }
                largest(candidates)
            }
            Node::Role(r) => {
                let role = m.role(r);
                candidates.push(if role.switching() {
                    self.switching(r)
                } else {
                    // A unit is back when its last member is (docs/replicas.md). While a
                    // consensus role's majority kept the data, a member back empty does not
                    // vote: it rejoins as a new member (docs/consensus.md).
                    let quorum = m.quorum(r);
                    let destroyed = self.restore.map(|rs| rs.destroyed);
                    // A ring is the same while the units that kept their data are enough to
                    // serve; with fewer every unit counts again (docs/replicas.md).
                    let kept = |unit: &&Vec<ComponentId>| {
                        destroyed.is_none_or(|d| !unit.iter().any(|c| d.contains(c)))
                    };
                    let empty_ones_wait = role.replication.is_some()
                        && (role.consensus || role.replicas.is_some())
                        && !self.lost.contains(&r)
                        && quorum.units.iter().filter(kept).count() >= quorum.k as usize;
                    let voters: Vec<&Vec<ComponentId>> = quorum
                        .units
                        .iter()
                        .filter(|unit| !empty_ones_wait || kept(unit))
                        .collect();
                    let mut units: Vec<Entry> = voters
                        .into_iter()
                        .map(|unit| {
                            let mut of: Vec<Entry> = unit
                                .iter()
                                .map(|&c| self.input(Node::Component(c)))
                                .collect();
                            match of.len() {
                                1 => of.remove(0),
                                _ => largest(of),
                            }
                        })
                        .collect();
                    // Of units up at the same time the shorter path wins, as in `largest` and
                    // `failover`, then the first.
                    units.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)));
                    units.into_iter().nth(quorum.k as usize - 1).unwrap_or((
                        Time::Never,
                        Cause::Nothing,
                        0,
                    ))
                });
                self.hard(&role.requires, &mut candidates);
                largest(candidates)
            }
            Node::Service(s) => {
                self.hard(&m.service(s).requires, &mut candidates);
                largest(candidates)
            }
            Node::Network(n) => {
                let net = m.network(n);
                if net.has_event() {
                    candidates.push((self.own(Basic::Network(n)), Cause::Repair, 0));
                }
                for &d in &net.placed {
                    candidates.push(self.input(Node::Domain(d)));
                }
                if let Some(p) = net.part_of {
                    candidates.push(self.input(Node::Network(p)));
                }
                largest(candidates)
            }
            Node::Link(l) => {
                candidates.push((self.own(Basic::Link(l)), Cause::Repair, 0));
                for &d in &m.link(l).placed {
                    candidates.push(self.input(Node::Domain(d)));
                }
                largest(candidates)
            }
            Node::Flow(f) => self.flow(f),
            Node::Scenario(_) | Node::Firewall(_) => (Time::zero(), Cause::Nothing, 0),
        };
        // A time of 0 has no cause to name, whichever input reached it.
        let result = if result.0.is_zero() {
            (result.0, Cause::Nothing, 0)
        } else {
            result
        };
        if self.cuts == cuts {
            self.memo.insert(n, result.clone());
        }
        result
    }

    /// When the data of `r` is back on a member whose time without it is `base`, set by `cause`
    /// below `depth` steps: the earliest over the usable backups of the restore onto it, which
    /// starts once both the member and the backup are up. Never when none is usable.
    fn restore_onto(&mut self, r: RoleId, base: &Time, cause: Cause, depth: usize) -> Entry {
        let took = self.restore.expect("a lost role has a restore").time;
        let mut best = (Time::Never, Cause::Nothing, 0);
        for (backup, up, below) in self.backups_up(r) {
            let (start, why, steps) = match (base, &up) {
                (Time::At(b), Time::At(u)) if b > u => {
                    let waited = match cause {
                        Cause::Input(n) => Some(n),
                        _ => None,
                    };
                    (
                        base.clone(),
                        Cause::RestoreOnto {
                            role: r,
                            backup,
                            waited,
                        },
                        depth,
                    )
                }
                (Time::Never, _) => (Time::Never, cause, depth),
                _ => {
                    let steps = if up.is_zero() { 0 } else { below + 1 };
                    (up.clone(), Cause::Restore { role: r, backup }, steps)
                }
            };
            let time = match (&start, took(backup)) {
                (Time::At(a), Time::At(d)) => Time::At(a + d),
                _ => Time::Never,
            };
            if time < best.0 || (time == best.0 && time != Time::Never && steps < best.2) {
                best = (time, why, steps);
            }
        }
        best
    }

    /// The usable backups of `r`, each with when it is up and how many steps lie below it. None
    /// while the restore of `r` is being worked out: a restore that waits on itself never ends.
    fn backups_up(&mut self, r: RoleId) -> Vec<(ComponentId, Time, usize)> {
        if let Some(hit) = self.restored.get(&r) {
            return hit.clone();
        }
        if self.active.contains(&r) {
            self.cuts += 1;
            return Vec::new();
        }
        let rs = self
            .restore
            .expect("a lost role exists only with a restore");
        self.active.push(r);
        let cuts = self.cuts;
        let detection = rs.corruption.and_then(|c| c.detection_of(r));
        let usable: Vec<ComponentId> =
            usable_backups(self.model, r, rs.destroyed, detection).collect();
        let mut out = Vec::with_capacity(usable.len());
        for b in usable {
            let (up, _, below) = self.solve(Node::Component(b));
            out.push((b, up, below));
        }
        self.active.pop();
        if self.cuts == cuts {
            self.restored.insert(r, out.clone());
        }
        out
    }

    /// The earliest path of a flow: each path is back when the last of its elements is, and
    /// the flow when its first path is. Of equal ones the shorter chain wins, then the first.
    fn flow(&mut self, f: FlowId) -> Entry {
        let mut best: Option<Entry> = None;
        for path in &self.model.flow(f).paths {
            let inputs: Vec<Entry> = path.elements().map(|e| self.input(e)).collect();
            let candidate = largest(inputs);
            if best
                .as_ref()
                .is_none_or(|b| candidate.0 < b.0 || (candidate.0 == b.0 && candidate.2 < b.2))
            {
                best = Some(candidate);
            }
        }
        best.unwrap_or((Time::Never, Cause::Nothing, 0))
    }

    /// `n` as a candidate for the node above it.
    fn input(&mut self, n: Node) -> Entry {
        let (time, _, below) = self.solve(n);
        (time, Cause::Input(n), below + 1)
    }

    /// The latest of the `start(X)` targets in `deps`: a component back from its own failure,
    /// or a spare taking over, waits for it (docs/transitions.md). 0 when there is none.
    fn starts(&mut self, deps: &[Dep]) -> Entry {
        let mut of = Vec::new();
        for d in deps.iter().filter(|d| d.hold == Hold::Start) {
            of.push(self.input(d.target.node()));
        }
        largest(of)
    }

    /// The hard dependencies as candidates. A soft dependency never delays recovery; one with
    /// a grace does when its target stays down past the grace (docs/delayed.md). One needed
    /// only to start is read where the start happens: [`Self::starts`].
    fn hard(&mut self, deps: &[Dep], out: &mut Vec<Entry>) {
        for d in deps {
            match &d.hold {
                Hold::Hard => out.push(self.input(d.target.node())),
                Hold::Soft | Hold::Start => {}
                Hold::SoftFor(grace) => {
                    let entry = self.input(d.target.node());
                    if entry.0 > Time::At(grace.clone()) {
                        out.push(entry);
                    }
                }
            }
        }
    }

    /// The failed event's repair time, or 0 for one that did not fail.
    fn own(&self, b: Basic) -> Time {
        (self.repair)(b)
    }

    /// A role that switches (docs/transitions.md). With primaries, the `needs`-th earliest of
    /// the primaries and the spares, a spare taking a slot `switchover` after it is up: for a
    /// failover role, the earlier of the primary and a promoted standby. With every member
    /// serving, the `needs`-th earliest member, and a member down at 0 holds its share until it
    /// is back or until the load moves, `switchover` after that member. Of equal candidates
    /// the shorter path wins, then the first.
    fn switching(&mut self, r: RoleId) -> Entry {
        let role = self.model.role(r);
        let switchover = role
            .switchover_hours
            .clone()
            .expect("a role that switches has a switchover");
        let k = role.needs as usize;
        let serves = self.can_serve(r);
        let by_time = |a: &Entry, b: &Entry| a.0.cmp(&b.0).then(a.2.cmp(&b.2));
        let never = (Time::Never, Cause::Nothing, 0);
        // The takeover waits for every `start(X)` target too.
        let (wait, _, wait_below) = self.starts(&role.requires);
        let wait_node = role
            .requires
            .iter()
            .filter(|d| d.hold == Hold::Start)
            .map(|d| d.target.node())
            .max_by_key(|&n| self.solve(n).0);
        // A spare that never failed ends the path at the role; a repaired one continues.
        let takes_over = |solver: &mut Self, c: ComponentId, after: &Time| {
            let (up, _, below) = solver.solve(Node::Component(c));
            let ready = after.max(&up);
            match wait_node {
                Some(x) if wait > *ready => {
                    (wait.plus(&switchover), Cause::Takeover(x), wait_below)
                }
                _ => {
                    let depth = if up.is_zero() { 0 } else { below + 1 };
                    (
                        ready.plus(&switchover),
                        Cause::Takeover(Node::Component(c)),
                        depth,
                    )
                }
            }
        };
        if !role.primaries.is_empty() {
            let mut slots: Vec<Entry> = Vec::new();
            for &p in role.primaries.iter().filter(|&&p| serves(p)) {
                slots.push(self.input(Node::Component(p)));
            }
            for &c in role
                .members
                .iter()
                .filter(|&&c| !role.primaries.contains(&c) && serves(c))
            {
                slots.push(takes_over(self, c, &Time::zero()));
            }
            slots.sort_by(by_time);
            return slots.into_iter().nth(k - 1).unwrap_or(never);
        }
        let mut members: Vec<(ComponentId, Entry)> = role
            .members
            .iter()
            .filter(|&&c| serves(c))
            .map(|&c| (c, self.input(Node::Component(c))))
            .collect();
        members.sort_by(|a, b| by_time(&a.1, &b.1));
        let Some((kth, at)) = members.get(k - 1).cloned() else {
            return never;
        };
        let mut candidates = vec![at.clone()];
        for (c, entry) in &members {
            if entry.0.is_zero() || *c == kth {
                continue;
            }
            let moved = takes_over(self, kth, &at.0);
            candidates.push(if entry.0 <= moved.0 {
                entry.clone()
            } else {
                moved
            });
        }
        largest(candidates)
    }

    /// Which members of failover role `r` have its data once they are up (docs/rto.md). While
    /// some member kept its copy, only those that did: with `"none"` only the primary holds
    /// one, so a standby is not promoted while the primary keeps it; with `"sync"` or `"async"` a member that came back
    /// empty has nothing to serve. Without `replication`, or once every copy is lost, every
    /// member: they hold no data, or wait for the restore that refills them all.
    fn can_serve(&self, r: RoleId) -> impl Fn(ComponentId) -> bool + 'a {
        let role = self.model.role(r);
        let destroyed = self.restore.map(|rs| rs.destroyed);
        let only_primary = role
            .replication
            .as_ref()
            .is_some_and(|c| c.mode == Replication::None);
        let primary = role.primaries.first().copied();
        let partial = role.replication.is_some() && !self.lost.contains(&r);
        move |c| {
            !partial
                || (destroyed.is_none_or(|d| !d.contains(&c))
                    && (!only_primary || Some(c) == primary))
        }
    }

    /// Follows the causes from `start` down to the node that set its time.
    ///
    /// `solve` worked out the backup below a restore with the restoring role active, so a
    /// member waiting on that restore counted as never back. The walk asks again in the same
    /// context; outside it, a tie could pick that member and lead back to the restore. It
    /// consumes the solver, whose `active` it leaves changed.
    fn path(mut self, start: Node) -> Path {
        let mut steps = Vec::new();
        let mut n = start;
        loop {
            let (_, cause, _) = self.solve(n);
            let mut step = Step {
                node: n,
                switchover: None,
                restore: None,
            };
            match cause {
                Cause::Nothing => {
                    steps.push(step);
                    return Path {
                        steps,
                        end: End::Nothing,
                    };
                }
                Cause::Repair => {
                    steps.push(step);
                    let basic = match n {
                        Node::Domain(d) => Basic::Domain(d),
                        Node::Component(c) => Basic::Component(c),
                        Node::Network(n) => Basic::Network(n),
                        Node::Link(l) => Basic::Link(l),
                        _ => unreachable!("only an event repairs itself"),
                    };
                    return Path {
                        steps,
                        end: End::Repair(basic),
                    };
                }
                Cause::Input(next) => {
                    steps.push(step);
                    n = next;
                }
                Cause::Takeover(next) => {
                    let Node::Role(r) = n else {
                        unreachable!("only a role takes over")
                    };
                    if self.solve(next).0.is_zero() {
                        steps.push(step);
                        return Path {
                            steps,
                            end: End::Switchover(r),
                        };
                    }
                    step.switchover = self.model.role(r).switchover_hours.clone();
                    steps.push(step);
                    n = next;
                }
                Cause::RestoreOnto {
                    role,
                    backup,
                    waited,
                } => {
                    step.restore = Some(StepRestore {
                        role,
                        backup,
                        took: self.model.component(backup).max_restore_hours.clone(),
                    });
                    steps.push(step);
                    match waited {
                        Some(next) => n = next,
                        None => {
                            let Node::Component(c) = n else {
                                unreachable!("only a member is restored onto")
                            };
                            return Path {
                                steps,
                                end: End::RepairThenRestore(Basic::Component(c), role, backup),
                            };
                        }
                    }
                }
                Cause::Restore { role, backup } => {
                    self.active.push(role);
                    let next = Node::Component(backup);
                    if self.solve(next).0.is_zero() {
                        steps.push(step);
                        return Path {
                            steps,
                            end: End::Restore(role, backup),
                        };
                    }
                    step.restore = Some(StepRestore {
                        role,
                        backup,
                        took: self.model.component(backup).max_restore_hours.clone(),
                    });
                    steps.push(step);
                    n = next;
                }
            }
        }
    }
}

/// The most unbounded events whose subsets `judge` tries to find the ones a verdict waits on.
const PIVOT_LIMIT: usize = 12;

/// How a scenario compares with a recovery time objective.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judgement {
    /// Back within the objective even if every event without `maxRepair` never recovers.
    /// The time is that worst case, so `exact` is false when an event without `maxRepair`
    /// could make it earlier.
    Met { recovery: Recovery, exact: bool },
    /// Too late even if every event without `maxRepair` recovers at once. The time is that
    /// best case, so `exact` is false when an event without `maxRepair` could make it later.
    Unmet { recovery: Recovery, exact: bool },
    /// The answer depends on events with no `maxRepair`.
    Waiting {
        /// The failed events without `maxRepair` whose repair the verdict depends on, by name.
        events: Vec<Basic>,
        /// The recovery time with `mttr` as the repair time, when every event it needs has one.
        mean: Option<Ratio>,
    },
}

/// The backups whose `maxRestore` the verdict may need but that declare none: the usable
/// backups of every role with `replication` that lost all its data or is corrupted.
fn restores_without_bound(
    model: &Model,
    destroyed: &HashSet<ComponentId>,
    corruption: Option<Corruption>,
) -> Vec<Basic> {
    let mut out: Vec<ComponentId> = Vec::new();
    for (i, role) in model.roles.iter().enumerate() {
        let r = RoleId(i as u32);
        let detection = corruption.and_then(|c| c.detection_of(r));
        if role.replication.is_none()
            || !(detection.is_some() || data_members(role).iter().all(|c| destroyed.contains(c)))
        {
            continue;
        }
        for b in usable_backups(model, r, destroyed, detection) {
            if model.component(b).max_restore_hours.is_none() && !out.contains(&b) {
                out.push(b);
            }
        }
    }
    out.into_iter().map(Basic::Component).collect()
}

/// Judges `service` against `objective` hours after `fails` fail together at time 0, `destroys`
/// lose their data and `corruption` corrupts its roles.
///
/// Recovery time grows with every repair and restore time, so two runs bound it: `T_bound`
/// counts an event without `maxRepair`, and a surviving backup without `maxRestore`, as never
/// done, `T_free` as done at once. A backup that also failed without `maxRepair` is one event
/// for both.
pub fn judge(
    model: &Model,
    service: ServiceId,
    fails: &[Basic],
    destroys: &[Basic],
    corruption: Option<Corruption>,
    objective: &Ratio,
) -> Judgement {
    let objective = Time::At(objective.clone());
    let destroyed = destroyed_components(model, destroys);
    let bounded = |b: Basic| model.basic_figures(b).max_repair_hours.map(Time::At);
    let run = |unbounded: &dyn Fn(Basic) -> Time| {
        let restore_time = |c: ComponentId| {
            model
                .component(c)
                .max_restore_hours
                .clone()
                .map_or_else(|| unbounded(Basic::Component(c)), Time::At)
        };
        recover(
            model,
            service,
            &|b| {
                if fails.contains(&b) {
                    bounded(b).unwrap_or_else(|| unbounded(b))
                } else {
                    Time::zero()
                }
            },
            Some(&Restore {
                destroyed: &destroyed,
                corruption,
                time: &restore_time,
            }),
        )
    };
    let bound = run(&|_| Time::Never);
    let free = run(&|_| Time::zero());
    let exact = bound.time == free.time;
    if bound.time <= objective {
        return Judgement::Met {
            recovery: bound,
            exact,
        };
    }
    if free.time > objective {
        return Judgement::Unmet {
            recovery: free,
            exact,
        };
    }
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
    let late = |never: &[Basic]| {
        run(&|b| {
            if never.contains(&b) {
                Time::Never
            } else {
                Time::zero()
            }
        })
        .time
            > objective
    };
    let mut events: Vec<Basic> = if unbounded.len() <= PIVOT_LIMIT {
        // An event is waited on when some choice of the others makes its repair decide.
        let others_vary = |e: Basic| {
            let rest: Vec<Basic> = unbounded.iter().copied().filter(|&b| b != e).collect();
            (0u32..1 << rest.len()).any(|mask| {
                let never: Vec<Basic> = rest
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask >> i & 1 == 1)
                    .map(|(_, &b)| b)
                    .collect();
                let mut with = never.clone();
                with.push(e);
                late(&with) && !late(&never)
            })
        };
        unbounded
            .iter()
            .copied()
            .filter(|&e| others_vary(e))
            .collect()
    } else {
        unbounded
    };
    events.sort_by(|a, b| model.basic_name(*a).cmp(model.basic_name(*b)));
    let mean = match run_with_mttr(model, service, fails, destroys, corruption).time {
        Time::At(t) => Some(t),
        Time::Never => None,
    };
    Judgement::Waiting { events, mean }
}

fn run_with_mttr(
    model: &Model,
    service: ServiceId,
    fails: &[Basic],
    destroys: &[Basic],
    corruption: Option<Corruption>,
) -> Recovery {
    let destroyed = destroyed_components(model, destroys);
    let restore_time = |c: ComponentId| {
        model
            .component(c)
            .max_restore_hours
            .clone()
            .map_or(Time::Never, Time::At)
    };
    recover(
        model,
        service,
        &|b| {
            if fails.contains(&b) {
                model
                    .basic_figures(b)
                    .mttr_hours
                    .map_or(Time::Never, Time::At)
            } else {
                Time::zero()
            }
        },
        Some(&Restore {
            destroyed: &destroyed,
            corruption,
            time: &restore_time,
        }),
    )
}

#[cfg(test)]
mod monotone;
