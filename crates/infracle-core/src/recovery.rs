//! Recovery times: when each node is up again after some basic events fail together at time
//! 0 (docs/rto.md). A closed form over the structure, evaluated in exact hours.
//!
//! The structure is the `estimate` one: nodes follow placement, `within`, membership and hard
//! `requires`, whatever `--basis` says. Soft dependencies do not count.

use crate::ids::*;
use crate::model::{Dep, Model, Node};
use crate::num::Ratio;
use num_traits::Zero;
use std::collections::HashMap;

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
    /// A failover role switched over to this standby.
    Standby(ComponentId),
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
}

/// One node on the path from the service to the node that set its time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub node: Node,
    /// For a failover role whose standby was repaired first: the switchover that followed.
    pub switchover: Option<Ratio>,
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

/// When the service is up again if each basic event `b` is back at `repair(b)`: `At(0)` for an
/// event that did not fail.
pub fn recover(model: &Model, service: ServiceId, repair: &dyn Fn(Basic) -> Time) -> Recovery {
    let mut solver = Solver {
        model,
        repair,
        memo: HashMap::new(),
    };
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
    let mut solver = Solver {
        model,
        repair,
        memo: HashMap::new(),
    };
    solver.solve(node).0
}

/// A node's time, what set it, and how many steps lie below the node on that path.
type Entry = (Time, Cause, usize);

struct Solver<'a> {
    model: &'a Model,
    repair: &'a dyn Fn(Basic) -> Time,
    memo: HashMap<Node, Entry>,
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

impl Solver<'_> {
    fn solve(&mut self, n: Node) -> Entry {
        if let Some(hit) = self.memo.get(&n) {
            return hit.clone();
        }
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
                self.hard(&m.component(c).requires, &mut candidates);
                largest(candidates)
            }
            Node::Role(r) => {
                let role = m.role(r);
                candidates.push(if role.failover {
                    self.failover(r)
                } else {
                    let mut members: Vec<Entry> = role
                        .members
                        .iter()
                        .map(|&c| self.input(Node::Component(c)))
                        .collect();
                    members.sort_by(|a, b| a.0.cmp(&b.0));
                    members.into_iter().nth(role.needs as usize - 1).unwrap_or((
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
            Node::Scenario(_) => (Time::zero(), Cause::Nothing, 0),
        };
        // A time of 0 has no cause to name, whichever input reached it.
        let result = if result.0.is_zero() {
            (result.0, Cause::Nothing, 0)
        } else {
            result
        };
        self.memo.insert(n, result.clone());
        result
    }

    /// `n` as a candidate for the node above it.
    fn input(&mut self, n: Node) -> Entry {
        let (time, _, below) = self.solve(n);
        (time, Cause::Input(n), below + 1)
    }

    /// The hard dependencies as candidates. A soft dependency never delays recovery.
    fn hard(&mut self, deps: &[Dep], out: &mut Vec<Entry>) {
        for d in deps.iter().filter(|d| !d.soft) {
            out.push(self.input(Node::Role(d.target)));
        }
    }

    /// The failed event's repair time, or 0 for one that did not fail.
    fn own(&self, b: Basic) -> Time {
        (self.repair)(b)
    }

    /// The earlier of the primary and a promoted standby. A standby takes writes `switchover`
    /// after it is up. Of equal candidates the shorter path wins, then the first.
    fn failover(&mut self, r: RoleId) -> Entry {
        let role = self.model.role(r);
        let switchover = role
            .switchover_hours
            .clone()
            .expect("a checked failover role has a switchover");
        let primary = role.primaries[0];
        let mut best = self.input(Node::Component(primary));
        for &c in role.members.iter().filter(|&&c| c != primary) {
            let (up, _, below) = self.solve(Node::Component(c));
            // A standby that never failed ends the path at the role; a repaired one continues.
            let depth = if up.is_zero() { 0 } else { below + 1 };
            let candidate = (up.plus(&switchover), Cause::Standby(c), depth);
            if candidate.0 < best.0 || (candidate.0 == best.0 && candidate.2 < best.2) {
                best = candidate;
            }
        }
        best
    }

    /// Follows the causes from `start` down to the node that set its time.
    fn path(&mut self, start: Node) -> Path {
        let mut steps = Vec::new();
        let mut n = start;
        loop {
            let (_, cause, _) = self.solve(n);
            let mut step = Step {
                node: n,
                switchover: None,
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
                        _ => unreachable!("only a domain or a component repairs itself"),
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
                Cause::Standby(c) => {
                    let Node::Role(r) = n else {
                        unreachable!("only a role has a standby")
                    };
                    let next = Node::Component(c);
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
            }
        }
    }
}

/// The most unbounded events whose subsets `judge` tries to find the ones a verdict waits on.
const PIVOT_LIMIT: usize = 12;

/// How a scenario compares with a recovery time objective.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judgement {
    /// Back within the objective even if every event without `max_repair` never recovers.
    /// The time is that worst case, so `exact` is false when an event without `max_repair`
    /// could make it earlier.
    Met { recovery: Recovery, exact: bool },
    /// Too late even if every event without `max_repair` recovers at once. The time is that
    /// best case, so `exact` is false when an event without `max_repair` could make it later.
    Unmet { recovery: Recovery, exact: bool },
    /// The answer depends on events with no `max_repair`.
    Waiting {
        /// The failed events without `max_repair` whose repair the verdict depends on, by name.
        events: Vec<Basic>,
        /// The recovery time with `mttr` as the repair time, when every event it needs has one.
        mean: Option<Ratio>,
    },
}

/// Judges `service` against `objective` hours after `fails` fail together at time 0.
///
/// Recovery time grows with every repair time, so two runs bound it: `T_bound` counts an event
/// without `max_repair` as never repaired, `T_free` as repaired at once.
pub fn judge(model: &Model, service: ServiceId, fails: &[Basic], objective: &Ratio) -> Judgement {
    let objective = Time::At(objective.clone());
    let bounded = |b: Basic| model.basic_figures(b).max_repair_hours.map(Time::At);
    let run = |unbounded: &dyn Fn(Basic) -> Time| {
        recover(model, service, &|b| {
            if fails.contains(&b) {
                bounded(b).unwrap_or_else(|| unbounded(b))
            } else {
                Time::zero()
            }
        })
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
    let unbounded: Vec<Basic> = fails
        .iter()
        .copied()
        .filter(|&b| bounded(b).is_none())
        .collect();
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
    let mean = match run_with_mttr(model, service, fails).time {
        Time::At(t) => Some(t),
        Time::Never => None,
    };
    Judgement::Waiting { events, mean }
}

fn run_with_mttr(model: &Model, service: ServiceId, fails: &[Basic]) -> Recovery {
    recover(model, service, &|b| {
        if fails.contains(&b) {
            model
                .basic_figures(b)
                .mttr_hours
                .map_or(Time::Never, Time::At)
        } else {
            Time::zero()
        }
    })
}
