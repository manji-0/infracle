//! The transition system of docs/temporal.md: failures, repairs and the failover protocol of
//! every `mode failover` role, over the same [`Circuit`] the static checks read.

use super::machine::{Machine, Move};
use crate::circuit::{Circuit, Mode};
use crate::ids::*;
use crate::model::{Cond, Model, Node, Over};
use std::cell::RefCell;
use std::collections::HashSet;

/// A fixed-size set of small integers.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Bits(Box<[u64]>);

impl Bits {
    fn new(len: usize) -> Bits {
        Bits(vec![0; len.div_ceil(64)].into())
    }

    fn get(&self, i: usize) -> bool {
        self.0[i / 64] >> (i % 64) & 1 == 1
    }

    fn with(&self, i: usize, on: bool) -> Bits {
        let mut out = self.clone();
        let bit = 1 << (i % 64);
        if on {
            out.0[i / 64] |= bit;
        } else {
            out.0[i / 64] &= !bit;
        }
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Phase {
    /// The role serves through its active member.
    Serving,
    /// The monitor lost sight of the active member and a successor is being chosen.
    Switching,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct RoleState {
    /// Index of the active member in the role's member list.
    active: u32,
    phase: Phase,
    /// The members that think they are the active one, as indices into the member list.
    believes: Bits,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct State {
    /// Failed events and isolated members, by slot.
    down: Bits,
    /// The failures that have happened.
    used: u32,
    roles: Vec<RoleState>,
}

/// An action, with the slot or member index it acts on. Role slots index the failover
/// roles, sorted by name.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Action {
    Fail(u32),
    Repair(u32),
    Detect(u32),
    Resume(u32),
    Promote(u32, u32),
    StepDown(u32, u32),
}

enum Event {
    Basic(EventId),
    /// The monitor cannot see this component, which keeps running.
    Isolate(ComponentId),
}

struct Member {
    component: ComponentId,
    gate: GateId,
    isolation: usize,
}

struct FailoverRole {
    id: RoleId,
    fencing: bool,
    primary: usize,
    members: Vec<Member>,
}

/// One property's transition system: the failure budget and which events may fail are part
/// of it. Repair is never weakly fair.
pub struct System<'a> {
    model: &'a Model,
    circuit: &'a Circuit,
    events: Vec<Event>,
    slot_of: Vec<usize>,
    roles: Vec<FailoverRole>,
    /// Failover slot of a role, by role index.
    role_slot: Vec<Option<usize>>,
    fallible: Vec<bool>,
    faults: u32,
}

impl<'a> System<'a> {
    /// The events of `unread` never fail. `circuit` must be built over the estimate basis, from a
    /// checked model: every failover role then has its [`crate::circuit::Gate::Failover`].
    pub fn new(
        model: &'a Model,
        circuit: &'a Circuit,
        faults: u32,
        over: Option<&Over>,
        unread: &HashSet<EventId>,
    ) -> System<'a> {
        let mut basics: Vec<(Basic, EventId)> = (0..model.domains.len() as u32)
            .map(|i| Basic::Domain(DomainId(i)))
            .chain((0..model.components.len() as u32).map(|i| Basic::Component(ComponentId(i))))
            .chain((0..model.networks.len() as u32).map(|i| Basic::Network(NetworkId(i))))
            .chain((0..model.links.len() as u32).map(|i| Basic::Link(LinkId(i))))
            .filter_map(|b| circuit.event_of(b).map(|e| (b, e)))
            .collect();
        basics.sort_by(|a, b| model.basic_name(a.0).cmp(model.basic_name(b.0)));
        let mut slot_of = vec![usize::MAX; basics.len()];
        let mut events = Vec::new();
        for (slot, &(_, e)) in basics.iter().enumerate() {
            slot_of[e.index()] = slot;
            events.push(Event::Basic(e));
        }

        let mut failover: Vec<RoleId> = (0..model.roles.len() as u32)
            .map(RoleId)
            .filter(|&r| model.role(r).failover)
            .collect();
        failover.sort_by(|a, b| model.role(*a).name.cmp(&model.role(*b).name));
        let mut role_slot = vec![None; model.roles.len()];
        let mut roles = Vec::new();
        let mut isolations: Vec<ComponentId> = Vec::new();
        for (slot, &id) in failover.iter().enumerate() {
            role_slot[id.index()] = Some(slot);
            let role = model.role(id);
            let mut members = Vec::new();
            for &component in &role.members {
                let at = match isolations.iter().position(|&c| c == component) {
                    Some(at) => at,
                    None => {
                        isolations.push(component);
                        events.push(Event::Isolate(component));
                        isolations.len() - 1
                    }
                };
                members.push(Member {
                    component,
                    gate: circuit.root(Node::Component(component)),
                    isolation: basics.len() + at,
                });
            }
            let primary = role
                .primaries
                .first()
                .expect("a checked failover role has a primary");
            roles.push(FailoverRole {
                id,
                fencing: role.fencing,
                primary: role
                    .members
                    .iter()
                    .position(|m| m == primary)
                    .expect("a primary is a member"),
                members,
            });
        }

        let fallible = events
            .iter()
            .map(|e| match (over, e) {
                (_, Event::Basic(e)) if unread.contains(e) => false,
                (None, _) => true,
                (Some(Over::Partition), Event::Isolate(_)) => true,
                (Some(Over::Level(level)), Event::Basic(e)) => matches!(
                    circuit.event_node(*e),
                    Basic::Domain(d) if model.domain(d).level.as_deref() == Some(level.as_str())
                ),
                _ => false,
            })
            .collect();
        System {
            model,
            circuit,
            events,
            slot_of,
            roles,
            role_slot,
            fallible,
            faults,
        }
    }

    fn event_name(&self, slot: u32) -> String {
        match &self.events[slot as usize] {
            Event::Basic(e) => self
                .model
                .basic_name(self.circuit.event_node(*e))
                .to_string(),
            Event::Isolate(c) => format!("Isolate:{}", self.model.component(*c).name),
        }
    }

    fn role_name(&self, slot: u32) -> &str {
        &self.model.role(self.roles[slot as usize].id).name
    }

    fn member_name(&self, role: u32, member: u32) -> &str {
        &self
            .model
            .component(self.roles[role as usize].members[member as usize].component)
            .name
    }

    fn is_fair(&self, a: Action) -> bool {
        !matches!(a, Action::Fail(_) | Action::Repair(_))
    }

    /// The failed events and, per failover role, who is active and who believes it.
    pub fn describe(&self, s: &State) -> String {
        let down: Vec<String> = (0..self.events.len())
            .filter(|&i| s.down.get(i))
            .map(|i| self.event_name(i as u32))
            .collect();
        let mut out = format!("down {{{}}}", down.join(", "));
        for (r, rs) in s.roles.iter().enumerate() {
            let believers: Vec<&str> = (0..self.roles[r].members.len())
                .filter(|&m| rs.believes.get(m))
                .map(|m| self.member_name(r as u32, m as u32))
                .collect();
            let phase = match rs.phase {
                Phase::Serving => "serving",
                Phase::Switching => "switching",
            };
            out += &format!(
                "; {} active {} ({phase}), believed by {}",
                self.role_name(r as u32),
                self.member_name(r as u32, rs.active),
                believers.join(", ")
            );
        }
        out
    }

    /// Whether the node is up in `s`, with every failover role read from its state.
    pub fn is_up(&self, s: &State, node: Node) -> bool {
        View::new(self, s).eval(self.circuit.root(node))
    }

    pub fn holds(&self, s: &State, c: &Cond) -> bool {
        View::new(self, s).cond(c)
    }

    /// How many of the members that believe they are active are up.
    pub fn live_believers(&self, s: &State, role: RoleId) -> usize {
        let slot = self.role_slot[role.index()].expect("singleActive names a failover role");
        let view = View::new(self, s);
        (0..self.roles[slot].members.len())
            .filter(|&m| s.roles[slot].believes.get(m) && view.member_up(slot, m))
            .count()
    }
}

/// The up and down answers of one state, computed once each.
struct View<'s, 'a> {
    sys: &'s System<'a>,
    state: &'s State,
    member_up: RefCell<Vec<Vec<Option<bool>>>>,
}

impl<'s, 'a> View<'s, 'a> {
    fn new(sys: &'s System<'a>, state: &'s State) -> Self {
        View {
            sys,
            state,
            member_up: RefCell::new(
                sys.roles
                    .iter()
                    .map(|r| vec![None; r.members.len()])
                    .collect(),
            ),
        }
    }

    /// The circuit under the state's failures, with each failover role read from its state.
    fn eval(&self, gate: GateId) -> bool {
        let down = |e: EventId| self.state.down.get(self.sys.slot_of[e.index()]);
        let role = |r: RoleId| self.sys.role_slot[r.index()].map(|slot| self.role_up(slot));
        self.sys.circuit.eval(gate, Mode::Core, &down, Some(&role))
    }

    /// A failover role serves when it is not switching and its active member is up.
    fn role_up(&self, slot: usize) -> bool {
        let rs = &self.state.roles[slot];
        rs.phase == Phase::Serving && self.member_up(slot, rs.active as usize)
    }

    fn member_up(&self, slot: usize, member: usize) -> bool {
        if let Some(v) = self.member_up.borrow()[slot][member] {
            return v;
        }
        let v = self.eval(self.sys.roles[slot].members[member].gate);
        self.member_up.borrow_mut()[slot][member] = Some(v);
        v
    }

    /// The monitor sees a member that is up and not cut off.
    fn visible(&self, slot: usize, member: usize) -> bool {
        self.member_up(slot, member)
            && !self
                .state
                .down
                .get(self.sys.roles[slot].members[member].isolation)
    }

    fn cond(&self, c: &Cond) -> bool {
        match c {
            Cond::Up(n) => self.eval(self.sys.circuit.root(*n)),
            Cond::Down(n) => !self.eval(self.sys.circuit.root(*n)),
            Cond::Not(x) => !self.cond(x),
            Cond::And(a, b) => self.cond(a) && self.cond(b),
            Cond::Or(a, b) => self.cond(a) || self.cond(b),
        }
    }
}

impl Machine for System<'_> {
    type State = State;
    type Action = Action;

    fn initial(&self) -> State {
        State {
            down: Bits::new(self.events.len()),
            used: 0,
            roles: self
                .roles
                .iter()
                .map(|r| RoleState {
                    active: r.primary as u32,
                    phase: Phase::Serving,
                    believes: Bits::new(r.members.len()).with(r.primary, true),
                })
                .collect(),
        }
    }

    /// `Fail(Az1)`, `Detect(Database)`, `Promote(Database,Db2)`.
    fn label(&self, a: Action) -> String {
        match a {
            Action::Fail(e) => format!("Fail({})", self.event_name(e)),
            Action::Repair(e) => format!("Repair({})", self.event_name(e)),
            Action::Detect(r) => format!("Detect({})", self.role_name(r)),
            Action::Resume(r) => format!("Resume({})", self.role_name(r)),
            Action::Promote(r, m) => {
                format!("Promote({},{})", self.role_name(r), self.member_name(r, m))
            }
            Action::StepDown(r, m) => {
                format!("StepDown({},{})", self.role_name(r), self.member_name(r, m))
            }
        }
    }

    fn moves(&self, s: &State) -> Vec<Move<Action, State>> {
        let view = View::new(self, s);
        let mut out = Vec::new();
        let mut push = |action: Action, target: State| {
            out.push(Move {
                fair: self.is_fair(action),
                action,
                target,
            })
        };
        let with_down = |slot: usize, on: bool, used: u32| State {
            down: s.down.with(slot, on),
            used,
            roles: s.roles.clone(),
        };
        let with_role = |slot: usize, rs: RoleState| {
            let mut roles = s.roles.clone();
            roles[slot] = rs;
            State {
                down: s.down.clone(),
                used: s.used,
                roles,
            }
        };
        for slot in 0..self.events.len() {
            let is_down = s.down.get(slot);
            if self.fallible[slot] && !is_down && s.used < self.faults {
                push(Action::Fail(slot as u32), with_down(slot, true, s.used + 1));
            }
            if is_down {
                push(Action::Repair(slot as u32), with_down(slot, false, s.used));
            }
        }
        for (slot, role) in self.roles.iter().enumerate() {
            let rs = &s.roles[slot];
            let active = rs.active as usize;
            let r = slot as u32;
            match rs.phase {
                Phase::Serving if !view.visible(slot, active) => {
                    let next = RoleState {
                        phase: Phase::Switching,
                        ..rs.clone()
                    };
                    push(Action::Detect(r), with_role(slot, next));
                }
                Phase::Serving => {}
                Phase::Switching => {
                    if view.visible(slot, active) {
                        let next = RoleState {
                            phase: Phase::Serving,
                            ..rs.clone()
                        };
                        push(Action::Resume(r), with_role(slot, next));
                    }
                    for m in (0..role.members.len()).filter(|&m| m != active) {
                        if view.visible(slot, m) {
                            let believes = if role.fencing {
                                Bits::new(role.members.len()).with(m, true)
                            } else {
                                rs.believes.with(m, true)
                            };
                            let next = RoleState {
                                active: m as u32,
                                phase: Phase::Serving,
                                believes,
                            };
                            push(Action::Promote(r, m as u32), with_role(slot, next));
                        }
                    }
                }
            }
            for m in (0..role.members.len()).filter(|&m| m != active && rs.believes.get(m)) {
                if view.visible(slot, m) {
                    let next = RoleState {
                        believes: rs.believes.with(m, false),
                        ..rs.clone()
                    };
                    push(Action::StepDown(r, m as u32), with_role(slot, next));
                }
            }
        }
        out
    }
}
