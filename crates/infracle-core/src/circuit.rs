//! The gate DAG every check reads. One circuit exists per (basis, soft handling) pair.
//!
//! Static checks read a [`Gate::Failover`] as `k-of-n` over its members. The temporal
//! explorer reads it from role state instead, through the `role_override` of [`Circuit::eval`].

use crate::check::Checked;
use crate::ids::*;
use crate::model::{Dep, Model, Node};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Basis {
    Estimate,
    Sla,
}

impl Basis {
    pub fn name(self) -> &'static str {
        match self {
            Basis::Estimate => "estimate",
            Basis::Sla => "sla",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SoftMode {
    /// A soft `requires` is ignored: the circuit says whether the service is up at all.
    HardOnly,
    /// A soft `requires` counts like a hard one: the circuit says whether it is fully up.
    SoftAsHard,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Gate {
    /// The basic event is up.
    Event(EventId),
    And(Vec<GateId>),
    AtLeast {
        k: u32,
        of: Vec<GateId>,
    },
    /// Statically `AtLeast { k, of: members }`; `role` and `primary` matter only to a
    /// [`RoleOverride`] and to failover timing.
    Failover {
        role: RoleId,
        k: u32,
        members: Vec<GateId>,
        primary: usize,
    },
}

/// Decides a failover role's state from outside the circuit: `Some(up)` replaces the
/// `needs`-of-members count.
pub type RoleOverride<'a> = &'a dyn Fn(RoleId) -> Option<bool>;

pub struct Circuit {
    pub basis: Basis,
    pub soft: SoftMode,
    gates: Vec<Gate>,
    events: Vec<Basic>,
    event_ids: HashMap<Basic, EventId>,
    roots: HashMap<Node, GateId>,
}

impl Circuit {
    pub fn build(checked: &Checked, basis: Basis, soft: SoftMode) -> Circuit {
        Circuit::build_unchecked(checked.model, basis, soft)
    }

    /// The model must have no dependency cycle and every failover role one primary.
    pub(crate) fn build_unchecked(model: &Model, basis: Basis, soft: SoftMode) -> Circuit {
        let mut b = Builder {
            model,
            basis,
            soft,
            circuit: Circuit {
                basis,
                soft,
                gates: Vec::new(),
                events: Vec::new(),
                event_ids: HashMap::new(),
                roots: HashMap::new(),
            },
            dedupe: HashMap::new(),
        };
        for n in model.nodes() {
            b.up(n);
        }
        b.circuit
    }

    pub fn gate(&self, id: GateId) -> &Gate {
        &self.gates[id.index()]
    }

    pub fn root(&self, node: Node) -> GateId {
        self.roots[&node]
    }

    pub fn event_node(&self, e: EventId) -> Basic {
        self.events[e.index()]
    }

    pub fn event_of(&self, b: Basic) -> Option<EventId> {
        self.event_ids.get(&b).copied()
    }

    /// Whether the gate is up when `down` events are down. `role_override` can settle a
    /// failover role; without it every role is `needs`-of-members.
    pub fn eval(
        &self,
        root: GateId,
        down: &dyn Fn(EventId) -> bool,
        role_override: Option<RoleOverride>,
    ) -> bool {
        let mut memo = vec![None; self.gates.len()];
        self.eval_in(root, down, role_override, &mut memo)
    }

    fn eval_in(
        &self,
        id: GateId,
        down: &dyn Fn(EventId) -> bool,
        ov: Option<RoleOverride>,
        memo: &mut Vec<Option<bool>>,
    ) -> bool {
        if let Some(v) = memo[id.index()] {
            return v;
        }
        let count = |ids: &[GateId], memo: &mut Vec<Option<bool>>| {
            ids.iter()
                .filter(|&&g| self.eval_in(g, down, ov, memo))
                .count()
        };
        let v = match &self.gates[id.index()] {
            Gate::Event(e) => !down(*e),
            Gate::And(of) => count(of, memo) == of.len(),
            Gate::AtLeast { k, of } => count(of, memo) >= *k as usize,
            Gate::Failover {
                role, k, members, ..
            } => match ov.and_then(|f| f(*role)) {
                Some(up) => up,
                None => count(members, memo) >= *k as usize,
            },
        };
        memo[id.index()] = Some(v);
        v
    }

    /// Every gate reachable from `root`, children before parents.
    pub fn reach(&self, root: GateId) -> Vec<GateId> {
        let mut seen = vec![false; self.gates.len()];
        let mut order = Vec::new();
        self.visit(root, &mut seen, &mut order);
        order
    }

    fn visit(&self, id: GateId, seen: &mut Vec<bool>, order: &mut Vec<GateId>) {
        if std::mem::replace(&mut seen[id.index()], true) {
            return;
        }
        match &self.gates[id.index()] {
            Gate::Event(_) => {}
            Gate::And(of) | Gate::AtLeast { of, .. } => {
                for &g in of {
                    self.visit(g, seen, order);
                }
            }
            Gate::Failover { members, .. } => {
                for &g in members {
                    self.visit(g, seen, order);
                }
            }
        }
        order.push(id);
    }

    /// The basic events the gate structurally depends on.
    pub fn support(&self, root: GateId) -> Vec<EventId> {
        let mut events: Vec<EventId> = self
            .reach(root)
            .into_iter()
            .filter_map(|g| match self.gates[g.index()] {
                Gate::Event(e) => Some(e),
                _ => None,
            })
            .collect();
        events.sort();
        events
    }
}

/// The nodes a contract folds away under `--basis sla`: the placement of a component, a link
/// or a network with an `sla`, the members of a role with one. `None` when `n` carries no
/// contract.
pub fn covered_by_contract(model: &Model, n: Node) -> Option<Vec<Node>> {
    match n {
        Node::Component(c) => {
            let comp = model.component(c);
            comp.figures
                .sla
                .is_some()
                .then(|| comp.placed.iter().map(|&d| Node::Domain(d)).collect())
        }
        Node::Role(r) => {
            let role = model.role(r);
            role.sla
                .is_some()
                .then(|| role.members.iter().map(|&c| Node::Component(c)).collect())
        }
        Node::Network(n) => {
            let net = model.network(n);
            net.figures
                .sla
                .is_some()
                .then(|| net.placed.iter().map(|&d| Node::Domain(d)).collect())
        }
        Node::Link(l) => {
            let link = model.link(l);
            link.figures
                .sla
                .is_some()
                .then(|| link.placed.iter().map(|&d| Node::Domain(d)).collect())
        }
        _ => None,
    }
}

struct Builder<'m> {
    model: &'m Model,
    basis: Basis,
    soft: SoftMode,
    circuit: Circuit,
    dedupe: HashMap<Gate, GateId>,
}

impl Builder<'_> {
    fn intern(&mut self, gate: Gate) -> GateId {
        if let Some(&id) = self.dedupe.get(&gate) {
            return id;
        }
        let id = GateId(self.circuit.gates.len() as u32);
        self.circuit.gates.push(gate.clone());
        self.dedupe.insert(gate, id);
        id
    }

    fn event(&mut self, b: Basic) -> GateId {
        let id = match self.circuit.event_ids.get(&b) {
            Some(&id) => id,
            None => {
                let id = EventId(self.circuit.events.len() as u32);
                self.circuit.events.push(b);
                self.circuit.event_ids.insert(b, id);
                id
            }
        };
        self.intern(Gate::Event(id))
    }

    fn and(&mut self, mut of: Vec<GateId>) -> GateId {
        of.sort();
        of.dedup();
        self.intern(Gate::And(of))
    }

    /// Up when at least one of `of` is. No path, no gate that is up.
    fn any(&mut self, mut of: Vec<GateId>) -> GateId {
        of.sort();
        of.dedup();
        self.intern(Gate::AtLeast { k: 1, of })
    }

    fn deps(&mut self, requires: &[Dep]) -> Vec<GateId> {
        let mut gates = Vec::new();
        for d in requires {
            if !d.soft || self.soft == SoftMode::SoftAsHard {
                gates.push(self.up(d.target.node()));
            }
        }
        gates
    }

    /// Under `--basis sla` a component or role with an `sla` is one basic event: the contract
    /// covers its members and its placement, but not what it requires.
    fn collapsed(&self, n: Node) -> bool {
        self.basis == Basis::Sla && covered_by_contract(self.model, n).is_some()
    }

    fn up(&mut self, n: Node) -> GateId {
        if let Some(&g) = self.circuit.roots.get(&n) {
            return g;
        }
        let model = self.model;
        let collapsed = self.collapsed(n);
        let gate = match n {
            Node::Domain(d) => {
                let dom = model.domain(d);
                let mut of = vec![self.event(Basic::Domain(d))];
                of.extend(dom.parents.iter().map(|&p| self.up(Node::Domain(p))));
                self.and(of)
            }
            Node::Component(c) => {
                let comp = model.component(c);
                let mut of = vec![self.event(Basic::Component(c))];
                if !collapsed {
                    of.extend(comp.placed.iter().map(|&d| self.up(Node::Domain(d))));
                }
                of.extend(self.deps(&comp.requires));
                self.and(of)
            }
            Node::Role(r) => {
                let role = model.role(r);
                let mut of = if collapsed {
                    vec![self.event(Basic::Role(r))]
                } else {
                    let members: Vec<GateId> = role
                        .members
                        .iter()
                        .map(|&c| self.up(Node::Component(c)))
                        .collect();
                    let gate = match role.primaries.first() {
                        Some(p) if role.failover => Gate::Failover {
                            role: r,
                            k: role.needs,
                            primary: role
                                .members
                                .iter()
                                .position(|m| m == p)
                                .expect("a primary is a member"),
                            members,
                        },
                        _ => Gate::AtLeast {
                            k: role.needs,
                            of: members,
                        },
                    };
                    vec![self.intern(gate)]
                };
                of.extend(self.deps(&role.requires));
                self.and(of)
            }
            Node::Service(s) => {
                let of = self.deps(&model.service(s).requires);
                self.and(of)
            }
            Node::Network(n) => {
                let net = model.network(n);
                let mut of = Vec::new();
                if net.has_event() {
                    of.push(self.event(Basic::Network(n)));
                }
                if !collapsed {
                    of.extend(net.placed.iter().map(|&d| self.up(Node::Domain(d))));
                }
                // A contract covers the network's placement but not the network it is part of.
                of.extend(net.part_of.map(|p| self.up(Node::Network(p))));
                self.and(of)
            }
            Node::Link(l) => {
                let link = model.link(l);
                let mut of = vec![self.event(Basic::Link(l))];
                if !collapsed {
                    of.extend(link.placed.iter().map(|&d| self.up(Node::Domain(d))));
                }
                self.and(of)
            }
            Node::Flow(f) => {
                // Up when some path is up. Paths share networks, hops and domains, so the
                // paths are gates over the same events, never probabilities to multiply.
                let paths: Vec<GateId> = model
                    .flow(f)
                    .paths
                    .iter()
                    .map(|path| {
                        let of = path.elements().map(|e| self.up(e)).collect();
                        self.and(of)
                    })
                    .collect();
                self.any(paths)
            }
            Node::Scenario(_) => unreachable!("scenarios have no gate"),
            Node::Firewall(_) => unreachable!("firewalls have no gate"),
        };
        self.circuit.roots.insert(n, gate);
        gate
    }
}
