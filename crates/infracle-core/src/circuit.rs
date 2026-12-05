//! The gate DAG every check reads. One circuit exists per basis, and a [`Mode`] picks how it is
//! read. Its shape is the `Circuit` of `proofs/lean`.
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

/// How a circuit is read, mirroring `Mode.core` and `Mode.full` of `proofs/lean`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// The core function: a soft edge is not read, and an `AtLeast` needs its `k`.
    Core,
    /// Everything is intact: a soft edge is read like a hard one, and an `AtLeast` needs
    /// `k + spare`.
    Full,
}

impl Mode {
    fn index(self) -> usize {
        self as usize
    }

    pub fn reads(self, edge: &Edge) -> bool {
        self == Mode::Full || !edge.soft
    }

    /// How many members an `AtLeast k spare` needs.
    pub fn need(self, k: u32, spare: u32) -> usize {
        match self {
            Mode::Core => k as usize,
            Mode::Full => (k + spare) as usize,
        }
    }
}

/// How well a gate serves: `Down < Degraded < Up`. `Level` of Lean's `Degraded.lean`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Down,
    Degraded,
    Up,
}

impl Level {
    /// What a soft edge hands on: `Down` becomes `Degraded`.
    fn softened(self) -> Level {
        self.max(Level::Degraded)
    }
}

/// A dependency of an `And` gate. A soft one never takes its dependant below `Degraded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Edge {
    pub gate: GateId,
    pub soft: bool,
}

impl Edge {
    fn hard(gate: GateId) -> Edge {
        Edge { gate, soft: false }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Gate {
    /// The basic event is up.
    Event(EventId),
    /// Up when every edge a [`Mode`] reads is up. Sorted by gate; a target both hard and soft
    /// is one hard edge.
    And(Vec<Edge>),
    /// `k` members, or `k + spare` when read in [`Mode::Full`]. `spare` is a capacity margin.
    AtLeast { k: u32, spare: u32, of: Vec<GateId> },
    /// Statically `AtLeast { k, spare, of: members }`; `role` and `primary` matter only to a
    /// [`RoleOverride`] and to failover timing.
    Failover {
        role: RoleId,
        k: u32,
        spare: u32,
        members: Vec<GateId>,
        primary: usize,
    },
}

/// Decides a failover role's state from outside the circuit: `Some(up)` replaces the
/// `needs`-of-members count.
pub type RoleOverride<'a> = &'a dyn Fn(RoleId) -> Option<bool>;

pub struct Circuit {
    pub basis: Basis,
    gates: Vec<Gate>,
    events: Vec<Basic>,
    event_ids: HashMap<Basic, EventId>,
    roots: HashMap<Node, GateId>,
    /// Per mode, the events in the order a circuit built for that mode alone numbers them.
    /// A BDD takes this as its variable order.
    event_order: [Vec<EventId>; 2],
    event_rank: [Vec<u32>; 2],
    /// Per gate, its place among the gates a circuit for [`Mode::Core`] alone creates: the
    /// order that circuit reads an `And` in. `u32::MAX` for a gate it does not hold.
    core_rank: Vec<u32>,
}

impl Circuit {
    pub fn build(checked: &Checked, basis: Basis) -> Circuit {
        Circuit::build_unchecked(checked.model, basis)
    }

    /// The model must have no dependency cycle and every failover role one primary.
    pub(crate) fn build_unchecked(model: &Model, basis: Basis) -> Circuit {
        let mut b = Builder {
            model,
            basis,
            soft: false,
            core: Arena::default(),
            full: Arena::default(),
            roots: HashMap::new(),
            core_of: HashMap::new(),
        };
        // First the circuit that reads no soft edge: it fixes the order of the events and the
        // gates the Core reading keeps. Then the whole one, whose Core projection it finds
        // again gate by gate.
        for n in model.nodes() {
            b.up(n);
        }
        b.soft = true;
        b.full = Arena::default();
        b.roots.clear();
        b.core_of.clear();
        let core_len = b.core.gates.len();
        for n in model.nodes() {
            b.up(n);
        }
        debug_assert_eq!(
            core_len,
            b.core.gates.len(),
            "the Core reading is built once"
        );
        let Builder {
            core,
            full,
            roots,
            core_of,
            ..
        } = b;
        let mut core_rank = vec![u32::MAX; full.gates.len()];
        for (full, core) in core_of {
            core_rank[full.index()] = core.0;
        }
        let mut circuit = Circuit {
            basis,
            gates: full.gates,
            event_order: [Vec::new(), Vec::new()],
            event_rank: [Vec::new(), Vec::new()],
            events: full.events,
            event_ids: full.event_ids,
            roots: roots.into_iter().map(|(n, p)| (n, p.full)).collect(),
            core_rank,
        };
        let by_core: Vec<EventId> = {
            let mut v: Vec<EventId> = (0..circuit.events.len() as u32).map(EventId).collect();
            v.sort_by_key(|e| core.event_ids[&circuit.events[e.index()]]);
            v
        };
        circuit.event_order = [
            by_core,
            (0..circuit.events.len() as u32).map(EventId).collect(),
        ];
        circuit.event_rank = circuit.event_order.clone().map(|order| {
            let mut rank = vec![0; order.len()];
            for (at, e) in order.iter().enumerate() {
                rank[e.index()] = at as u32;
            }
            rank
        });
        circuit
    }

    /// A circuit of `gates` over the events `0..n_events`, each its own `Domain` event, which
    /// the first `n_events` gates must be and no root names. The tests build circuits gate by
    /// gate, never through a model.
    #[cfg(test)]
    pub(crate) fn from_gates(gates: Vec<Gate>, n_events: usize) -> Circuit {
        let events: Vec<Basic> = (0..n_events as u32)
            .map(|i| Basic::Domain(DomainId(i)))
            .collect();
        let order: Vec<EventId> = (0..n_events as u32).map(EventId).collect();
        Circuit {
            basis: Basis::Estimate,
            core_rank: (0..gates.len() as u32).collect(),
            gates,
            event_ids: events
                .iter()
                .enumerate()
                .map(|(i, &b)| (b, EventId(i as u32)))
                .collect(),
            events,
            roots: HashMap::new(),
            event_rank: [
                order.iter().map(|e| e.0).collect(),
                order.iter().map(|e| e.0).collect(),
            ],
            event_order: [order.clone(), order],
        }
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

    /// Every event, in the order a circuit built for `mode` alone would number them.
    pub fn event_order(&self, mode: Mode) -> &[EventId] {
        &self.event_order[mode.index()]
    }

    /// The gates an `And` reads in `mode`, in the order a circuit built for `mode` alone sorts
    /// them.
    pub fn read(&self, edges: &[Edge], mode: Mode) -> Vec<GateId> {
        let mut read: Vec<GateId> = edges
            .iter()
            .filter(|e| mode.reads(e))
            .map(|e| e.gate)
            .collect();
        if mode == Mode::Core {
            read.sort_by_key(|g| self.core_rank[g.index()]);
        }
        read
    }

    /// Whether the gate is up when `down` events are down, reading the circuit in `mode`.
    /// `role_override` can settle a failover role; without it every role counts its members.
    pub fn eval(
        &self,
        root: GateId,
        mode: Mode,
        down: &dyn Fn(EventId) -> bool,
        role_override: Option<RoleOverride>,
    ) -> bool {
        let mut memo = vec![None; self.gates.len()];
        self.eval_in(root, mode, down, role_override, &mut memo)
    }

    fn eval_in(
        &self,
        id: GateId,
        mode: Mode,
        down: &dyn Fn(EventId) -> bool,
        ov: Option<RoleOverride>,
        memo: &mut Vec<Option<bool>>,
    ) -> bool {
        if let Some(v) = memo[id.index()] {
            return v;
        }
        let count = |ids: &[GateId], memo: &mut Vec<Option<bool>>| {
            ids.iter()
                .filter(|&&g| self.eval_in(g, mode, down, ov, memo))
                .count()
        };
        let v = match &self.gates[id.index()] {
            Gate::Event(e) => !down(*e),
            Gate::And(edges) => edges
                .iter()
                .filter(|e| mode.reads(e))
                .all(|e| self.eval_in(e.gate, mode, down, ov, memo)),
            Gate::AtLeast { k, spare, of } => count(of, memo) >= mode.need(*k, *spare),
            Gate::Failover {
                role,
                k,
                spare,
                members,
                ..
            } => match ov.and_then(|f| f(*role)) {
                Some(up) => up,
                None => count(members, memo) >= mode.need(*k, *spare),
            },
        };
        memo[id.index()] = Some(v);
        v
    }

    /// How well the gate serves when `down` events are down: a gate-by-gate transcription of
    /// `Circuit.level` in `proofs/lean/Infracle/Degraded.lean`. It takes no [`RoleOverride`]:
    /// the temporal explorer reads whether a gate is up, never its level, and the signature
    /// keeps it so.
    pub fn level(&self, root: GateId, down: &dyn Fn(EventId) -> bool) -> Level {
        let mut memo = vec![None; self.gates.len()];
        self.level_in(root, down, &mut memo)
    }

    fn level_in(
        &self,
        id: GateId,
        down: &dyn Fn(EventId) -> bool,
        memo: &mut Vec<Option<Level>>,
    ) -> Level {
        if let Some(v) = memo[id.index()] {
            return v;
        }
        let counts = |members: &[GateId], memo: &mut Vec<Option<Level>>| {
            let levels: Vec<Level> = members
                .iter()
                .map(|&g| self.level_in(g, down, memo))
                .collect();
            let at_least = |l: Level| levels.iter().filter(|&&x| l <= x).count();
            (at_least(Level::Up), at_least(Level::Degraded))
        };
        let capped = |k: u32, spare: u32, (up, degraded): (usize, usize)| {
            if (k + spare) as usize <= up {
                Level::Up
            } else if k as usize <= degraded {
                Level::Degraded
            } else {
                Level::Down
            }
        };
        let v = match &self.gates[id.index()] {
            Gate::Event(e) => {
                if down(*e) {
                    Level::Down
                } else {
                    Level::Up
                }
            }
            Gate::And(edges) => edges.iter().fold(Level::Up, |meet, e| {
                let level = self.level_in(e.gate, down, memo);
                meet.min(if e.soft { level.softened() } else { level })
            }),
            Gate::AtLeast { k, spare, of } => capped(*k, *spare, counts(of, memo)),
            Gate::Failover {
                k, spare, members, ..
            } => capped(*k, *spare, counts(members, memo)),
        };
        memo[id.index()] = Some(v);
        v
    }

    /// Every gate reachable from `root` through what `mode` reads, children before parents.
    pub fn reach(&self, root: GateId, mode: Mode) -> Vec<GateId> {
        let mut seen = vec![false; self.gates.len()];
        let mut order = Vec::new();
        self.visit(root, mode, &mut seen, &mut order);
        order
    }

    fn visit(&self, id: GateId, mode: Mode, seen: &mut Vec<bool>, order: &mut Vec<GateId>) {
        if std::mem::replace(&mut seen[id.index()], true) {
            return;
        }
        match &self.gates[id.index()] {
            Gate::Event(_) => {}
            Gate::And(edges) => {
                for g in self.read(edges, mode) {
                    self.visit(g, mode, seen, order);
                }
            }
            Gate::AtLeast { of, .. } => {
                for &g in of {
                    self.visit(g, mode, seen, order);
                }
            }
            Gate::Failover { members, .. } => {
                for &g in members {
                    self.visit(g, mode, seen, order);
                }
            }
        }
        order.push(id);
    }

    /// The basic events the gate structurally depends on in `mode`, in that mode's event order.
    pub fn support(&self, root: GateId, mode: Mode) -> Vec<EventId> {
        let mut events: Vec<EventId> = self
            .reach(root, mode)
            .into_iter()
            .filter_map(|g| match self.gates[g.index()] {
                Gate::Event(e) => Some(e),
                _ => None,
            })
            .collect();
        events.sort_by_key(|e| self.event_rank[mode.index()][e.index()]);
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

/// The gates and events of one circuit, shared by equal gates.
#[derive(Default)]
struct Arena {
    gates: Vec<Gate>,
    dedupe: HashMap<Gate, GateId>,
    events: Vec<Basic>,
    event_ids: HashMap<Basic, EventId>,
}

impl Arena {
    fn intern(&mut self, gate: Gate) -> GateId {
        if let Some(&id) = self.dedupe.get(&gate) {
            return id;
        }
        let id = GateId(self.gates.len() as u32);
        self.gates.push(gate.clone());
        self.dedupe.insert(gate, id);
        id
    }

    fn event(&mut self, b: Basic) -> GateId {
        let id = match self.event_ids.get(&b) {
            Some(&id) => id,
            None => {
                let id = EventId(self.events.len() as u32);
                self.events.push(b);
                self.event_ids.insert(b, id);
                id
            }
        };
        self.intern(Gate::Event(id))
    }

    fn and(&mut self, mut of: Vec<Edge>) -> GateId {
        // Hard sorts before soft, so a target both ways keeps its hard edge.
        of.sort_by_key(|e| (e.gate, e.soft));
        of.dedup_by_key(|e| e.gate);
        self.intern(Gate::And(of))
    }

    /// Up when at least one of `of` is. No path, no gate that is up.
    fn any(&mut self, mut of: Vec<GateId>) -> GateId {
        of.sort();
        of.dedup();
        self.intern(Gate::AtLeast { k: 1, spare: 0, of })
    }
}

/// A gate of the whole circuit and the gate of the Core-only circuit it reads as.
#[derive(Clone, Copy)]
struct Pair {
    full: GateId,
    core: GateId,
}

struct Builder<'m> {
    model: &'m Model,
    basis: Basis,
    /// Whether a soft `requires` is built. In the first pass it is not, and `full` is `core`.
    soft: bool,
    core: Arena,
    full: Arena,
    roots: HashMap<Node, Pair>,
    core_of: HashMap<GateId, GateId>,
}

impl Builder<'_> {
    fn pair(&mut self, full: GateId, core: GateId) -> Pair {
        self.core_of.insert(full, core);
        Pair { full, core }
    }

    fn event(&mut self, b: Basic) -> Pair {
        let (full, core) = (self.full.event(b), self.core.event(b));
        self.pair(full, core)
    }

    fn and(&mut self, of: Vec<(Pair, bool)>) -> Pair {
        let core = (of.iter().filter(|(_, soft)| !soft))
            .map(|(p, _)| Edge::hard(p.core))
            .collect();
        let full = of
            .iter()
            .map(|(p, soft)| Edge {
                gate: p.full,
                soft: *soft,
            })
            .collect();
        let (full, core) = (self.full.and(full), self.core.and(core));
        self.pair(full, core)
    }

    fn all(&mut self, of: Vec<Pair>) -> Pair {
        self.and(of.into_iter().map(|p| (p, false)).collect())
    }

    fn any(&mut self, of: Vec<Pair>) -> Pair {
        let full = self.full.any(of.iter().map(|p| p.full).collect());
        let core = self.core.any(of.iter().map(|p| p.core).collect());
        self.pair(full, core)
    }

    fn members(&mut self, gate: impl Fn(Vec<GateId>) -> Gate, of: Vec<Pair>) -> Pair {
        let full = self.full.intern(gate(of.iter().map(|p| p.full).collect()));
        let core = self.core.intern(gate(of.iter().map(|p| p.core).collect()));
        self.pair(full, core)
    }

    fn deps(&mut self, requires: &[Dep]) -> Vec<(Pair, bool)> {
        let mut edges = Vec::new();
        for d in requires {
            if !d.soft || self.soft {
                edges.push((self.up(d.target.node()), d.soft));
            }
        }
        edges
    }

    /// Under `--basis sla` a component or role with an `sla` is one basic event: the contract
    /// covers its members and its placement, but not what it requires.
    fn collapsed(&self, n: Node) -> bool {
        self.basis == Basis::Sla && covered_by_contract(self.model, n).is_some()
    }

    fn up(&mut self, n: Node) -> Pair {
        if let Some(&g) = self.roots.get(&n) {
            return g;
        }
        let model = self.model;
        let collapsed = self.collapsed(n);
        let gate = match n {
            Node::Domain(d) => {
                let dom = model.domain(d);
                let mut of = vec![self.event(Basic::Domain(d))];
                of.extend(dom.parents.iter().map(|&p| self.up(Node::Domain(p))));
                self.all(of)
            }
            Node::Component(c) => {
                let comp = model.component(c);
                let mut of = vec![(self.event(Basic::Component(c)), false)];
                if !collapsed {
                    of.extend(
                        comp.placed
                            .iter()
                            .map(|&d| (self.up(Node::Domain(d)), false)),
                    );
                }
                of.extend(self.deps(&comp.requires));
                self.and(of)
            }
            Node::Role(r) => {
                let role = model.role(r);
                let mut of = if collapsed {
                    vec![(self.event(Basic::Role(r)), false)]
                } else {
                    let members: Vec<Pair> = role
                        .members
                        .iter()
                        .map(|&c| self.up(Node::Component(c)))
                        .collect();
                    // `check` leaves no role with `degradedBelow` under its `needs`.
                    let spare = role
                        .degraded_below
                        .map_or(0, |d| d.members.saturating_sub(role.needs));
                    let gate = match role.primaries.first() {
                        Some(p) if role.failover => {
                            let primary = role
                                .members
                                .iter()
                                .position(|m| m == p)
                                .expect("a primary is a member");
                            self.members(
                                |members| Gate::Failover {
                                    role: r,
                                    k: role.needs,
                                    spare,
                                    members,
                                    primary,
                                },
                                members,
                            )
                        }
                        _ => self.members(
                            |of| Gate::AtLeast {
                                k: role.needs,
                                spare,
                                of,
                            },
                            members,
                        ),
                    };
                    vec![(gate, false)]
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
                self.all(of)
            }
            Node::Link(l) => {
                let link = model.link(l);
                let mut of = vec![self.event(Basic::Link(l))];
                if !collapsed {
                    of.extend(link.placed.iter().map(|&d| self.up(Node::Domain(d))));
                }
                self.all(of)
            }
            Node::Flow(f) => {
                // Up when some path is up. Paths share networks, hops and domains, so the
                // paths are gates over the same events, never probabilities to multiply.
                let paths: Vec<Pair> = model
                    .flow(f)
                    .paths
                    .iter()
                    .map(|path| {
                        let of = path.elements().map(|e| self.up(e)).collect();
                        self.all(of)
                    })
                    .collect();
                self.any(paths)
            }
            Node::Scenario(_) => unreachable!("scenarios have no gate"),
            Node::Firewall(_) => unreachable!("firewalls have no gate"),
        };
        self.roots.insert(n, gate);
        gate
    }
}

#[cfg(test)]
mod level_oracle;

#[cfg(test)]
mod tests {
    use super::*;

    /// splitmix64: a seeded stream, so a failing circuit replays from its seed.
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

        /// Between `lo` and `hi` distinct values from `0..bound`, in a drawn order.
        fn distinct(&mut self, lo: usize, hi: usize, bound: usize) -> Vec<usize> {
            let n = self.between(lo, hi);
            let mut pool: Vec<usize> = (0..bound).collect();
            let mut out = Vec::new();
            for _ in 0..n {
                out.push(pool.remove(self.between(0, pool.len() - 1)));
            }
            out
        }
    }

    /// A random circuit built gate by gate, never through a model: events first, then gates
    /// over earlier ones. `AtLeast` takes `spare` 0 and above, `Failover` is `spare` 0 as in Lean.
    fn random_circuit(seed: u64) -> (Circuit, usize) {
        let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5eed);
        let n_events = rng.between(2, 5);
        let mut gates: Vec<Gate> = (0..n_events as u32)
            .map(|e| Gate::Event(EventId(e)))
            .collect();
        for _ in 0..rng.between(3, 8) {
            let below = gates.len();
            let gate = match rng.between(0, 3) {
                0 => {
                    let mut edges: Vec<Edge> = rng
                        .distinct(1, below.min(3), below)
                        .into_iter()
                        .map(|g| Edge {
                            gate: GateId(g as u32),
                            soft: rng.between(0, 2) == 0,
                        })
                        .collect();
                    edges.sort_by_key(|e| e.gate);
                    Gate::And(edges)
                }
                1 | 2 => {
                    let of: Vec<GateId> = rng
                        .distinct(1, below.min(4), below)
                        .into_iter()
                        .map(|g| GateId(g as u32))
                        .collect();
                    Gate::AtLeast {
                        k: rng.between(0, of.len()) as u32,
                        spare: rng.between(0, 2) as u32,
                        of,
                    }
                }
                _ => {
                    let members: Vec<GateId> = rng
                        .distinct(2, below.min(4), below)
                        .into_iter()
                        .map(|g| GateId(g as u32))
                        .collect();
                    Gate::Failover {
                        role: RoleId(0),
                        k: rng.between(1, members.len()) as u32,
                        spare: 0,
                        members,
                        primary: 0,
                    }
                }
            };
            gates.push(gate);
        }
        let circuit = Circuit::from_gates(gates, n_events);
        (circuit, n_events)
    }

    const SEEDS: u64 = 400;

    /// Lean `degraded_le_level_iff` and `level_eq_up_iff`, on every gate under every failure set.
    #[test]
    fn level_is_the_core_function_and_the_full_function() {
        let (mut degraded, mut up, mut down) = (0, 0, 0);
        for seed in 0..SEEDS {
            let (c, n_events) = random_circuit(seed);
            for mask in 0u32..1 << n_events {
                let failed = |e: EventId| mask >> e.0 & 1 == 1;
                for g in (0..c.gates.len() as u32).map(GateId) {
                    let level = c.level(g, &failed);
                    let ctx = format!("seed {seed} gate {g:?} mask {mask:b}");
                    assert_eq!(
                        level >= Level::Degraded,
                        c.eval(g, Mode::Core, &failed, None),
                        "{ctx}"
                    );
                    assert_eq!(
                        level == Level::Up,
                        c.eval(g, Mode::Full, &failed, None),
                        "{ctx}"
                    );
                    match level {
                        Level::Down => down += 1,
                        Level::Degraded => degraded += 1,
                        Level::Up => up += 1,
                    }
                }
            }
        }
        assert!(
            down > 1000 && degraded > 1000 && up > 1000,
            "every level is drawn: down {down} degraded {degraded} up {up}"
        );
    }

    /// Lean `level_mono`: one more failed event never raises a gate's level.
    #[test]
    fn a_failure_never_raises_the_level() {
        for seed in 0..SEEDS {
            let (c, n_events) = random_circuit(seed);
            for mask in 0u32..1 << n_events {
                for extra in 0..n_events {
                    let (before, after) = (mask, mask | 1 << extra);
                    for g in (0..c.gates.len() as u32).map(GateId) {
                        let at = |m: u32| c.level(g, &|e: EventId| m >> e.0 & 1 == 1);
                        assert!(
                            at(after) <= at(before),
                            "seed {seed} gate {g:?} {before:b} -> {after:b}"
                        );
                    }
                }
            }
        }
    }
}
