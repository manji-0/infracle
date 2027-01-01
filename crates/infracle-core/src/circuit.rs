//! The gate DAG every check reads. One circuit exists per basis, and a [`Mode`] picks how it is
//! read. Its shape is the `Circuit` of `proofs/lean`.
//!
//! Static checks read a [`Gate::Failover`] as `k-of-n` over its members, except that a
//! primary that still serves, degraded, keeps the role from `Full` (docs/degraded.md). The
//! temporal explorer reads it from role state instead, through the `role_override` of
//! [`Circuit::eval`].

use crate::check::Checked;
use crate::ids::*;
use crate::model::{Dep, Hold, Model, Node, Replication};
use crate::num::Ratio;
use std::collections::{HashMap, HashSet};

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
    /// `AtLeast { k, spare, of: members }` in `Core`. `serving` indexes the members that
    /// serve: a failover role's primary, the `primary` members of a role that switches, or
    /// every member (docs/transitions.md); the others are spares. In `Full` each serving member
    /// must also be fully up while it serves: up in `Core` and not in `Full`, it serves
    /// degraded and the idle spares do not lift the role (audit H1). `untimed` marks a gate with
    /// no switchover to count and no [`RoleOverride`]: the copy read at a time past the
    /// switchover (docs/delayed.md), or what the members of a role under contract require.
    Failover {
        role: RoleId,
        k: u32,
        spare: u32,
        members: Vec<GateId>,
        serving: Vec<usize>,
        untimed: bool,
    },
}

/// What [`Circuit::read_core`] asks of a kind of value.
pub trait ReadCore {
    type Value: Copy;
    /// Whether the event is up.
    fn event(&mut self, e: EventId) -> Self::Value;
    /// Whether at least `k` of `of` are up.
    fn at_least(&mut self, k: usize, of: Vec<Self::Value>) -> Self::Value;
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
    /// See [`During::unseen`].
    unseen: HashMap<EventId, ComponentId>,
    /// See [`During::scattered`].
    scattered: HashMap<EventId, ComponentId>,
}

/// What a circuit that is read while a scenario lasts has besides.
#[derive(Default)]
pub(crate) struct During {
    /// Each is an event of its own too, whatever figures it has: what the scenario names and the language does
    /// not let it stop ([`Scenario::eventless`]).
    pub named: Vec<Basic>,
    /// Components of which nobody says all that they need. What is not said is one more event of each: it does
    /// not come back with the component's own `maxRepair`.
    pub unseen: HashSet<ComponentId>,
    /// Components that the scenario stops in some places of their `oneOf` and not in others. Where
    /// each is, is one more event of it, in place of the domains that not every place is in.
    pub scattered: HashSet<ComponentId>,
}

impl Circuit {
    pub fn build(checked: &Checked, basis: Basis) -> Circuit {
        Circuit::build_unchecked(checked.model, basis)
    }

    /// The model must have no dependency cycle and every failover role one primary. Events
    /// and gates are numbered once, in the order the build first reaches them; every
    /// [`Mode`] reads the same circuit.
    pub(crate) fn build_unchecked(model: &Model, basis: Basis) -> Circuit {
        Circuit::build_for(model, basis, &HashMap::new())
    }

    /// The circuit one user sees: each shards role in `user` is the member that holds the
    /// user (docs/shares.md). A shards role missing from `user` needs every member, which is
    /// what every user at once sees.
    pub(crate) fn build_for(model: &Model, basis: Basis, user: &HashMap<RoleId, Node>) -> Circuit {
        Circuit::build_with(model, basis, user, &During::default())
    }

    /// The circuit that `can(...).during(S)` reads.
    pub(crate) fn build_during(model: &Model, during: &During) -> Circuit {
        Circuit::build_with(model, Basis::Estimate, &HashMap::new(), during)
    }

    fn build_with(
        model: &Model,
        basis: Basis,
        user: &HashMap<RoleId, Node>,
        during: &During,
    ) -> Circuit {
        let mut b = Builder {
            model,
            basis,
            user,
            during,
            arena: Arena::default(),
            roots: HashMap::new(),
            later: HashMap::new(),
        };
        for n in model.nodes() {
            b.up(n);
        }
        Circuit {
            basis,
            gates: b.arena.gates,
            events: b.arena.events,
            event_ids: b.arena.event_ids,
            roots: b.roots,
            unseen: b.arena.unseen,
            scattered: b.arena.scattered,
        }
    }

    /// A circuit of `gates` over the events `0..n_events`, each its own `Domain` event, which
    /// the first `n_events` gates must be and no root names. The tests build circuits gate by
    /// gate, never through a model.
    #[cfg(test)]
    pub(crate) fn from_gates(gates: Vec<Gate>, n_events: usize) -> Circuit {
        let events: Vec<Basic> = (0..n_events as u32)
            .map(|i| Basic::Domain(DomainId(i)))
            .collect();
        Circuit {
            basis: Basis::Estimate,
            gates,
            event_ids: events
                .iter()
                .enumerate()
                .map(|(i, &b)| (b, EventId(i as u32)))
                .collect(),
            events,
            roots: HashMap::new(),
            unseen: HashMap::new(),
            scattered: HashMap::new(),
        }
    }

    pub fn gate(&self, id: GateId) -> &Gate {
        &self.gates[id.index()]
    }

    /// The gate of every node the circuit builds, by node.
    pub fn roots(&self) -> &HashMap<Node, GateId> {
        &self.roots
    }

    pub fn root(&self, node: Node) -> GateId {
        self.roots[&node]
    }

    pub fn event_node(&self, e: EventId) -> Basic {
        self.events[e.index()]
    }

    /// The component of which `e` stands for what nobody says that it needs.
    pub(crate) fn unseen(&self, e: EventId) -> Option<ComponentId> {
        self.unseen.get(&e).copied()
    }

    /// The component that `e` says the place of.
    pub(crate) fn scattered(&self, e: EventId) -> Option<ComponentId> {
        self.scattered.get(&e).copied()
    }

    pub fn event_of(&self, b: Basic) -> Option<EventId> {
        self.event_ids.get(&b).copied()
    }

    /// The gates an `And` reads in `mode`, in gate order.
    pub fn read<'a>(&self, edges: &'a [Edge], mode: Mode) -> impl Iterator<Item = GateId> + 'a {
        edges.iter().filter(move |e| mode.reads(e)).map(|e| e.gate)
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
        let mut memo = vec![[None; 2]; self.gates.len()];
        self.eval_in(root, mode, down, role_override, &mut memo)
    }

    /// `memo` holds a gate's value in each mode: `Full` reads a primary in `Core` too.
    fn eval_in(
        &self,
        id: GateId,
        mode: Mode,
        down: &dyn Fn(EventId) -> bool,
        ov: Option<RoleOverride>,
        memo: &mut Vec<[Option<bool>; 2]>,
    ) -> bool {
        if let Some(v) = memo[id.index()][mode as usize] {
            return v;
        }
        let count = |ids: &[GateId], memo: &mut Vec<[Option<bool>; 2]>| {
            ids.iter()
                .filter(|&&g| self.eval_in(g, mode, down, ov, memo))
                .count()
        };
        let v = match &self.gates[id.index()] {
            Gate::Event(e) => !down(*e),
            Gate::And(edges) => self
                .read(edges, mode)
                .all(|g| self.eval_in(g, mode, down, ov, memo)),
            Gate::AtLeast { k, spare, of } => count(of, memo) >= mode.need(*k, *spare),
            Gate::Failover {
                role,
                k,
                spare,
                members,
                serving,
                untimed,
            } => match ov.filter(|_| !untimed).and_then(|f| f(*role)) {
                Some(up) => up,
                None => {
                    count(members, memo) >= mode.need(*k, *spare)
                        && (mode == Mode::Core
                            || serving.iter().all(|&i| {
                                self.eval_in(members[i], Mode::Full, down, ov, memo)
                                    || !self.eval_in(members[i], Mode::Core, down, ov, memo)
                            }))
                }
            },
        };
        memo[id.index()][mode as usize] = Some(v);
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
            // A serving member that serves degraded keeps the role degraded, however many idle
            // spares are up (audit H1). Down, it serves nothing, and the count decides.
            Gate::Failover {
                k,
                spare,
                members,
                serving,
                ..
            } => match capped(*k, *spare, counts(members, memo)) {
                Level::Up
                    if serving
                        .iter()
                        .any(|&i| self.level_in(members[i], down, memo) == Level::Degraded) =>
                {
                    Level::Degraded
                }
                level => level,
            },
        };
        memo[id.index()] = Some(v);
        v
    }

    /// `root` in [`Mode::Core`] over values of any kind: `reader` gives that of an event, and that of a gate
    /// from those of its members. With `bool` it is [`Circuit::eval`] without a [`RoleOverride`]. Core is
    /// the reading that one more failure never raises.
    pub fn read_core<R: ReadCore>(
        &self,
        root: GateId,
        reader: &mut R,
        memo: &mut HashMap<GateId, R::Value>,
    ) -> R::Value {
        if let Some(&v) = memo.get(&root) {
            return v;
        }
        let v = match &self.gates[root.index()] {
            Gate::Event(e) => reader.event(*e),
            Gate::And(edges) => {
                let of: Vec<GateId> = self.read(edges, Mode::Core).collect();
                let of: Vec<R::Value> = of
                    .into_iter()
                    .map(|g| self.read_core(g, reader, memo))
                    .collect();
                reader.at_least(of.len(), of)
            }
            Gate::AtLeast { k, spare, of }
            | Gate::Failover {
                k,
                spare,
                members: of,
                ..
            } => {
                let of = of
                    .iter()
                    .map(|&g| self.read_core(g, reader, memo))
                    .collect();
                reader.at_least(Mode::Core.need(*k, *spare), of)
            }
        };
        memo.insert(root, v);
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

    /// The basic events the gate structurally depends on in `mode`, in event id order.
    pub fn support(&self, root: GateId, mode: Mode) -> Vec<EventId> {
        let mut events: Vec<EventId> = self
            .reach(root, mode)
            .into_iter()
            .filter_map(|g| match self.gates[g.index()] {
                Gate::Event(e) => Some(e),
                _ => None,
            })
            .collect();
        events.sort();
        events
    }

    /// The events `root` reads other than through the gates `cut`.
    pub fn support_without(&self, root: GateId, mode: Mode, cut: &[GateId]) -> Vec<EventId> {
        let mut seen = vec![false; self.gates.len()];
        for g in cut {
            seen[g.index()] = true;
        }
        let mut order = Vec::new();
        self.visit(root, mode, &mut seen, &mut order);
        let mut events: Vec<EventId> = order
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

/// What a contract folds away under `--basis sla`: the placement of a component, a link or a
/// network with an `sla`; the members of a role with one and their placement, but not what
/// the members require.
pub struct Covered {
    pub events: Vec<Basic>,
    pub domains: Vec<DomainId>,
}

/// What `n`'s contract covers. `None` when `n` carries no contract.
pub fn covered_by_contract(model: &Model, n: Node) -> Option<Covered> {
    let placed = |domains: &[DomainId]| Covered {
        events: Vec::new(),
        domains: domains.to_vec(),
    };
    match n {
        Node::Component(c) => {
            let comp = model.component(c);
            comp.figures.sla.is_some().then(|| placed(&comp.placed))
        }
        Node::Role(r) => {
            let role = model.role(r);
            (role.sla.is_some() && model.sla_shortfall(r).is_none()).then(|| Covered {
                events: role.members.iter().map(|&c| Basic::Component(c)).collect(),
                domains: role
                    .members
                    .iter()
                    .flat_map(|&c| model.component(c).placed.iter().copied())
                    .collect(),
            })
        }
        Node::Network(n) => {
            let net = model.network(n);
            net.figures.sla.is_some().then(|| placed(&net.placed))
        }
        Node::Link(l) => {
            let link = model.link(l);
            link.figures.sla.is_some().then(|| placed(&link.placed))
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
    scattered: HashMap<EventId, ComponentId>,
    unseen: HashMap<EventId, ComponentId>,
}

impl Arena {
    /// The event that what nobody says of the needs of `c` is down.
    fn scattered(&mut self, c: ComponentId) -> GateId {
        let e = EventId(self.events.len() as u32);
        self.events.push(Basic::Component(c));
        self.scattered.insert(e, c);
        self.intern(Gate::Event(e))
    }

    fn unseen(&mut self, c: ComponentId) -> GateId {
        let e = EventId(self.events.len() as u32);
        self.events.push(Basic::Component(c));
        self.unseen.insert(e, c);
        self.intern(Gate::Event(e))
    }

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

    fn all(&mut self, of: Vec<GateId>) -> GateId {
        self.and(of.into_iter().map(Edge::hard).collect())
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

/// One circuit of several models that share their ids: the placements of one model. Equal gates
/// and events are one.
pub(crate) struct Circuits {
    basis: Basis,
    arena: Arena,
}

impl Circuits {
    pub fn new(basis: Basis) -> Circuits {
        Circuits {
            basis,
            arena: Arena::default(),
        }
    }

    /// The gate of `node` in `model`, as every user at once sees it.
    pub fn add(&mut self, model: &Model, node: Node) -> GateId {
        let mut b = Builder {
            model,
            basis: self.basis,
            user: &HashMap::new(),
            during: &During::default(),
            arena: std::mem::take(&mut self.arena),
            roots: HashMap::new(),
            later: HashMap::new(),
        };
        let root = b.up(node);
        self.arena = b.arena;
        root
    }

    /// The circuit, which names no root.
    pub fn finish(self) -> Circuit {
        Circuit {
            basis: self.basis,
            gates: self.arena.gates,
            events: self.arena.events,
            event_ids: self.arena.event_ids,
            roots: HashMap::new(),
            unseen: self.arena.unseen,
            scattered: self.arena.scattered,
        }
    }
}

struct Builder<'m> {
    model: &'m Model,
    basis: Basis,
    /// The member of each shards role that holds the user, see [`Circuit::build_for`].
    user: &'m HashMap<RoleId, Node>,
    during: &'m During,
    arena: Arena,
    roots: HashMap<Node, GateId>,
    /// `X@t` for `t > 0`: the node with every event whose `maxRepair` is at most `t` hours
    /// counted as up (docs/delayed.md).
    later: HashMap<(Node, Ratio), GateId>,
}

/// When a node is read: at time 0, or `t` hours after every event failed.
type At<'a> = Option<&'a Ratio>;

impl Builder<'_> {
    /// `soft(X, g)` is a soft edge to `X` and a hard edge to `X@g`; inside `X@t` a grace
    /// reads `max(t, g)`.
    fn deps(&mut self, requires: &[Dep], at: At) -> Vec<Edge> {
        let mut out = Vec::new();
        for d in requires {
            let target = d.target.node();
            let now = self.at(target, at);
            match &d.hold {
                Hold::Hard => out.push(Edge::hard(now)),
                Hold::Soft => out.push(Edge {
                    gate: now,
                    soft: true,
                }),
                Hold::SoftFor(grace) => {
                    let later = match at {
                        Some(t) if t > grace => t,
                        _ => grace,
                    };
                    let later = self.at(target, Some(later));
                    out.push(Edge {
                        gate: now,
                        soft: true,
                    });
                    out.push(Edge::hard(later));
                }
                // Never read while the dependant runs; a role reads it on its spares' path.
                Hold::Start => {}
            }
        }
        out
    }

    /// The event's gate, or a gate that is always up when the event is back by `at`. An event
    /// a contract folds under `--basis sla` stands for its placement too, which its own
    /// `maxRepair` does not bound: it is never back.
    fn event(&mut self, b: Basic, at: At) -> GateId {
        let folded = match b {
            Basic::Component(c) => self.collapsed(Node::Component(c)),
            Basic::Network(n) => self.collapsed(Node::Network(n)),
            Basic::Link(l) => self.collapsed(Node::Link(l)),
            Basic::Role(_) => true,
            Basic::Domain(_) => false,
        };
        let back = |t: &Ratio| {
            !folded
                && self
                    .model
                    .basic_figures(b)
                    .max_repair_hours
                    .is_some_and(|r| &r <= t)
        };
        if at.is_some_and(back) {
            self.arena.all(Vec::new())
        } else {
            self.arena.event(b)
        }
    }

    fn up(&mut self, n: Node) -> GateId {
        self.at(n, None)
    }

    /// Under `--basis sla` a component or role with an `sla` is one basic event: the contract
    /// covers its members and its placement, but not what it requires.
    fn collapsed(&self, n: Node) -> bool {
        self.basis == Basis::Sla && covered_by_contract(self.model, n).is_some()
    }

    fn at(&mut self, n: Node, at: At) -> GateId {
        let memo = match at {
            None => self.roots.get(&n),
            Some(t) => self.later.get(&(n, t.clone())),
        };
        if let Some(&g) = memo {
            return g;
        }
        let model = self.model;
        let collapsed = self.collapsed(n);
        let gate = match n {
            Node::Domain(d) => {
                let dom = model.domain(d);
                let mut of = vec![self.event(Basic::Domain(d), at)];
                of.extend(dom.parents.iter().map(|&p| self.at(Node::Domain(p), at)));
                self.arena.all(of)
            }
            Node::Component(c) => {
                let comp = model.component(c);
                let mut of = vec![Edge::hard(self.event(Basic::Component(c), at))];
                if self.during.unseen.contains(&c) {
                    of.push(Edge::hard(self.arena.unseen(c)));
                }
                let scattered = self.during.scattered.contains(&c);
                if scattered {
                    of.push(Edge::hard(self.arena.scattered(c)));
                }
                if !collapsed {
                    let placed = match scattered {
                        true => crate::placements::sure_domains(model, c),
                        false => comp.placed.clone(),
                    };
                    of.extend(
                        placed
                            .iter()
                            .map(|&d| Edge::hard(self.at(Node::Domain(d), at))),
                    );
                }
                // Read at `t`, a component down at 0 (itself or its placement) is back only if
                // its `start(X)` targets are up at `t` too (docs/transitions.md). At 0 nothing
                // has started again, so no gate reads them.
                let starts: Vec<Node> = comp
                    .requires
                    .iter()
                    .filter(|d| d.hold == Hold::Start)
                    .map(|d| d.target.node())
                    .collect();
                if at.is_some() && !starts.is_empty() {
                    let mut at_zero = vec![self.event(Basic::Component(c), None)];
                    if !collapsed {
                        at_zero.extend(comp.placed.iter().map(|&d| self.at(Node::Domain(d), None)));
                    }
                    let never_down = self.arena.all(at_zero);
                    let targets: Vec<GateId> = starts.into_iter().map(|n| self.at(n, at)).collect();
                    let started = self.arena.all(targets);
                    of.push(Edge::hard(self.arena.any(vec![never_down, started])));
                }
                of.extend(self.deps(&comp.requires, at));
                self.arena.and(of)
            }
            Node::Role(r) => {
                let role = model.role(r);
                // With `"none"` only the primary holds the data, so a standby has nothing to
                // serve and is never promoted (docs/rto.md).
                let alone = role.failover
                    && role
                        .replication
                        .as_ref()
                        .is_some_and(|c| c.mode == Replication::None);
                let mut of = if let Some(&m) = self.user.get(&r) {
                    let mut of = vec![Edge::hard(self.at(m, at))];
                    // A user is served only while more than half of the members are up.
                    if role.majority {
                        let members: Vec<GateId> = role
                            .members
                            .iter()
                            .map(|&c| Node::Component(c))
                            .chain(role.shard_roles.iter().map(|&s| Node::Role(s)))
                            .map(|n| self.at(n, at))
                            .collect();
                        let k = members.len() as u32 / 2 + 1;
                        of.push(Edge::hard(self.arena.intern(Gate::AtLeast {
                            k,
                            spare: 0,
                            of: members,
                        })));
                    }
                    of
                } else if collapsed {
                    // The contract covers the members and their placement, not what they
                    // require: `k` units must still have their `requires` up.
                    let mut of = vec![Edge::hard(self.event(Basic::Role(r), at))];
                    let mut quorum = model.quorum(r);
                    if alone {
                        quorum
                            .units
                            .retain(|unit| unit.contains(&role.primaries[0]));
                    }
                    let requires = quorum
                        .units
                        .iter()
                        .flatten()
                        .any(|&c| !model.component(c).requires.is_empty());
                    if requires {
                        let mut units = Vec::new();
                        for unit in &quorum.units {
                            let mut deps = Vec::new();
                            for &c in unit {
                                deps.extend(self.deps(&model.component(c).requires, at));
                            }
                            units.push(self.arena.and(deps));
                        }
                        // A serving member whose requires are degraded keeps serving degraded.
                        let serving = role.switching().then(|| {
                            quorum
                                .units
                                .iter()
                                .enumerate()
                                .filter(|(_, unit)| unit.iter().any(|c| role.serving().contains(c)))
                                .map(|(i, _)| i)
                                .collect::<Vec<usize>>()
                        });
                        of.push(Edge::hard(self.arena.intern(match serving {
                            Some(serving) => Gate::Failover {
                                role: r,
                                k: quorum.k,
                                spare: 0,
                                members: units,
                                serving,
                                untimed: true,
                            },
                            None => Gate::AtLeast {
                                k: quorum.k,
                                spare: 0,
                                of: units,
                            },
                        })));
                    }
                    of
                } else {
                    // `check` leaves a role that switches one member per unit and `k` its
                    // `needs`: such a role has no `replicas`.
                    let quorum = model.quorum(r);
                    let members: Vec<GateId> = quorum
                        .units
                        .iter()
                        .map(|unit| {
                            let of: Vec<GateId> = unit
                                .iter()
                                .map(|&c| self.at(Node::Component(c), at))
                                .collect();
                            match unit[..] {
                                [_] => of[0],
                                _ => self.arena.all(of),
                            }
                        })
                        .collect();
                    // `check` leaves no role with `degradedBelow` under its `needs`.
                    let spare = role
                        .degraded_below
                        .map_or(0, |d| d.members.saturating_sub(role.needs));
                    // Read at `t`, a switchover no longer than `t` is over: only the count of
                    // members is left (docs/delayed.md).
                    let switched = at
                        .is_some_and(|t| role.switchover_hours.as_ref().is_some_and(|sw| sw <= t));
                    let serving: Vec<GateId> = role
                        .members
                        .iter()
                        .zip(&members)
                        .filter(|(m, _)| role.serving().contains(m))
                        .map(|(_, &g)| g)
                        .collect();
                    let gate = match role.primaries.first() {
                        Some(p) if alone => {
                            members[role
                                .members
                                .iter()
                                .position(|m| m == p)
                                .expect("a primary is a member")]
                        }
                        _ if role.switching() => {
                            let serving = role
                                .members
                                .iter()
                                .enumerate()
                                .filter(|(_, m)| role.serving().contains(m))
                                .map(|(i, _)| i)
                                .collect();
                            self.arena.intern(Gate::Failover {
                                role: r,
                                k: quorum.k,
                                spare,
                                members,
                                serving,
                                untimed: switched,
                            })
                        }
                        _ => self.arena.intern(Gate::AtLeast {
                            k: quorum.k,
                            spare,
                            of: members,
                        }),
                    };
                    // A spare takes over, or a share moves, only while every `start(X)` is up:
                    // with one down the role serves only while its serving members all do
                    // (docs/transitions.md).
                    let starts: Vec<GateId> = role
                        .requires
                        .iter()
                        .filter(|d| d.hold == Hold::Start)
                        .map(|d| d.target.node())
                        .collect::<Vec<_>>()
                        .into_iter()
                        .map(|n| self.at(n, at))
                        .collect();
                    let gate = if starts.is_empty() || !role.switching() {
                        gate
                    } else {
                        let can_switch = self.arena.all(starts);
                        let all_serve = self.arena.all(serving);
                        let either = self.arena.any(vec![can_switch, all_serve]);
                        self.arena.all(vec![gate, either])
                    };
                    vec![Edge::hard(gate)]
                };
                if self.user.contains_key(&r) {
                    // The member roles are what every user at once needs; this user reads
                    // only the member chosen above.
                    let own: Vec<Dep> = role
                        .requires
                        .iter()
                        .filter(|d| !matches!(d.target, crate::model::Target::Role(s) if role.shard_roles.contains(&s)))
                        .cloned()
                        .collect();
                    of.extend(self.deps(&own, at));
                } else {
                    of.extend(self.deps(&role.requires, at));
                }
                self.arena.and(of)
            }
            Node::Service(s) => {
                let of = self.deps(&model.service(s).requires, at);
                self.arena.and(of)
            }
            Node::Network(n) => {
                let net = model.network(n);
                let mut of = Vec::new();
                if net.has_event() || self.during.named.contains(&Basic::Network(n)) {
                    of.push(self.event(Basic::Network(n), at));
                }
                if !collapsed {
                    of.extend(net.placed.iter().map(|&d| self.at(Node::Domain(d), at)));
                }
                // A contract covers the network's placement but not the network it is part of.
                of.extend(net.part_of.map(|p| self.at(Node::Network(p), at)));
                self.arena.all(of)
            }
            Node::Link(l) => {
                let link = model.link(l);
                let mut of = Vec::new();
                if link.has_event() || self.during.named.contains(&Basic::Link(l)) {
                    of.push(self.event(Basic::Link(l), at));
                }
                if !collapsed {
                    of.extend(link.placed.iter().map(|&d| self.at(Node::Domain(d), at)));
                }
                // A link `partOf` a network fails exactly when that network does.
                of.extend(link.part_of.map(|(p, _)| self.at(Node::Network(p), at)));
                self.arena.all(of)
            }
            Node::Flow(f) => {
                // Up when some path is up. Paths share networks, hops and domains, so the
                // paths are gates over the same events, never probabilities to multiply.
                let paths: Vec<GateId> = model
                    .flow(f)
                    .paths
                    .iter()
                    .map(|path| {
                        let of = path.elements().map(|e| self.at(e, at)).collect();
                        self.arena.all(of)
                    })
                    .collect();
                self.arena.any(paths)
            }
            Node::Scenario(_) => unreachable!("scenarios have no gate"),
            Node::Firewall(_) => unreachable!("firewalls have no gate"),
            Node::PermissionSet(_)
            | Node::Account(_)
            | Node::Policy(_)
            | Node::Guardrail(_)
            | Node::UnreadGuardrail(_) => {
                unreachable!("permission sets, accounts, policies and guardrails have no gate")
            }
        };
        match at {
            None => self.roots.insert(n, gate),
            Some(t) => self.later.insert((n, t.clone()), gate),
        };
        gate
    }
}

#[cfg(test)]
mod level_oracle;

#[cfg(test)]
pub(crate) mod random;

#[cfg(test)]
mod tests {
    use super::random::random_circuit;
    use super::*;
    use crate::bdd::Bdd;

    /// Support is the events a mode reads, sorted by event id whatever order the gates list them in.
    #[test]
    fn support_is_per_mode_in_event_id_order() {
        let ev = |i| GateId(i);
        let gates = vec![
            Gate::Event(EventId(0)),
            Gate::Event(EventId(1)),
            Gate::Event(EventId(2)),
            Gate::AtLeast {
                k: 1,
                spare: 0,
                of: vec![ev(2), ev(0)],
            },
            Gate::And(vec![
                Edge {
                    gate: ev(1),
                    soft: true,
                },
                Edge {
                    gate: ev(3),
                    soft: false,
                },
            ]),
        ];
        let c = Circuit::from_gates(gates, 3);
        let ids = |v: Vec<EventId>| v.into_iter().map(|e| e.0).collect::<Vec<_>>();
        assert_eq!(ids(c.support(ev(3), Mode::Full)), [0, 2]);
        assert_eq!(ids(c.support(ev(4), Mode::Core)), [0, 2]);
        assert_eq!(ids(c.support(ev(4), Mode::Full)), [0, 1, 2]);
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

    /// [`Circuit::read_core`] is the core function, on every gate under every failure set.
    #[test]
    fn a_reader_of_booleans_gives_the_core_function() {
        struct Down(u32);
        impl ReadCore for Down {
            type Value = bool;
            fn event(&mut self, e: EventId) -> bool {
                self.0 >> e.0 & 1 == 0
            }
            fn at_least(&mut self, k: usize, of: Vec<bool>) -> bool {
                of.into_iter().filter(|&up| up).count() >= k
            }
        }
        for seed in 0..SEEDS {
            let (c, n_events) = random_circuit(seed);
            for mask in 0u32..1 << n_events {
                let mut memo = HashMap::new();
                for g in (0..c.gates.len() as u32).map(GateId) {
                    let down = |e: EventId| mask >> e.0 & 1 == 1;
                    assert_eq!(
                        c.read_core(g, &mut Down(mask), &mut memo),
                        c.eval(g, Mode::Core, &down, None),
                        "seed {seed} gate {g:?} mask {mask:b}"
                    );
                }
            }
        }
    }

    /// Audit H1 (`avail/p/mask.infra`): P needs `soft(L)`, Q is an idle standby. With L down,
    /// P serves degraded and the role is degraded, however healthy Q is. With P down too, Q
    /// takes over and the role is up again: the one place a failure raises a level.
    #[test]
    fn a_degraded_primary_is_not_hidden_by_an_idle_standby() {
        // Events: 0 L, 1 P, 2 Q.
        let gates = vec![
            Gate::Event(EventId(0)),
            Gate::Event(EventId(1)),
            Gate::Event(EventId(2)),
            Gate::And(vec![
                Edge {
                    gate: GateId(0),
                    soft: true,
                },
                Edge {
                    gate: GateId(1),
                    soft: false,
                },
            ]),
            Gate::Failover {
                role: RoleId(0),
                k: 1,
                spare: 0,
                members: vec![GateId(3), GateId(2)],
                serving: vec![0],
                untimed: false,
            },
        ];
        let c = Circuit::from_gates(gates, 3);
        let role = GateId(4);
        let at = |down: &[u32]| {
            let d = |e: EventId| down.contains(&e.0);
            let mut b = Bdd::new(1000);
            let full = b.from_gate(&c, Mode::Full, role).unwrap();
            let bdd_full = b.eval(full, &|e| !d(e));
            assert_eq!(bdd_full, c.eval(role, Mode::Full, &d, None), "{down:?}");
            (
                c.level(role, &d),
                c.eval(role, Mode::Core, &d, None),
                bdd_full,
            )
        };
        assert_eq!(at(&[]), (Level::Up, true, true));
        assert_eq!(at(&[0]), (Level::Degraded, true, false));
        assert_eq!(at(&[0, 1]), (Level::Up, true, true));
        assert_eq!(at(&[0, 1, 2]), (Level::Down, false, false));
        assert_eq!(at(&[1]), (Level::Up, true, true));
    }

    /// Lean `level_mono`: one more failed event never raises a gate's level from `Down`, and
    /// never raises it at all below no failover gate. Above one, a degraded primary that
    /// stops hands the role to a standby that is up (audit H1).
    #[test]
    fn a_failure_never_raises_the_level() {
        let mut rises = 0;
        for seed in 0..SEEDS {
            let (c, n_events) = random_circuit(seed);
            for g in (0..c.gates.len() as u32).map(GateId) {
                let failover = c
                    .reach(g, Mode::Full)
                    .iter()
                    .any(|&r| matches!(c.gate(r), Gate::Failover { .. }));
                for mask in 0u32..1 << n_events {
                    for extra in 0..n_events {
                        let (before, after) = (mask, mask | 1 << extra);
                        let at = |m: u32| c.level(g, &|e: EventId| m >> e.0 & 1 == 1);
                        let ctx = format!("seed {seed} gate {g:?} {before:b} -> {after:b}");
                        assert!(
                            at(after) == Level::Down || at(before) != Level::Down,
                            "{ctx}"
                        );
                        if at(after) > at(before) {
                            assert!(failover, "{ctx}");
                            rises += 1;
                        }
                    }
                }
            }
        }
        assert!(rises > 50, "{rises} failures raise a level");
    }
}
