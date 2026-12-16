//! Twin classes of users (docs/twin-classes.md): classes whose circuits one renaming of
//! shards' members maps onto each other, so every figure that is a mean over users reads
//! one class of each orbit.

use crate::circuit::{Circuit, Gate};
use crate::ids::{Basic, ComponentId, RoleId};
use crate::model::{Figures, Model, Node, Role};
use std::collections::{HashMap, HashSet};

/// A renaming that swaps the members two classes choose, and with them their roles' members.
/// It is its own inverse; whatever it does not name maps to itself.
#[derive(Clone, Debug, Default)]
pub struct Swap {
    basics: HashMap<Basic, Basic>,
    nodes: HashMap<Node, Node>,
    roles: HashMap<RoleId, RoleId>,
}

impl Swap {
    pub fn basic(&self, b: Basic) -> Basic {
        self.basics.get(&b).copied().unwrap_or(b)
    }

    /// Adds `a ↔ b`, `false` when either is already renamed.
    fn pair(&mut self, a: Node, b: Node) -> bool {
        if self.nodes.contains_key(&a) || self.nodes.contains_key(&b) {
            return false;
        }
        self.nodes.insert(a, b);
        self.nodes.insert(b, a);
        let basic = |n: Node| match n {
            Node::Component(c) => Some(Basic::Component(c)),
            Node::Role(r) => Some(Basic::Role(r)),
            _ => None,
        };
        if let (Some(x), Some(y)) = (basic(a), basic(b)) {
            self.basics.insert(x, y);
            self.basics.insert(y, x);
        }
        if let (Node::Role(x), Node::Role(y)) = (a, b) {
            self.roles.insert(x, y);
            self.roles.insert(y, x);
        }
        true
    }
}

/// The classes of one orbit: `rep` is the first, and each other class with the renaming that
/// maps its circuit onto `rep`'s.
#[derive(Clone, Debug)]
pub struct Orbit {
    pub rep: usize,
    pub others: Vec<(usize, Swap)>,
}

impl Orbit {
    pub fn size(&self) -> usize {
        1 + self.others.len()
    }
}

/// How a circuit's names are read: each as itself or another name, or as no name at all.
trait Renaming {
    fn basic(&self, b: Basic) -> Option<Basic>;
    fn node(&self, n: Node) -> Option<Node>;
    fn role(&self, r: RoleId) -> Option<RoleId>;
}

impl Renaming for Swap {
    fn basic(&self, b: Basic) -> Option<Basic> {
        Some(self.basics.get(&b).copied().unwrap_or(b))
    }
    fn node(&self, n: Node) -> Option<Node> {
        Some(self.nodes.get(&n).copied().unwrap_or(n))
    }
    fn role(&self, r: RoleId) -> Option<RoleId> {
        Some(self.roles.get(&r).copied().unwrap_or(r))
    }
}

/// Every member of a shards role, and every member of a member role, read as no name: what
/// any [`Swap`] can rename. Twins read alike through it.
struct Erase(HashSet<Node>);

impl Erase {
    fn of(model: &Model) -> Erase {
        let mut nodes = HashSet::new();
        for r in model.role_ids().filter(|&r| model.role(r).shards) {
            let role = model.role(r);
            nodes.extend(role.members.iter().map(|&c| Node::Component(c)));
            for &s in &role.shard_roles {
                nodes.insert(Node::Role(s));
                nodes.extend(model.role(s).members.iter().map(|&c| Node::Component(c)));
            }
        }
        Erase(nodes)
    }
}

impl Renaming for Erase {
    fn basic(&self, b: Basic) -> Option<Basic> {
        let n = match b {
            Basic::Component(c) => Node::Component(c),
            Basic::Role(r) => Node::Role(r),
            _ => return Some(b),
        };
        (!self.0.contains(&n)).then_some(b)
    }
    fn node(&self, n: Node) -> Option<Node> {
        (!self.0.contains(&n)).then_some(n)
    }
    fn role(&self, r: RoleId) -> Option<RoleId> {
        (!self.0.contains(&Node::Role(r))).then_some(r)
    }
}

/// The orbits of `classes`, in class order. `circuits(i)` gives class `i`'s circuits: the one
/// its figures read, and under `--basis sla` the one on the estimate basis.
pub fn orbits<'c>(
    model: &Model,
    classes: &[HashMap<RoleId, Node>],
    circuits: impl Fn(usize) -> Vec<&'c Circuit>,
) -> Vec<Orbit> {
    let mut forms = Forms::default();
    let erase = Erase::of(model);
    let mut orbits: Vec<Orbit> = Vec::new();
    // Each representative's circuits read without a renaming, kept for every comparison.
    let mut reps: Vec<Vec<Shape>> = Vec::new();
    // The orbits by the circuits' shapes with every name a swap can rename erased: a class is
    // compared only with the orbits of its own shape, as twins have the same.
    let mut by_erased: HashMap<Vec<Vec<(Option<Node>, u32)>>, Vec<usize>> = HashMap::new();
    for (i, class) in classes.iter().enumerate() {
        let mine = circuits(i);
        let erased: Vec<Vec<(Option<Node>, u32)>> =
            mine.iter().map(|c| key(forms.shape(c, &erase))).collect();
        let near = by_erased.entry(erased).or_default();
        let mut joined = false;
        for &o in near.iter() {
            let (orbit, rep) = (&mut orbits[o], &reps[o]);
            let Some(swap) = swap(model, &classes[orbit.rep], class) else {
                continue;
            };
            let same = mine.len() == rep.len()
                && mine
                    .iter()
                    .zip(rep)
                    .all(|(c, r)| forms.shape(c, &swap) == *r);
            if same {
                orbit.others.push((i, swap));
                joined = true;
                break;
            }
        }
        if !joined {
            near.push(orbits.len());
            reps.push(
                mine.iter()
                    .map(|c| forms.shape(c, &Swap::default()))
                    .collect(),
            );
            orbits.push(Orbit {
                rep: i,
                others: Vec::new(),
            });
        }
    }
    orbits
}

/// The renaming that swaps what class `b` chooses with what class `a` chooses, when every
/// pair it swaps is alike but for names; `None` otherwise.
fn swap(model: &Model, a: &HashMap<RoleId, Node>, b: &HashMap<RoleId, Node>) -> Option<Swap> {
    let mut s = Swap::default();
    let mut shards: Vec<&RoleId> = a.keys().collect();
    shards.sort();
    for r in shards {
        let (x, y) = (a[r], *b.get(r)?);
        if x == y {
            continue;
        }
        match (x, y) {
            (Node::Component(p), Node::Component(q)) => {
                if !alike_figures(model, Basic::Component(p), Basic::Component(q)) {
                    return None;
                }
            }
            (Node::Role(p), Node::Role(q)) => {
                let (rp, rq) = (model.role(p), model.role(q));
                if !alike_roles(rp, rq) || !alike_figures(model, Basic::Role(p), Basic::Role(q)) {
                    return None;
                }
                for (&cp, &cq) in rp.members.iter().zip(&rq.members) {
                    if !alike_figures(model, Basic::Component(cp), Basic::Component(cq))
                        || !s.pair(Node::Component(cp), Node::Component(cq))
                    {
                        return None;
                    }
                }
                // The primaries at the same places among the members.
                let at = |role: &Role, c: &ComponentId| role.members.iter().position(|m| m == c);
                let pp: Vec<_> = rp.primaries.iter().map(|c| at(rp, c)).collect();
                let pq: Vec<_> = rq.primaries.iter().map(|c| at(rq, c)).collect();
                if pp != pq {
                    return None;
                }
            }
            _ => return None,
        }
        if !s.pair(x, y) {
            return None;
        }
    }
    Some(s)
}

fn alike_figures(model: &Model, a: Basic, b: Basic) -> bool {
    let (f, g): (Figures, Figures) = (model.basic_figures(a), model.basic_figures(b));
    f.sla == g.sla
        && f.estimate == g.estimate
        && f.mtbf_hours == g.mtbf_hours
        && f.mttr_hours == g.mttr_hours
        && f.max_repair_hours == g.max_repair_hours
}

/// Every field of a role a figure can read, but its names, its members' names and where it
/// was written. What it requires is compared in the circuit.
fn alike_roles(a: &Role, b: &Role) -> bool {
    a.needs == b.needs
        && a.degraded_below.map(|d| d.members) == b.degraded_below.map(|d| d.members)
        && a.replicas.as_ref().map(|r| (r.count, &r.spread))
            == b.replicas.as_ref().map(|r| (r.count, &r.spread))
        && a.failover == b.failover
        && a.consensus == b.consensus
        && a.shards == b.shards
        && a.shard_roles.is_empty()
        && b.shard_roles.is_empty()
        && a.majority == b.majority
        && a.switchover_hours == b.switchover_hours
        && a.failback_hours == b.failback_hours
        && a.sla == b.sla
        && a.sla_across == b.sla_across
        && a.fencing == b.fencing
        && a.blocks_without_standby == b.blocks_without_standby
        && a.members.len() == b.members.len()
        && a.replication.as_ref().map(|r| &r.mode) == b.replication.as_ref().map(|r| &r.mode)
        && a.backups.is_empty()
        && b.backups.is_empty()
}

/// A gate with its parts replaced by their forms: equal forms are equal gates up to the
/// order of what `And` and `AtLeast` read.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Form {
    Event(Option<Basic>),
    And(Vec<(u32, bool)>),
    AtLeast {
        k: u32,
        spare: u32,
        of: Vec<u32>,
    },
    Failover {
        role: Option<RoleId>,
        k: u32,
        spare: u32,
        members: Vec<u32>,
        serving: Vec<usize>,
        untimed: bool,
    },
}

/// A circuit as the form of each root, by node; the roots of erased nodes as `None`, with
/// their forms in order.
#[derive(PartialEq)]
struct Shape {
    named: HashMap<Node, u32>,
    erased: Vec<u32>,
}

/// A shape as a key: its named roots in an order of their own, and the erased ones.
fn key(s: Shape) -> Vec<(Option<Node>, u32)> {
    let mut named: Vec<(Node, u32)> = s.named.into_iter().collect();
    named.sort_by_key(|&(n, id)| (format!("{n:?}"), id));
    named
        .into_iter()
        .map(|(n, id)| (Some(n), id))
        .chain(s.erased.into_iter().map(|id| (None, id)))
        .collect()
}

/// The forms seen so far, numbered: two circuits read with one table compare by number.
#[derive(Default)]
struct Forms {
    ids: HashMap<Form, u32>,
}

impl Forms {
    fn id(&mut self, f: Form) -> u32 {
        let next = self.ids.len() as u32;
        *self.ids.entry(f).or_insert(next)
    }

    /// The form of every root of `c` read through `swap`, by renamed node.
    fn shape(&mut self, c: &Circuit, swap: &impl Renaming) -> Shape {
        let mut memo: HashMap<u32, u32> = HashMap::new();
        let mut out = Shape {
            named: HashMap::new(),
            erased: Vec::new(),
        };
        for (&node, &root) in c.roots() {
            // Post-order without recursion: a chain of requires can be thousands deep.
            let mut todo = vec![(root, false)];
            while let Some((g, expanded)) = todo.pop() {
                if memo.contains_key(&g.0) {
                    continue;
                }
                let parts = parts(c.gate(g));
                if !expanded {
                    todo.push((g, true));
                    todo.extend(
                        parts
                            .iter()
                            .filter(|p| !memo.contains_key(&p.0))
                            .map(|&p| (p, false)),
                    );
                    continue;
                }
                let of = |p: crate::ids::GateId| memo[&p.0];
                let form = match c.gate(g) {
                    Gate::Event(e) => Form::Event(swap.basic(c.event_node(*e))),
                    Gate::And(edges) => {
                        let mut v: Vec<(u32, bool)> =
                            edges.iter().map(|e| (of(e.gate), e.soft)).collect();
                        v.sort_unstable();
                        Form::And(v)
                    }
                    Gate::AtLeast { k, spare, of: ms } => {
                        let mut v: Vec<u32> = ms.iter().map(|&m| of(m)).collect();
                        v.sort_unstable();
                        Form::AtLeast {
                            k: *k,
                            spare: *spare,
                            of: v,
                        }
                    }
                    Gate::Failover {
                        role,
                        k,
                        spare,
                        members,
                        serving,
                        untimed,
                    } => Form::Failover {
                        role: swap.role(*role),
                        k: *k,
                        spare: *spare,
                        members: members.iter().map(|&m| of(m)).collect(),
                        serving: serving.clone(),
                        untimed: *untimed,
                    },
                };
                let id = self.id(form);
                memo.insert(g.0, id);
            }
            match swap.node(node) {
                Some(n) => {
                    out.named.insert(n, memo[&root.0]);
                }
                None => out.erased.push(memo[&root.0]),
            }
        }
        out.erased.sort_unstable();
        out
    }
}

fn parts(g: &Gate) -> Vec<crate::ids::GateId> {
    match g {
        Gate::Event(_) => Vec::new(),
        Gate::And(edges) => edges.iter().map(|e| e.gate).collect(),
        Gate::AtLeast { of, .. } => of.clone(),
        Gate::Failover { members, .. } => members.clone(),
    }
}
