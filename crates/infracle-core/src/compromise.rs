//! Compromise resilience (docs/compromise.md): how many components an attacker must take over
//! to connect to a target, as exact minimal compromise sets.
//!
//! The attacker stands on positions: the network it starts on, a component it took over, or a
//! relay it sends requests through. From a position it connects to a component when the route
//! tables carry packets from a network of the position to one of the component's, and one of
//! the component's firewalls admits the position. Every element is up. Routes come from
//! [`crate::network::reaching`]; nothing here reads a route table.

use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::model::*;
use crate::network::{ancestors_or_self, reaching};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The largest minimal compromise set listed when nothing asks for another.
pub const DEFAULT_MAX_SET: usize = 3;

/// Who opens a connection: the attacker on its starting network, or a component, which is a
/// taken-over component or a relay passing a request on in its own name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Actor {
    Network(NetworkId),
    Component(ComponentId),
}

/// The sources a relay that keeps the source (`keepsSource`) carries to what it forwards to:
/// whoever connected to it, and what that one carried. Empty for any other position.
type Kept = BTreeSet<Actor>;

/// Where the attacker stands.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Position {
    Origin(NetworkId),
    /// A component the attacker took over: it connects anywhere the routes and firewalls let
    /// the component.
    Owned(ComponentId),
    /// A relay the attacker sends requests through: it connects only to the members of the
    /// roles it forwards to, and a firewall there admits it or one of the sources it kept.
    Relay(ComponentId, Kept),
}

/// The minimal compromise sets of one `resistsCompromise`.
#[derive(Clone, Debug)]
pub struct CompromiseReport {
    /// The index of the check in `model.compromise`.
    pub check: usize,
    /// The largest set searched: `--max-set`, or `n` when it is larger.
    pub limit: usize,
    /// Every minimal compromise set of at most `limit` components, by size and then by
    /// name; each set's components by name. The empty set, when there is one, is the only set.
    pub sets: Vec<Vec<ComponentId>>,
    pub verdict: CompromiseVerdict,
}

/// The verdict of one `resistsCompromise`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompromiseVerdict {
    /// No minimal set has `n` components or fewer.
    Met,
    Unmet,
    /// Nothing is known about reaching the target: it (every member, for a role) attaches to
    /// no network, so no route reaches it, and a model that forgot `attaches` is not called
    /// safe.
    NotDecided(&'static str),
}

/// Why a check whose target is on no network is not decided.
pub const NO_NETWORK: &str = "the target attaches to no network";
/// Why a check whose origin reaches nothing is not decided (docs/compromise.md, S2a): the routes
/// carry the attacker to no component, firewalls aside.
pub const NO_REACH: &str = "the origin reaches no component";

/// The connections of one model, worked out once and kept.
pub struct Attack<'m> {
    model: &'m Model,
    /// For each destination network, the networks the routes carry packets to it from.
    reach: HashMap<NetworkId, HashSet<NetworkId>>,
    routes: HashMap<(Actor, ComponentId), bool>,
    admits: HashMap<(Actor, ComponentId), bool>,
}

impl<'m> Attack<'m> {
    pub fn new(model: &'m Model) -> Self {
        Attack {
            model,
            reach: HashMap::new(),
            routes: HashMap::new(),
            admits: HashMap::new(),
        }
    }

    /// Every check's report, in the order of `model.compromise`.
    pub fn reports(&mut self, max_set: usize) -> Vec<CompromiseReport> {
        (0..self.model.compromise.len())
            .map(|i| self.report(i, max_set))
            .collect()
    }

    /// The minimal compromise sets of one check, up to `max(max_set, n)` components.
    pub fn report(&mut self, check: usize, max_set: usize) -> CompromiseReport {
        let c = &self.model.compromise[check];
        let (target, origin, n) = (c.target, c.origin, c.n as usize);
        let limit = max_set.max(n);
        let model = self.model;
        let members: Vec<ComponentId> = match target {
            Asset::Component(c) => vec![c],
            Asset::Role(r) => model.role(r).members.clone(),
        };
        if members
            .iter()
            .all(|&m| model.component(m).attaches.is_empty())
        {
            return CompromiseReport {
                check,
                limit,
                sets: Vec::new(),
                verdict: CompromiseVerdict::NotDecided(NO_NETWORK),
            };
        }
        let everyone = 0..model.components.len() as u32;
        if !everyone
            .map(ComponentId)
            .any(|x| self.routes_carry(Actor::Network(origin), x))
        {
            return CompromiseReport {
                check,
                limit,
                sets: Vec::new(),
                verdict: CompromiseVerdict::NotDecided(NO_REACH),
            };
        }
        let sets = self.minimal_sets(target, origin, limit);
        let verdict = if sets.iter().all(|s| s.len() > n) {
            CompromiseVerdict::Met
        } else {
            CompromiseVerdict::Unmet
        };
        CompromiseReport {
            check,
            limit,
            sets,
            verdict,
        }
    }

    /// The `Unguarded` and `Untyped` warnings, for the components the attacker of some check can
    /// connect to, allowed to take over anything: `Unguarded` for a compromisable one with no
    /// firewall, `Untyped` for one with no `type` and no `compromisable`. One per component and
    /// code, in declaration order, `Unguarded` first.
    pub fn unguarded(&mut self) -> Vec<Diagnostic> {
        let model = self.model;
        let origins: BTreeSet<NetworkId> = model.compromise.iter().map(|c| c.origin).collect();
        let all: HashSet<ComponentId> = self.compromisable().collect();
        let mut found: BTreeSet<ComponentId> = BTreeSet::new();
        let mut untyped: BTreeSet<ComponentId> = BTreeSet::new();
        for origin in origins {
            for p in self.closure(origin, &all) {
                let (actor, pool, kept) = self.pool(&p);
                let own = self.own(&p);
                for x in pool {
                    let comp = model.component(x);
                    if Actor::Component(x) == actor
                        || !(comp.untyped || comp.guarded_by.is_empty() && comp.compromisable)
                        || !self.can_connect(actor, own, kept, x)
                    {
                        continue;
                    }
                    if comp.untyped {
                        untyped.insert(x);
                    } else {
                        found.insert(x);
                    }
                }
            }
        }
        found
            .into_iter()
            .map(|x| {
                let comp = model.component(x);
                Diagnostic::new(
                    Code::Unguarded,
                    comp.span,
                    format!(
                        "`{}` has no `guardedBy`: anyone the routes carry can connect to it",
                        comp.name
                    ),
                )
            })
            .chain(untyped.into_iter().map(|x| {
                let comp = model.component(x);
                Diagnostic::new(
                    Code::Untyped,
                    comp.span,
                    format!(
                        "`{}` has no `type` and no `compromisable`, and the attacker can connect \
                         to it: it is counted as one that cannot be taken over",
                        comp.name
                    ),
                )
            }))
            .collect()
    }

    /// The components an attacker can take over: the compromisable ones.
    fn compromisable(&self) -> impl Iterator<Item = ComponentId> + 'm {
        let model = self.model;
        (0..model.components.len() as u32)
            .map(ComponentId)
            .filter(move |&c| model.component(c).compromisable)
    }

    fn minimal_sets(
        &mut self,
        target: Asset,
        origin: NetworkId,
        limit: usize,
    ) -> Vec<Vec<ComponentId>> {
        let model = self.model;
        // A component never taken over when everything may be is in no minimal set: removing
        // it from a set leaves what the attacker reaches unchanged.
        let all: HashSet<ComponentId> = self.compromisable().collect();
        let mut candidates: Vec<ComponentId> = self
            .closure(origin, &all)
            .into_iter()
            .filter_map(|p| match p {
                Position::Owned(c) => Some(c),
                _ => None,
            })
            .collect();
        candidates.sort_by(|a, b| model.component(*a).name.cmp(&model.component(*b).name));
        let mut found: Vec<Vec<ComponentId>> = Vec::new();
        for size in 0..=limit.min(candidates.len()) {
            let mut chosen = Vec::with_capacity(size);
            self.subsets(
                &candidates,
                0,
                size,
                &mut chosen,
                &mut found,
                target,
                origin,
            );
        }
        let name = |c: &ComponentId| model.component(*c).name.as_str();
        for set in &mut found {
            set.sort_by(|a, b| name(a).cmp(name(b)));
        }
        found.sort_by(|a, b| {
            a.len()
                .cmp(&b.len())
                .then_with(|| a.iter().map(name).cmp(b.iter().map(name)))
        });
        found
    }

    /// Tries every set of `size` components from `candidates[from..]` added to `chosen`, in
    /// order, skipping those that hold a set already found.
    #[allow(clippy::too_many_arguments)]
    fn subsets(
        &mut self,
        candidates: &[ComponentId],
        from: usize,
        size: usize,
        chosen: &mut Vec<ComponentId>,
        found: &mut Vec<Vec<ComponentId>>,
        target: Asset,
        origin: NetworkId,
    ) {
        if chosen.len() == size {
            if found.iter().any(|f| f.iter().all(|c| chosen.contains(c))) {
                return;
            }
            let allowed: HashSet<ComponentId> = chosen.iter().copied().collect();
            let positions = self.closure(origin, &allowed);
            if positions.iter().any(|p| self.hits(p, target)) {
                found.push(chosen.clone());
            }
            return;
        }
        for i in from..candidates.len() {
            if candidates.len() - i < size - chosen.len() {
                break;
            }
            chosen.push(candidates[i]);
            self.subsets(candidates, i + 1, size, chosen, found, target, origin);
            chosen.pop();
        }
    }

    /// Every position the attacker reaches from `origin` when it may take over exactly the
    /// components of `allowed`. Relays are passed through any number of times.
    fn closure(&mut self, origin: NetworkId, allowed: &HashSet<ComponentId>) -> Vec<Position> {
        let start = Position::Origin(origin);
        let mut seen: HashSet<Position> = HashSet::from([start.clone()]);
        let mut order = vec![start.clone()];
        let mut stack = vec![start];
        while let Some(p) = stack.pop() {
            for next in self.moves(&p) {
                if let Position::Owned(c) = next {
                    if !allowed.contains(&c) {
                        continue;
                    }
                }
                if seen.insert(next.clone()) {
                    order.push(next.clone());
                    stack.push(next);
                }
            }
        }
        order
    }

    /// Who connects from a position, to which components it may try, and the sources it kept.
    fn pool<'p>(&self, p: &'p Position) -> (Actor, Vec<ComponentId>, &'p Kept) {
        static NONE: Kept = BTreeSet::new();
        let model = self.model;
        let everyone = || {
            (0..model.components.len() as u32)
                .map(ComponentId)
                .collect()
        };
        match p {
            Position::Origin(n) => (Actor::Network(*n), everyone(), &NONE),
            Position::Owned(c) => (Actor::Component(*c), everyone(), &NONE),
            Position::Relay(c, kept) => (
                Actor::Component(*c),
                model
                    .component(*c)
                    .forwards_to
                    .iter()
                    .flat_map(|&r| model.role(r).members.iter().copied())
                    .collect(),
                kept,
            ),
        }
    }

    /// Where the attacker can go from `p`: through a relay it connects to, at no cost, and
    /// into a compromisable component it connects to, at the cost of taking it over.
    fn moves(&mut self, p: &Position) -> Vec<Position> {
        let model = self.model;
        let (actor, pool, kept) = self.pool(p);
        let own = self.own(p);
        let mut out = Vec::new();
        for x in pool {
            if Actor::Component(x) == actor || !self.can_connect(actor, own, kept, x) {
                continue;
            }
            let comp = model.component(x);
            if !comp.forwards_to.is_empty() {
                // A relay that keeps the source, or passes it through, carries whoever connected
                // to it, and what that one carried; any other relay carries nothing.
                let carried = if comp.keeps_source || comp.passthrough {
                    let mut carried = kept.clone();
                    carried.insert(actor);
                    carried
                } else {
                    Kept::new()
                };
                out.push(Position::Relay(x, carried));
            }
            if comp.compromisable {
                out.push(Position::Owned(x));
            }
        }
        out
    }

    /// Whether the attacker at `p` connects to the target: to any member, for a role.
    fn hits(&mut self, p: &Position, target: Asset) -> bool {
        let model = self.model;
        let members: Vec<ComponentId> = match target {
            Asset::Component(c) => vec![c],
            Asset::Role(r) => model.role(r).members.clone(),
        };
        let (actor, pool, kept) = self.pool(p);
        let own = self.own(p);
        members
            .into_iter()
            .any(|m| pool.contains(&m) && self.can_connect(actor, own, kept, m))
    }

    /// Whether a firewall sees the actor of `p` as the source of what it sends: always, but for
    /// a passthrough relay, which never puts its own address on a packet (docs/compromise.md,
    /// S2b, `passthrough`).
    fn own(&self, p: &Position) -> bool {
        match p {
            Position::Relay(c, _) => !self.model.component(*c).passthrough,
            Position::Origin(_) | Position::Owned(_) => true,
        }
    }

    /// The routes carry `actor`'s packets to `x`, and `x`'s firewalls admit `actor` (when `own`,
    /// it is the source firewalls see) or one of the sources `kept` that a relay `actor` kept
    /// (docs/compromise.md, S2a, `keepsSource`; S2b, `passthrough`).
    fn can_connect(&mut self, actor: Actor, own: bool, kept: &Kept, x: ComponentId) -> bool {
        self.routes_carry(actor, x)
            && (own && self.admitted(x, actor) || kept.iter().any(|&k| self.admitted(x, k)))
    }

    fn admitted(&mut self, x: ComponentId, actor: Actor) -> bool {
        if let Some(&hit) = self.admits.get(&(actor, x)) {
            return hit;
        }
        let ok = self.admits(x, actor);
        self.admits.insert((actor, x), ok);
        ok
    }

    fn networks_of(&self, actor: Actor) -> Vec<NetworkId> {
        match actor {
            Actor::Network(n) => vec![n],
            Actor::Component(c) => self.model.component(c).attaches.clone(),
        }
    }

    fn routes_carry(&mut self, actor: Actor, x: ComponentId) -> bool {
        if let Some(&hit) = self.routes.get(&(actor, x)) {
            return hit;
        }
        let model = self.model;
        let from = self.networks_of(actor);
        let ok = model.component(x).attaches.iter().any(|&d| {
            let reach = self.reach.entry(d).or_insert_with(|| reaching(model, d));
            from.iter().any(|s| reach.contains(s))
        });
        self.routes.insert((actor, x), ok);
        ok
    }

    /// No firewall guards `x`, or one of them admits `actor` (docs/compromise.md, 発信元の許し方).
    fn admits(&self, x: ComponentId, actor: Actor) -> bool {
        let model = self.model;
        let guards = &model.component(x).guarded_by;
        if guards.is_empty() {
            return true;
        }
        let on: Vec<NetworkId> = self
            .networks_of(actor)
            .into_iter()
            .flat_map(|n| ancestors_or_self(model, n))
            .collect();
        guards.iter().any(|&f| {
            let fw = model.firewall(f);
            fw.allows_all
                || fw.allows.iter().any(|source| match (*source, actor) {
                    (Source::Network(n), _) => on.contains(&n),
                    (Source::Component(c), Actor::Component(p)) => c == p,
                    (Source::Firewall(g), Actor::Component(p)) => {
                        model.component(p).guarded_by.contains(&g)
                    }
                    (_, Actor::Network(_)) => false,
                })
        })
    }
}
