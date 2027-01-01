//! `can(...).during(S)` (docs/permission-questions.md, Decision 5): what an operator still uses while a scenario
//! lasts. A set needs its `requires`, a secret that is read on the way and each key have to be up, a login needs a
//! route that is up and ends at a component that is up, and nobody sends from a place that is down.
//!
//! **What is up is what `survives` reads:** the gates of [`Circuit`], with [`stopped_events`] down. The one
//! difference is what a leaf gives. There it is a boolean; here it is a literal, since some of it nobody knows.
//! The basis is the estimate, because a contract under `--basis sla` hides the zone a component is in. The mode is
//! the core function: what is degraded serves, and one more failure never brings anything up.

use super::*;
use crate::circuit::{Circuit, During, Mode, ReadCore};
use crate::diag::{Code, Diagnostic};
use crate::loss::stopped_events;
use crate::network::find_paths;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// A scenario as the checks that are `.during` it read it.
struct Plan {
    scenario: ScenarioId,
    circuit: Circuit,
    stopped: Vec<Basic>,
    /// What it names and the language does not let it stop.
    eventless: Vec<Basic>,
}

impl Plan {
    fn names(&self, b: Basic) -> bool {
        self.stopped.contains(&b) || self.eventless.contains(&b)
    }
}

/// The scenarios of a model, each worked out once.
#[derive(Default)]
pub(in crate::permissions) struct Plans(HashMap<ScenarioId, Rc<Plan>>);

impl Plans {
    pub(super) fn outage(&mut self, m: &Model, during: Option<ScenarioId>) -> Option<Outage> {
        let scenario = during?;
        let plan = self.0.entry(scenario).or_insert_with(|| {
            let is = m.scenario(scenario);
            let all = (0..m.components.len() as u32).map(ComponentId);
            let stopped = stopped_events(m, is);
            let apart = |&c: &ComponentId| crate::placements::tells_apart(m, c, &stopped);
            let during = During {
                named: is.eventless.clone(),
                unseen: all.clone().filter(|&c| needs_unseen(m, c)).collect(),
                scattered: all.filter(apart).collect(),
            };
            Rc::new(Plan {
                scenario,
                circuit: Circuit::build_during(m, &during),
                stopped,
                eventless: is.eventless.clone(),
            })
        });
        Some(Outage::new(plan.clone(), false))
    }
}

/// Whether the import wrote `c` and nobody says all that it needs: a state shows some of what a component
/// requires (the import writes that), and not that this is all. An `override` of the field does, and so does an
/// empty list, which no import writes.
fn needs_unseen(m: &Model, c: ComponentId) -> bool {
    let comp = m.component(c);
    let said = comp.requires_nothing || m.is_overridden(comp.span, "requires");
    generated(&comp.terraform, comp.marked) && !said
}

/// How a login at one place gets to a component.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Way {
    to: ComponentId,
    /// The model proves the route when nothing is down.
    proven: bool,
    /// A route to one of its networks is up, and one to each of them.
    some: Lit,
    all: Lit,
}

/// What of one check is up.
pub(super) struct Outage {
    plan: Rc<Plan>,
    /// Whether what the scenario stops is a doubt ([`Doubt::Down`]) instead of down: to say what it takes to
    /// make an `unmet` work.
    suppose: bool,
    /// What is taken to be up for now, whatever the scenario does.
    standing: Vec<Basic>,
    gates: HashMap<GateId, Lit>,
    nodes: HashMap<Node, Lit>,
    usable: FxMap<usize, Lit>,
    /// By deed, component, whether by a login, and whether the check asks about it.
    takes: FxMap<(Action, ComponentId, bool, bool), Lit>,
    /// Per group: that somebody sends from there, and the ways of a login.
    sends: Vec<Lit>,
    ways: Vec<Vec<Way>>,
    /// Each set that does something to a component, and whether the check asks about it.
    acts: BTreeSet<(usize, ComponentId, bool)>,
    /// What the scenario names that something read here depends on.
    read: BTreeSet<Basic>,
}

impl Outage {
    fn new(plan: Rc<Plan>, suppose: bool) -> Outage {
        Outage {
            plan,
            suppose,
            standing: Vec::new(),
            gates: HashMap::new(),
            nodes: HashMap::new(),
            usable: Default::default(),
            takes: Default::default(),
            sends: Vec::new(),
            ways: Vec::new(),
            acts: BTreeSet::new(),
            read: BTreeSet::new(),
        }
    }
}

/// Reads the gates into literals.
struct Leaves<'a, 'm> {
    ask: &'a mut Ask<'m>,
    plan: &'a Plan,
    suppose: bool,
}

impl ReadCore for Leaves<'_, '_> {
    type Value = Lit;

    fn event(&mut self, e: EventId) -> Lit {
        if let Some(c) = self.plan.circuit.unseen(e) {
            return self.ask.settled(Doubt::Needs(c));
        }
        if let Some(c) = self.plan.circuit.scattered(e) {
            return self.ask.settled(Doubt::Placed(c));
        }
        let b = self.plan.circuit.event_node(e);
        let standing = self.ask.outage.as_ref().map(|o| &o.standing);
        if standing.is_some_and(|all| all.contains(&b)) {
            return self.ask.f.truth();
        }
        if self.plan.stopped.contains(&b) {
            return match self.suppose {
                true => self.ask.settled(Doubt::Down(b)),
                false => self.ask.f.falsity(),
            };
        }
        if self.plan.eventless.contains(&b) {
            return self.ask.settled(Doubt::Eventless(b));
        }
        self.ask.f.truth()
    }

    fn at_least(&mut self, k: usize, of: Vec<Lit>) -> Lit {
        self.ask.f.at_least(k, of)
    }
}

impl<'m> Ask<'m> {
    fn supposes(&self) -> bool {
        self.outage.as_ref().is_some_and(|o| o.suppose)
    }

    /// That `n` is up while the scenario lasts.
    fn up(&mut self, n: Node) -> Lit {
        self.notice(n);
        self.read(n)
    }

    /// Notes what the scenario does to `n`, which the check reads or is about.
    fn notice(&mut self, n: Node) {
        if let Some(o) = &mut self.outage {
            let c = &o.plan.circuit;
            let support = c.support(c.root(n), Mode::Core).into_iter();
            // Where such a component is decides whether the scenario stops it.
            let touched = |&e: &EventId| o.plan.names(c.event_node(e)) || c.scattered(e).is_some();
            o.read
                .extend(support.filter(touched).map(|e| c.event_node(e)));
        }
    }

    /// [`Ask::up`] without the note.
    fn read(&mut self, n: Node) -> Lit {
        let Some(o) = &mut self.outage else {
            return self.f.truth();
        };
        if let Some(&l) = o.nodes.get(&n) {
            return l;
        }
        let (plan, suppose) = (o.plan.clone(), o.suppose);
        let mut gates = std::mem::take(&mut o.gates);
        let mut leaves = Leaves {
            ask: self,
            plan: &plan,
            suppose,
        };
        let l = plan
            .circuit
            .read_core(plan.circuit.root(n), &mut leaves, &mut gates);
        let o = self.outage.as_mut().expect("it was there");
        o.gates = gates;
        o.nodes.insert(n, l);
        l
    }

    /// That what set `s` needs is up, so that it can be used. One that the user wrote without `requires` is
    /// taken at its word, with a warning ([`warnings`]). For one that the import wrote nobody has said a word:
    /// a state does not show how its holder signs in.
    pub(super) fn usable(&mut self, s: usize) -> Lit {
        let Some(o) = &self.outage else {
            return self.f.truth();
        };
        if let Some(&l) = o.usable.get(&s) {
            return l;
        }
        let m = self.m;
        let l = match &m.permission_sets[s].requires {
            None if generated(&m.permission_sets[s].terraform, m.permission_sets[s].marked) => {
                self.settled(Doubt::Requires(PermissionSetId(s as u32)))
            }
            None => self.f.truth(),
            Some(all) => {
                let all = all.iter().map(|t| self.up(t.node())).collect();
                self.f.and(all)
            }
        };
        let o = self.outage.as_mut().expect("it was there");
        o.usable.insert(s, l);
        l
    }

    /// Whether [`Ask::usable`] holds in the model of the last query.
    pub(super) fn is_usable(&self, s: usize) -> bool {
        match &self.outage {
            None => true,
            Some(o) => o.usable.get(&s).is_some_and(|&l| self.f.value(l)),
        }
    }

    /// That the subject can do anything at all: a component runs, and one that is on networks has one left to
    /// send from.
    pub(super) fn stands(&mut self) -> Lit {
        let Holder::Component(c) = self.subject else {
            return self.f.truth();
        };
        if self.outage.is_none() {
            return self.f.truth();
        }
        let up = self.up(Node::Component(c));
        let on = &self.m.component(c).attaches;
        if on.is_unwritten() {
            return up;
        }
        let mut nets = Vec::new();
        for &n in on.widest() {
            let up = self.up(Node::Network(n));
            nets.push(match on.uncertain().contains(&n) {
                false => up,
                true => {
                    let there = self.settled(Doubt::On(c, n));
                    self.f.both(up, there)
                }
            });
        }
        let sends = self.f.or(nets);
        self.f.both(up, sends)
    }

    /// That the data of `c` can be decrypted and encrypted: its keys are up, and so are the keys of those. Each
    /// key that the data may be under counts, whoever has to hold it.
    fn decrypts(&mut self, c: ComponentId) -> Lit {
        let keys = &self.m.component(c).encrypted_with;
        let callers = keys.iter().filter(|k| k.caller).count();
        let mut up = Vec::new();
        for k in keys {
            let (key, own) = (self.up(Node::Component(k.key)), self.decrypts(k.key));
            up.push(self.f.both(key, own));
        }
        if callers == 0 || callers == keys.len() {
            return self.f.and(up);
        }
        // The data may be under the one kind of key alone, or the other (`Mixed` in `core.infra`).
        let mut all = vec![self.f.or(up.clone())];
        for (k, up) in keys.iter().zip(up) {
            if up != self.f.truth() {
                let other = self.settled(Doubt::OtherKey(c, k.key));
                all.push(self.f.either(up, other));
            }
        }
        self.f.and(all)
    }

    /// That `c` lets `a` be done to it, as far as what is down goes. `aim`: the check asks about it, and does not
    /// only read it on the way.
    pub(super) fn takes(&mut self, a: Action, c: ComponentId, by_login: bool, aim: bool) -> Lit {
        let Some(o) = &self.outage else {
            return self.f.truth();
        };
        let key = (a, c, by_login, aim);
        if let Some(&l) = o.takes.get(&key) {
            return l;
        }
        let mut all = Vec::new();
        if a != Action::Delete {
            all.push(self.decrypts(c));
        }
        let up = self.up(Node::Component(c));
        // A login ends at the component itself, and what is read on the way has to be there. A deed by the API of
        // the provider is done to one that is down as well when it is deleted (Decision 5: the target need not be
        // up); whether its data can be read or written then, the model does not say.
        all.push(match aim && !by_login {
            false => up,
            true if a == Action::Delete || up == self.f.truth() => self.f.truth(),
            // One that may be up rests on that.
            true if up != self.f.falsity() && !self.supposes() => up,
            true => {
                let answers = self.settled(Doubt::Answers(c));
                self.f.either(up, answers)
            }
        });
        let l = self.f.and(all);
        let o = self.outage.as_mut().expect("it was there");
        o.takes.insert(key, l);
        l
    }

    /// Whether [`Ask::takes`] holds in the model of the last query.
    pub(super) fn is_taken(&self, a: Action, c: ComponentId, by_login: bool, aim: bool) -> bool {
        match &self.outage {
            None => true,
            Some(o) => {
                let l = o.takes.get(&(a, c, by_login, aim));
                l.is_some_and(|&l| self.f.value(l))
            }
        }
    }

    /// Notes that set `s` does something to `c`.
    pub(super) fn acts(&mut self, s: usize, c: ComponentId, aim: bool) {
        if let Some(o) = &mut self.outage {
            o.acts.insert((s, c, aim));
        }
    }

    /// That somebody sends from the places of `g`.
    pub(super) fn sends(&self, g: usize) -> Lit {
        match &self.outage {
            None => self.f.truth(),
            Some(o) => o.sends[g],
        }
    }

    /// Notes what is up of a group: what [`Ask::at`] gave for its places, of which `entered` are the components
    /// that a login surely gets to when nothing is down. Returns those it surely gets to.
    pub(super) fn group_is(
        &mut self,
        sends: Lit,
        ways: Vec<Way>,
        entered: &[ComponentId],
    ) -> Vec<ComponentId> {
        let Some(o) = &mut self.outage else {
            return entered.to_vec();
        };
        let truth = self.f.truth();
        let sure = ways.iter().filter(|w| w.proven && w.all == truth);
        let sure = sure.map(|w| w.to).collect();
        o.sends.push(sends);
        o.ways.push(ways);
        sure
    }

    /// Whether somebody sends from `place`, and how a login gets from there to each of `acted`, those of `proven`
    /// surely when nothing is down.
    pub(super) fn at(
        &mut self,
        place: Position,
        acted: &[ComponentId],
        proven: &[ComponentId],
    ) -> (Lit, Vec<Way>) {
        let truth = self.f.truth();
        if self.outage.is_none() {
            return (truth, Vec::new());
        }
        let sends = match (place, self.asked_from) {
            (Position::Network(n), Some(_)) => self.up(Node::Network(n)),
            _ => truth,
        };
        let mut ways = Vec::new();
        for &to in acted {
            let proven = proven.contains(&to);
            let (some, all) = match place {
                Position::Network(n) => self.routes(n, to),
                Position::Elsewhere => (truth, truth),
            };
            ways.push(Way {
                to,
                proven,
                some,
                all,
            });
        }
        (sends, ways)
    }

    /// That a route from `n` is up to one of the networks of `c`, and to each of them. A component that is on no
    /// network needs none. Where the model has no route at all, none is cut: the check does not know the way with
    /// everything up either.
    ///
    /// Without `.from` nobody asks about `n` by name, and one that is down is not where somebody sits. It is taken
    /// to stand, with what it stands on: to leave the place out, or to ask of it what the check asks when nothing
    /// is down, would let one more failure raise a verdict.
    fn routes(&mut self, n: NetworkId, c: ComponentId) -> (Lit, Lit) {
        let Some(o) = self.outage.as_mut().filter(|_| self.asked_from.is_none()) else {
            return self.routes_from(n, c);
        };
        let circuit = &o.plan.circuit;
        let under = circuit.support(circuit.root(Node::Network(n)), Mode::Core);
        let under = under.into_iter().map(|e| circuit.event_node(e));
        o.standing = under.filter(|&b| o.plan.names(b)).collect();
        if o.standing.is_empty() {
            return self.routes_from(n, c);
        }
        let read = (std::mem::take(&mut o.gates), std::mem::take(&mut o.nodes));
        let found = self.routes_from(n, c);
        let o = self.outage.as_mut().expect("it was there");
        o.standing.clear();
        (o.gates, o.nodes) = read;
        found
    }

    fn routes_from(&mut self, n: NetworkId, c: ComponentId) -> (Lit, Lit) {
        let (truth, falsity) = (self.f.truth(), self.f.falsity());
        let m = self.m;
        let on = &m.component(c).attaches;
        if on.is_unwritten() {
            return (truth, truth);
        }
        let (mut up, mut known) = (Vec::new(), false);
        // A way over an attachment that may be missing is not proven ([`Attack::surely_connects`]).
        for &d in on.widest() {
            let ends = (Endpoint::Network(n), Endpoint::Network(d));
            let found = find_paths(m, ends.0, ends.1, Reading::Widest);
            known |= !found.paths.is_empty();
            let mut any = Vec::new();
            for path in &found.paths {
                let all = path.elements().map(|e| self.up(e)).collect();
                any.push(self.f.and(all));
            }
            // Of more paths than are followed, one that was not may be up.
            if found.over_limit || found.over_budget {
                any.push(self.settled(Doubt::Route(c)));
            }
            up.push(self.f.or(any));
        }
        match known {
            true => (self.f.or(up.clone()), self.f.and(up)),
            false => (truth, falsity),
        }
    }

    /// That a login at the places of `g` gets to `c`: by a route that is up, to each of its networks when the
    /// model proves them. `None` without `.during`.
    pub(super) fn gets_to(&mut self, g: usize, c: ComponentId) -> Option<Lit> {
        let way = *self.way_to(g, c)?;
        let falsity = self.f.falsity();
        if way.some == falsity {
            return Some(falsity);
        }
        if way.proven && way.all == self.f.truth() {
            return Some(way.all);
        }
        let doubt = self.settled(Doubt::Route(c));
        let open = self.f.both(way.some, doubt);
        Some(match way.proven {
            true => self.f.either(way.all, open),
            false => open,
        })
    }

    fn way_to(&self, g: usize, c: ComponentId) -> Option<&Way> {
        let o = self.outage.as_ref()?;
        let way = o.ways[g].iter().find(|w| w.to == c);
        Some(way.expect("a login acts on what `acted` lists"))
    }

    /// Whether a login at the places of `g` surely gets to `c` in the model of the last query.
    pub(super) fn is_there(&self, g: usize, c: ComponentId) -> bool {
        match self.way_to(g, c) {
            None => self.entered[g].contains(&c),
            Some(way) => way.proven && self.f.value(way.all),
        }
    }

    /// The same check with a doubt for each thing that the scenario stops.
    fn supposing(&self) -> Result<Option<Ask<'m>>, Stopped> {
        let Some(o) = &self.outage else {
            return Ok(None);
        };
        let outage = Outage::new(o.plan.clone(), true);
        let mut other = Ask::new(
            self.m,
            self.places.clone(),
            self.check,
            Some(outage),
            false,
            &self.stop,
        );
        other.build()?;
        Ok(Some(other))
    }

    /// Why the subject does not do `targets`, by their places in the check, from `places`, when it is that
    /// something is down: what, of which nothing can be left out, and the way once it is up. `None` when he would
    /// not with everything up either.
    pub(super) fn cut_by(
        &self,
        targets: &[usize],
        places: &[Position],
    ) -> Result<Option<(String, Vec<String>)>, Stopped> {
        let Some(mut other) = self.supposing()? else {
            return Ok(None);
        };
        let at: Vec<usize> = (0..other.groups.len())
            .filter(|&g| other.groups[g].places.iter().any(|p| places.contains(p)))
            .collect();
        let goals = at.iter().flat_map(|&g| {
            let site = &other.sites[g];
            targets.iter().map(|&i| site.goals[i])
        });
        let goals: Vec<Lit> = goals.collect();
        let all: Vec<(Doubt, Lit)> = other.doubts.clone();
        let is_down = |d: &Doubt| matches!(d, Doubt::Down(_));
        let mut open: Vec<Lit> = goals.clone();
        open.extend(all.iter().filter(|(d, _)| !is_down(d)).map(|&(_, l)| l));
        let mut down: Vec<(Doubt, Lit)> = all.iter().filter(|(d, _)| is_down(d)).copied().collect();
        let asked = |f: &mut Formula<Batsat>, given: &[Lit], up: &[(Doubt, Lit)]| {
            let stay = all.iter().filter(|x| is_down(&x.0) && !up.contains(x));
            let lits = given.iter().copied().chain(up.iter().map(|&(_, l)| l));
            let lits: Vec<Lit> = lits.chain(stay.map(|&(_, l)| -l)).collect();
            let asked = f.and(lits);
            f.query(asked, "it works once some of what is down is up")
        };
        if !asked(&mut other.f, &open, &down)? {
            return Ok(None);
        }
        for d in down.clone() {
            let rest: Vec<(Doubt, Lit)> = down.iter().copied().filter(|x| *x != d).collect();
            if asked(&mut other.f, &open, &rest)? {
                down = rest;
            }
        }
        let mut names: Vec<&str> = down
            .iter()
            .filter_map(|(d, _)| match d {
                Doubt::Down(b) => Some(self.m.basic_name(*b)),
                _ => None,
            })
            .collect();
        names.sort_unstable();
        let is = if names.len() == 1 { "is" } else { "are" };
        let what = format!("{} {is} down", names.join(", "));
        // The way is only told when it rests on nothing else.
        let mut sure = goals;
        sure.extend(
            all.iter()
                .filter(|(d, _)| !is_down(d))
                .map(|&(d, l)| match d {
                    Doubt::Taken(_) => l,
                    _ => -l,
                }),
        );
        sure.extend(other.homes.iter().map(|(_, all)| all[1].1));
        let way = match asked(&mut other.f, &sure, &down)? {
            true => other.way(at[0]),
            false => Vec::new(),
        };
        Ok(Some((what, way)))
    }

    /// [`Ask::build`] without the formula: only what may be held at each place and which steps lead there, for the
    /// warnings, which `check` and the editor show without a verdict.
    fn survey(&mut self) {
        let m = self.m;
        let f = self.f.falsity();
        let n = m.permission_sets.len();
        let start = self.start();
        let unlocking = (0..m.components.len() as u32).map(ComponentId);
        let unlocking: Vec<ComponentId> = unlocking
            .filter(|&c| !m.component(c).unlocks.is_empty())
            .collect();
        for g in 0..self.groups.len() {
            // By set, whether it is held other than by a login alone.
            let mut held: BTreeMap<usize, bool> = BTreeMap::new();
            let mut steps: BTreeMap<usize, Vec<(usize, Lit)>> = BTreeMap::new();
            let begun = (0..n).filter(|&s| start[s].any != f);
            let mut todo: Vec<(usize, bool)> = begun.map(|s| (s, true)).collect();
            while let Some((s, plain)) = todo.pop() {
                if held.get(&s).is_some_and(|&had| had || !plain) {
                    continue;
                }
                held.insert(s, plain);
                let to = steps.entry(s).or_insert_with(|| {
                    let mut to = Vec::new();
                    for t in (0..n).filter(|&t| t != s) {
                        let step = self.assumes(g, s, t);
                        if step != f && self.usable(t) != f {
                            to.push((t, step));
                        }
                    }
                    to
                });
                todo.extend(to.iter().map(|&(t, _)| (t, plain)));
                for &c in &unlocking {
                    if self.may_do(g, s, plain, Action::Read, c, false) {
                        for &t in &m.component(c).unlocks {
                            if self.placed(t.index()) != f && self.usable(t.index()) != f {
                                todo.push((t.index(), false));
                            }
                        }
                    }
                }
                for target in self.targets.clone() {
                    if let Target::Component(a, c) = target {
                        self.may_do(g, s, plain, a, c, true);
                    }
                }
            }
            self.sites.push(Site {
                steps,
                held: held.into_keys().collect(),
                goals: Vec::new(),
            });
        }
    }

    /// Whether set `s` may do `a` to `c`, held by a login alone or not.
    fn may_do(
        &mut self,
        g: usize,
        s: usize,
        plain: bool,
        a: Action,
        c: ComponentId,
        aim: bool,
    ) -> bool {
        let f = self.f.falsity();
        if self.does(g, s, a, c) == f {
            return false;
        }
        self.acts(s, c, aim);
        (plain || self.enters(g, c) != f) && self.takes(a, c, !plain, aim) != f
    }

    /// The sets on a way from the subject to what the check asks about, by the rights they are given.
    fn on_the_way(&self) -> BTreeSet<usize> {
        let Some(o) = &self.outage else {
            return BTreeSet::new();
        };
        let m = self.m;
        let mut out: BTreeSet<usize> = o
            .acts
            .iter()
            .filter(|(_, _, aim)| *aim)
            .map(|&(s, ..)| s)
            .collect();
        out.extend(self.targets.iter().filter_map(|t| match t {
            Target::Set(t) => Some(t.index()),
            Target::Component(..) => None,
        }));
        // Back from there, each set once: a chain of sets is as long as the model.
        let mut before: HashMap<usize, Vec<usize>> = HashMap::new();
        for (&s, all) in self.sites.iter().flat_map(|site| &site.steps) {
            for (t, _) in all {
                before.entry(*t).or_default().push(s);
            }
        }
        for &(s, c, _) in o.acts.iter().filter(|(_, _, aim)| !aim) {
            for t in &m.component(c).unlocks {
                before.entry(t.index()).or_default().push(s);
            }
        }
        let mut todo: Vec<usize> = out.iter().copied().collect();
        while let Some(t) = todo.pop() {
            for &s in before.get(&t).into_iter().flatten() {
                if out.insert(s) {
                    todo.push(s);
                }
            }
        }
        out.retain(|&s| {
            let held = |site: &Site| site.held.contains(&s);
            self.sites.iter().any(held)
        });
        out
    }
}

/// `RequiresMissing`: a set on the way of a `can(...).during(S)` that does not say what it needs. And
/// `VacuousScenario`: a check whose scenario touches nothing it reads, and that rests on no needs left unsaid.
pub(crate) fn warnings(m: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if m.can.iter().all(|c| c.during.is_none()) {
        return out;
    }
    let mut attack = Attack::new(m);
    let mut plans = Plans::default();
    let mut unwritten: BTreeSet<usize> = BTreeSet::new();
    for check in m.can.iter().filter(|c| c.during.is_some()) {
        let places = Rc::new(Places::new(m, &mut attack, check));
        let outage = plans.outage(m, check.during);
        let mut ask = Ask::new(m, places, check, outage, false, &Stop::never());
        if ask.targets.is_empty() {
            continue;
        }
        ask.survey();
        let missing = ask.on_the_way().into_iter();
        let missing = missing.filter(|&s| m.permission_sets[s].requires.is_none());
        // One that the import wrote is a doubt of the verdict, which names it.
        let (unsaid, open): (Vec<usize>, Vec<usize>) = missing.partition(|&s| {
            let set = &m.permission_sets[s];
            generated(&set.terraform, set.marked)
        });
        unwritten.extend(open);
        // What nobody said that a part needs may be what the scenario stops.
        let needs = |(d, _): &(Doubt, Lit)| matches!(d, Doubt::Needs(_));
        if !unsaid.is_empty() || ask.doubts.iter().any(needs) {
            continue;
        }
        // What a set needs and this check does not is what a check of a set that needs nothing is about.
        let sets = m.permission_sets.iter();
        let needed = sets.flat_map(|s| s.requires.iter().flatten());
        let needed = needed.map(|t| t.node());
        let keys = m.components.iter().flat_map(|c| &c.encrypted_with);
        let secrets = (0..m.components.len() as u32).map(ComponentId);
        let secrets = secrets.filter(|&c| !m.component(c).unlocks.is_empty());
        let read = keys.map(|k| k.key).chain(secrets).map(Node::Component);
        for n in needed.chain(read).collect::<Vec<Node>>() {
            ask.notice(n);
        }
        let o = ask.outage.as_ref().expect("the check is `.during` one");
        if o.read.is_empty() {
            out.push(Diagnostic::new(
                Code::VacuousScenario,
                check.span,
                format!(
                    "scenario `{}` stops nothing that this check or a permission set needs, and no secret or key, so the check answers as without `.during`",
                    m.scenario(o.plan.scenario).name
                ),
            ));
        }
    }
    for s in unwritten {
        let set = &m.permission_sets[s];
        out.push(Diagnostic::new(
            Code::RequiresMissing,
            set.span,
            format!(
                "permission set `{}` does not say what has to be up to use it, so `can(...).during(...)` reads it as usable whatever is down; write `requires: [...]`, or `requires: []` when it needs nothing",
                set.name
            ),
        ));
    }
    out
}
