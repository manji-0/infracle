//! The join of `cannot` and `resistsCompromise` (docs/permission-questions.md, Decisions 9 and 10, Implemented
//! (P52e)): an attacker who connects and exploits, and who uses the permissions of what he takes over.
//!
//! Every rule of the two halves only adds: each turns a set of [`Fact`]s into one more, and none asks for a fact that
//! is missing. So the closure is the least set of facts closed under the rules, and one more hole never takes a fact
//! away. The network half asks [`Attack`] what a position connects to, and nothing here reads a route or a firewall.
//! The permission half asks [`Table`] which statements cover a request, and nothing here reads a document. A condition
//! on the source network is where the halves meet: a request it covers is made from a place the attacker has come to
//! ([`Fact::Place`]), each request from one of its own.
//!
//! The rules are written once per model and grow only by what some attacker comes to with every hole open
//! ([`Rules::grow`]). A check then turns facts on and off over them ([`Run`]), once per set of holes.

use super::each::{components_of, sets_of};
use super::table::{Assume, Parts, Table};
use super::{
    formula, holders, inside, lost_through, runs_code_of, start_sets, CannotVerdict, Object,
    Position as Place,
};
use crate::check::STORES;
use crate::compromise::{unnamed, unsaid, Attack, Kept, Position, NO_REACH};
use crate::ids::*;
use crate::model::*;
use crate::network::sent_from;
use crate::stop::{Stop, Stopped};
use formula::{Batsat, Formula, FxMap, Lit};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

/// One thing the attacker has, or one hole that exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Fact {
    /// He sends packets or messages from this position ([`Rules::positions`]).
    At(u32),
    /// He connects to the component, or a message of his is delivered to it.
    Near(ComponentId),
    /// The component can be exploited: an assumption, which no rule gives.
    Hole(ComponentId),
    /// Anybody may send to the channel, or call the component: an assumption, as a hole is, of what the model leaves
    /// open (docs/callers.md, Decisions 3 and 4).
    Open(ComponentId),
    /// His code runs on the component.
    Owned(ComponentId),
    /// He starts compute of his own, by a `pass`.
    Started,
    /// He sends requests from a place of this class ([`Places`]).
    Place(u32),
    Held(u32),
    /// The set is granted `any("*")` with this scope.
    Granted(u32, u32),
    Revoked(u32),
    /// The policy of the shareable component at this slot is rewritten.
    Opened(u32),
    /// The set may do its plain request of this index ([`super::table::Requests::plain`]).
    May(u32, u32),
    /// The holder, a set or the outsider, may do this request.
    Can(u32, Action, Object),
    /// Somebody of his does the deed to the component.
    Does(Action, ComponentId),
}

/// What a rule says of itself for the chain, beside its head and its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Note {
    None,
    /// The holder does this request.
    Deed(u32, Action, Object),
    /// The policy of the target names the holder, and nothing else lets it in.
    Admitted,
    /// The place of the class that is gained.
    From(Place),
}

struct Rule {
    head: u32,
    body: Vec<u32>,
    note: Note,
}

/// The places a request can come from, by what the conditions of the model say of them.
struct Places {
    /// The class of each network, then of a place that the model does not name.
    of: Vec<u32>,
    /// One place of each class.
    each: Vec<Place>,
    /// By network, those that a request of somebody on it can come from. Empty in a model without a condition,
    /// where no request asks for a place.
    sent: Vec<BTreeSet<NetworkId>>,
}

impl Places {
    fn new(m: &Model) -> Places {
        let own = m.components.iter().filter_map(|c| c.admits.as_ref());
        let named: BTreeSet<NetworkId> = m
            .statements()
            .chain(own.flatten())
            .flat_map(|st| &st.conditions)
            .flat_map(|c| match c {
                Condition::From(n) | Condition::NotFrom(n) => n,
            })
            .copied()
            .collect();
        let networks = (0..m.networks.len() as u32).map(|n| Place::Network(NetworkId(n)));
        let mut classes: HashMap<Vec<bool>, u32> = HashMap::new();
        let mut each = Vec::new();
        let of = networks
            .chain([Place::Elsewhere])
            .map(|p| {
                let inside = named.iter().map(|&n| match p {
                    Place::Network(x) => inside(m, x, n),
                    Place::Elsewhere => false,
                });
                *classes.entry(inside.collect()).or_insert_with(|| {
                    each.push(p);
                    each.len() as u32 - 1
                })
            })
            .collect();
        let sent = match named.is_empty() {
            true => Vec::new(),
            false => sent_from(m),
        };
        Places { of, each, sent }
    }

    fn class(&self, p: Place) -> u32 {
        match p {
            Place::Network(n) => self.of[n.index()],
            Place::Elsewhere => *self.of.last().expect("a place that is not named"),
        }
    }

    /// The classes of the places a request sent on one of `on` can come from, each with one of its places: the
    /// networks themselves first.
    fn from(&self, on: &[NetworkId]) -> Vec<(u32, Place)> {
        if self.sent.is_empty() {
            return Vec::new();
        }
        let through = on.iter().flat_map(|n| &self.sent[n.index()]);
        let mut out: Vec<(u32, Place)> = Vec::new();
        for &n in on.iter().chain(through) {
            let place = Place::Network(n);
            let class = self.class(place);
            if out.iter().all(|&(k, _)| k != class) {
                out.push((class, place));
            }
        }
        out
    }

    /// Every class.
    fn all(&self) -> Vec<(u32, Place)> {
        match self.sent.is_empty() {
            true => Vec::new(),
            false => (0..).zip(self.each.iter().copied()).collect(),
        }
    }
}

/// The deeds that some check, or some other rule, asks about.
struct Wanted {
    read: Vec<bool>,
    write: Vec<bool>,
    delete: Vec<bool>,
    /// The keys that somebody has to use himself, and what they lock.
    locks: Vec<bool>,
    /// By component: what takes its code from it, and what it is a key of.
    runs: Vec<Vec<ComponentId>>,
    keeps: Vec<Vec<ComponentId>>,
}

impl Wanted {
    fn new(m: &Model, attack: &Attack) -> Wanted {
        let n = m.components.len();
        let no = vec![false; n];
        let mut out = Wanted {
            read: no.clone(),
            write: no.clone(),
            delete: no.clone(),
            locks: no,
            runs: vec![Vec::new(); n],
            keeps: vec![Vec::new(); n],
        };
        for (i, c) in m.components.iter().enumerate() {
            let x = ComponentId(i as u32);
            out.read[i] |= !c.unlocks.is_empty();
            out.write[i] |= c.compromisable || attack.is_channel(x);
            for &from in &c.code_from {
                out.write[from.index()] = true;
                out.runs[from.index()].push(x);
            }
            for k in &c.encrypted_with {
                out.keeps[k.key.index()].push(x);
            }
            for k in c.caller_keys() {
                out.locks[i] = true;
                out.locks[k.index()] = true;
            }
        }
        let mut asked: Vec<(Action, ComponentId)> = Vec::new();
        for check in m.cannot.iter().filter(|c| c.footholds.is_some()) {
            for aim in check.goal.aims() {
                if let Aim::Do(deed, data) = aim {
                    let on = components_of(m, data);
                    asked.extend(
                        deed.actions()
                            .iter()
                            .flat_map(|&a| on.iter().map(move |&c| (a, c))),
                    );
                }
            }
        }
        for check in m.compromise.iter().filter(|c| c.permissions) {
            for c in members(m, check.target) {
                asked.extend(Action::DATA.map(|a| (a, c)));
            }
        }
        for (a, c) in asked {
            match a {
                Action::Read => out.read[c.index()] = true,
                Action::Write => {
                    for x in m.code_of(c).into_iter().chain([c]) {
                        out.write[x.index()] = true;
                    }
                }
                _ => {
                    for x in m.keys_of(c).into_iter().chain([c]) {
                        out.delete[x.index()] = true;
                    }
                }
            }
        }
        out
    }

    fn has(&self, a: Action, c: ComponentId) -> bool {
        let i = c.index();
        match a {
            Action::Read => self.read[i] || self.locks[i],
            Action::Write => self.write[i],
            Action::Delete => self.delete[i],
            _ => false,
        }
    }
}

fn members(m: &Model, target: Asset) -> Vec<ComponentId> {
    match target {
        Asset::Component(c) => vec![c],
        Asset::Role(r) => m.flat_members(r),
    }
}

/// By plain request, what it gives.
type Gives = Vec<Vec<(Action, Object)>>;
/// SMT-LIB files: `(name, text)`.
type Files = Vec<(String, String)>;

/// The rules of one model, or of one where some components may be on any network ([`Attack::anywhere`]).
struct Rules<'m> {
    m: &'m Model,
    t: Rc<Table<'m>>,
    attack: Attack<'m>,
    places: Places,
    wanted: Wanted,
    facts: Vec<Fact>,
    ids: FxMap<Fact, u32>,
    rules: Vec<Rule>,
    /// By fact, the rules with it in their body, and those that give it.
    uses: Vec<Vec<u32>>,
    gives_it: Vec<Vec<u32>>,
    /// By fact, whether its rules are written.
    grown: Vec<bool>,
    positions: Vec<Position>,
    position_ids: HashMap<Position, u32>,
    /// Per set, what each of its plain requests gives.
    gives: Vec<Option<Gives>>,
    /// Every fact some attacker asked about comes to with every hole open, and per rule how much of its body is not
    /// among them.
    full: Run,
}

/// Which facts hold, and per rule how many of its body do not.
#[derive(Clone, Default)]
struct Run {
    on: Vec<bool>,
    left: Vec<u32>,
    /// The facts in the order they came on, to be taken back.
    trail: Vec<u32>,
}

impl Run {
    /// Turns on `facts` and all that follows, and returns the first rule that gave each when `by` is there.
    fn add(&mut self, r: &Rules, facts: &[u32], mut by: Option<&mut Vec<Option<u32>>>) {
        let mut next = self.trail.len();
        for &f in facts {
            if !self.on[f as usize] {
                self.on[f as usize] = true;
                self.trail.push(f);
            }
        }
        while let Some(&f) = self.trail.get(next) {
            next += 1;
            for &u in &r.uses[f as usize] {
                self.left[u as usize] -= 1;
                let head = r.rules[u as usize].head;
                if self.left[u as usize] == 0 && !self.on[head as usize] {
                    self.on[head as usize] = true;
                    self.trail.push(head);
                    if let Some(by) = &mut by {
                        by[head as usize] = Some(u);
                    }
                }
            }
        }
    }

    /// Takes back every fact after the first `to`.
    fn undo(&mut self, r: &Rules, to: usize) {
        for f in self.trail.drain(to..) {
            self.on[f as usize] = false;
            for &u in &r.uses[f as usize] {
                self.left[u as usize] += 1;
            }
        }
    }
}

impl<'m> Rules<'m> {
    fn new(t: Rc<Table<'m>>, attack: Attack<'m>) -> Self {
        let m = t.m;
        Rules {
            m,
            t,
            wanted: Wanted::new(m, &attack),
            attack,
            places: Places::new(m),
            facts: Vec::new(),
            ids: Default::default(),
            rules: Vec::new(),
            uses: Vec::new(),
            gives_it: Vec::new(),
            grown: Vec::new(),
            positions: Vec::new(),
            position_ids: HashMap::new(),
            gives: vec![None; m.permission_sets.len()],
            full: Run::default(),
        }
    }

    fn fact(&mut self, f: Fact) -> u32 {
        if let Some(&i) = self.ids.get(&f) {
            return i;
        }
        let i = self.facts.len() as u32;
        self.facts.push(f);
        self.ids.insert(f, i);
        self.uses.push(Vec::new());
        self.gives_it.push(Vec::new());
        self.grown.push(false);
        self.full.on.push(false);
        i
    }

    fn at(&mut self, p: Position) -> Fact {
        let next = self.positions.len() as u32;
        let i = *self.position_ids.entry(p.clone()).or_insert(next);
        if i == next {
            self.positions.push(p);
        }
        Fact::At(i)
    }

    fn rule(&mut self, head: Fact, body: &[Fact], note: Note) {
        let head = self.fact(head);
        let mut body: Vec<u32> = body.iter().map(|&f| self.fact(f)).collect();
        body.sort_unstable();
        body.dedup();
        if body.contains(&head) {
            return;
        }
        let i = self.rules.len() as u32;
        // What has come but is not grown yet is counted when it is.
        let left = body.iter().filter(|&&f| !self.grown[f as usize]).count();
        for &f in &body {
            self.uses[f as usize].push(i);
        }
        self.gives_it[head as usize].push(i);
        self.full.left.push(left as u32);
        self.rules.push(Rule { head, body, note });
        if left == 0 {
            self.come(head);
        }
    }

    fn come(&mut self, f: u32) {
        if !self.full.on[f as usize] {
            self.full.on[f as usize] = true;
            self.full.trail.push(f);
        }
    }

    /// Writes the rules that an attacker who starts with `start` can come to use, with every hole open.
    fn grow(&mut self, start: &[Fact], stop: &Stop) -> Result<Vec<u32>, Stopped> {
        let start: Vec<u32> = start.iter().map(|&f| self.fact(f)).collect();
        let mut next = self.full.trail.len();
        for &f in &start {
            self.come(f);
        }
        while let Some(&f) = self.full.trail.get(next) {
            next += 1;
            self.grown[f as usize] = true;
            if next % 64 == 0 {
                stop.check()?;
            }
            // First the rules that wait for it, then those that begin with it.
            for i in 0..self.uses[f as usize].len() {
                let u = self.uses[f as usize][i] as usize;
                self.full.left[u] -= 1;
                if self.full.left[u] == 0 {
                    self.come(self.rules[u].head);
                }
            }
            self.expand(self.facts[f as usize]);
        }
        Ok(start)
    }

    /// The rules that begin with `f`.
    fn expand(&mut self, f: Fact) {
        let m = self.m;
        match f {
            Fact::At(p) => self.expand_position(f, self.positions[p as usize].clone()),
            Fact::Near(c) if m.component(c).compromisable => {
                let hole = Fact::Hole(c);
                self.rule(Fact::Owned(c), &[f, hole], Note::None);
                // Every hole is open here.
                let hole = self.fact(hole);
                self.come(hole);
            }
            Fact::Open(c) => {
                if m.component(c).senders_unread {
                    let at = self.at(Position::Channel(c));
                    self.rule(at, &[f], Note::None);
                }
                if m.is_called(c) {
                    self.hand_to(f, c);
                }
            }
            Fact::Owned(c) => self.expand_owned(c),
            Fact::Started => {
                for (k, place) in self.places.all() {
                    self.rule(Fact::Place(k), &[f], Note::From(place));
                }
                for n in 0..m.networks.len() as u32 {
                    let at = self.at(Position::Origin(NetworkId(n)));
                    self.rule(at, &[f], Note::None);
                }
                for x in (0..m.components.len() as u32).map(ComponentId) {
                    if self.attack.admits_started(x) {
                        self.rule(Fact::Near(x), &[f], Note::None);
                        if !m.component(x).forwards_to.is_empty() {
                            let relay = self.at(Position::Relay(x, Kept::new()));
                            self.rule(relay, &[f], Note::None);
                        }
                    }
                }
            }
            Fact::Held(s) => self.expand_held(s),
            Fact::Opened(i) => {
                let c = self.t.shareable[i as usize];
                for a in Action::DATA {
                    if self.wanted.has(a, c) {
                        self.request(self.t.outsider() as u32, a, Object::Component(c));
                    }
                }
            }
            Fact::May(s, i) => {
                let gives = self.gives[s as usize].as_ref().expect("a held set");
                for (a, obj) in gives[i as usize].clone() {
                    self.outcome(s, a, obj, f);
                }
            }
            Fact::Can(s, a, obj) => self.outcome(s, a, obj, f),
            Fact::Does(a, c) => self.expand_deed(a, c),
            Fact::Near(_)
            | Fact::Hole(_)
            | Fact::Place(_)
            | Fact::Granted(..)
            | Fact::Revoked(_) => {}
        }
    }

    fn expand_position(&mut self, f: Fact, p: Position) {
        let m = self.m;
        match p {
            Position::Origin(n) => {
                for (k, place) in self.places.from(&[n]) {
                    self.rule(Fact::Place(k), &[f], Note::From(place));
                }
            }
            Position::Owned(_) | Position::Relay(..) => {}
            Position::Channel(ch) => {
                if self.attack.is_run(ch) {
                    self.rule(Fact::Near(ch), &[f], Note::None);
                }
                for x in m
                    .component(ch)
                    .delivers_to
                    .iter()
                    .flat_map(|&r| m.flat_members(r))
                {
                    self.hand_to(f, x);
                }
                return;
            }
        }
        for ch in self.attack.sends(&p) {
            let to = self.at(Position::Channel(ch));
            self.rule(to, &[f], Note::None);
        }
        for x in self.attack.invoked(&p) {
            self.hand_to(f, x);
        }
        for (x, relay) in self.attack.connected(&p) {
            self.rule(Fact::Near(x), &[f], Note::None);
            if let Some(relay) = relay {
                let relay = self.at(relay);
                self.rule(relay, &[f], Note::None);
            }
        }
    }

    /// What it gives that a message of his, or a call, gets to `x`.
    fn hand_to(&mut self, f: Fact, x: ComponentId) {
        if !self.attack.is_channel(x) {
            self.rule(Fact::Near(x), &[f], Note::None);
        }
        if let Some(through) = self.attack.through(x) {
            let to = self.at(through);
            self.rule(to, &[f], Note::None);
        }
    }

    /// What a component gives whose code is the attacker's: its sets, its networks, its connections and messages, and
    /// itself.
    fn expand_owned(&mut self, c: ComponentId) {
        let m = self.m;
        let f = Fact::Owned(c);
        let comp = m.component(c);
        for s in &comp.runs_as {
            self.rule(Fact::Held(s.0), &[f], Note::None);
        }
        // One that names no network may be anywhere.
        let places = match comp.attaches.is_unwritten() {
            true => self.places.all(),
            false => self.places.from(comp.attaches.widest()),
        };
        for (k, place) in places {
            self.rule(Fact::Place(k), &[f], Note::From(place));
        }
        let at = self.at(Position::Owned(c));
        self.rule(at, &[f], Note::None);
        if self.attack.is_channel(c) {
            let at = self.at(Position::Channel(c));
            self.rule(at, &[f], Note::None);
        }
        for a in Action::DATA {
            if self.wanted.has(a, c) {
                self.rule(Fact::Does(a, c), &[f], Note::None);
            }
        }
    }

    /// What follows from a deed on `c`.
    fn expand_deed(&mut self, a: Action, c: ComponentId) {
        let m = self.m;
        let f = Fact::Does(a, c);
        match a {
            Action::Read => {
                for s in &m.component(c).unlocks {
                    self.rule(Fact::Held(s.0), &[f], Note::None);
                }
            }
            Action::Write => {
                for x in self.wanted.runs[c.index()].clone() {
                    if self.wanted.has(a, x) {
                        self.rule(Fact::Does(a, x), &[f], Note::None);
                    }
                }
                if m.component(c).compromisable {
                    self.rule(Fact::Owned(c), &[f], Note::None);
                }
                if self.attack.is_channel(c) {
                    let at = self.at(Position::Channel(c));
                    self.rule(at, &[f], Note::None);
                }
            }
            _ => {
                for x in self.wanted.keeps[c.index()].clone() {
                    if self.wanted.has(a, x) {
                        self.rule(Fact::Does(a, x), &[f], Note::None);
                    }
                }
            }
        }
    }

    /// The requests of set `s` that some rule reads.
    fn asked_of(&self, s: usize) -> Vec<(Action, Object)> {
        let m = self.m;
        let requests = self.t.requests(s);
        let sets = (0..m.permission_sets.len()).flat_map(|t| {
            let obj = Object::Set(PermissionSetId(t as u32));
            let assume = requests.assume[t] != Assume::Never;
            assume
                .then_some((Action::Assume, obj))
                .into_iter()
                .chain([(Action::Pass, obj), (Action::Grant, obj)])
        });
        let accounts =
            (0..m.accounts.len() as u32).map(|x| (Action::Grant, Object::Account(AccountId(x))));
        let layers = (0..self.t.layers()).map(|l| (Action::Revoke, self.t.layer_object(l)));
        let shared = self
            .t
            .shareable
            .iter()
            .map(|&c| (Action::Grant, Object::Component(c)));
        let deeds = (0..m.components.len() as u32).flat_map(|c| {
            let c = ComponentId(c);
            Action::DATA
                .into_iter()
                .filter(move |&a| self.wanted.has(a, c))
                .map(move |a| (a, Object::Component(c)))
        });
        sets.chain(accounts)
            .chain(layers)
            .chain(shared)
            .chain(deeds)
            .collect()
    }

    /// What set `s` may do.
    fn expand_held(&mut self, s: u32) {
        let requests = self.t.requests(s as usize);
        let mut gives: Gives = vec![Vec::new(); requests.plain.len()];
        for (a, obj) in self.asked_of(s as usize) {
            let trusted = match (a, obj) {
                (Action::Assume, Object::Set(t)) => requests.assume[t.index()] == Assume::Trusted,
                _ => false,
            };
            match self.t.place(a, obj).and_then(|i| requests.plain_at(i)) {
                // The trust is enough, and only the layers are asked.
                Some(i) if trusted => {
                    let mut body = vec![Fact::Held(s)];
                    body.extend(
                        requests.plain[i]
                            .layers
                            .iter()
                            .map(|&(l, _)| Fact::Revoked(l as u32)),
                    );
                    let Object::Set(t) = obj else {
                        unreachable!("an assume is of a set")
                    };
                    self.rule(Fact::Held(t.0), &body, Note::Deed(s, a, obj));
                }
                Some(i) => gives[i].push((a, obj)),
                None => self.request(s, a, obj),
            }
        }
        for (i, asked) in gives.iter().enumerate() {
            if asked.is_empty() {
                continue;
            }
            let r = &requests.plain[i];
            let head = Fact::May(s, i as u32);
            let mut body = vec![Fact::Held(s)];
            body.extend(r.layers.iter().map(|&(l, _)| Fact::Revoked(l as u32)));
            if r.own == formula::TRUTH {
                self.rule(head, &body, Note::None);
            }
            for &x in &r.granted {
                body.push(Fact::Granted(s, x as u32));
                self.rule(head, &body, Note::None);
                body.pop();
            }
        }
        self.gives[s as usize] = Some(gives);
    }

    /// The ways in which holder `s` may do a request that a condition covers, or whose target has a policy of its own:
    /// from each class of places, what its statements say there. [`super::Build::request`] says the same as a formula.
    fn request(&mut self, s: u32, a: Action, obj: Object) {
        let (m, t) = (self.m, Rc::clone(&self.t));
        let set = m.permission_sets.get(s as usize);
        let scope = set.and_then(|x| x.account);
        let xa = t.account_of(obj);
        let near = scope.is_none() || xa.is_none() || scope == xa;
        let slot = t.slot(obj).map(|i| Fact::Opened(i as u32));
        let parts = t.parts(s as usize, a, obj);
        // The entries of the target's own policy: whether each names the set, or its account.
        let entries: Option<Vec<(&Statement, bool, bool)>> = match (obj, set) {
            (Object::Component(c), Some(_)) if t.applies(a, obj) => {
                m.component(c).admits.as_deref().map(|list| {
                    list.iter()
                        .filter(|st| st.action.covers(a))
                        .map(|st| {
                            let named = st
                                .targets
                                .iter()
                                .any(|x| matches!(x, Grantee::Set(x) if x.0 == s));
                            let account = st.targets.iter().any(|x| match x {
                                Grantee::Account(x) => scope.is_some_and(|sa| m.within(sa, *x)),
                                _ => false,
                            });
                            (st, named, account)
                        })
                        .collect()
                })
            }
            _ => None,
        };
        let conditional = parts.conditional()
            || entries
                .iter()
                .flatten()
                .any(|(st, named, account)| (*named || *account) && !st.conditions.is_empty());
        let trusted = set.is_some()
            && a == Action::Assume
            && matches!(obj, Object::Set(x) if t.requests(s as usize).assume[x.index()] == Assume::Trusted);
        let classes: Vec<(Option<u32>, Place)> = match conditional {
            true => self
                .places
                .all()
                .into_iter()
                .map(|(k, p)| (Some(k), p))
                .collect(),
            false => vec![(None, Place::Elsewhere)],
        };
        for (class, place) in classes {
            let holds = |st: &&Statement| {
                st.conditions.iter().all(|c| {
                    let (nets, inside_is) = match c {
                        Condition::From(n) => (n, true),
                        Condition::NotFrom(n) => (n, false),
                    };
                    let within = match place {
                        Place::Network(x) => nets.iter().any(|&n| inside(m, x, n)),
                        Place::Elsewhere => false,
                    };
                    within == inside_is
                })
            };
            let some = |list: &[&Statement]| list.iter().any(&holds);
            let (own, layers) = self.documents(&parts, s as usize, some);
            let mut body: Vec<Fact> = layers;
            if set.is_some() {
                body.push(Fact::Held(s));
            }
            body.extend(class.map(Fact::Place));
            // What else each way in asks for.
            let mut allowed: Vec<Option<Fact>> = Vec::new();
            if own || trusted {
                allowed.push(None);
            }
            allowed.extend(
                parts
                    .granted
                    .iter()
                    .map(|&x| Some(Fact::Granted(s, x as u32))),
            );
            let mut ways: Vec<(Vec<Fact>, Note)> = Vec::new();
            let plain = |f: &Option<Fact>| f.iter().copied().collect::<Vec<Fact>>();
            match &entries {
                None => {
                    ways.extend(allowed.iter().map(|f| (plain(f), Note::None)));
                    if near || set.is_none() {
                        ways.extend(slot.map(|f| (vec![f], Note::None)));
                    }
                }
                Some(entries) => {
                    let named = entries.iter().any(|(st, named, _)| *named && holds(st));
                    let account = entries.iter().any(|(st, _, account)| *account && holds(st));
                    if near {
                        if account {
                            ways.extend(allowed.iter().map(|f| (plain(f), Note::None)));
                        }
                        if named {
                            ways.push((Vec::new(), Note::Admitted));
                        }
                        ways.extend(slot.map(|f| (vec![f], Note::None)));
                    } else {
                        let gates: Vec<Option<Fact>> = match named || account {
                            true => vec![None],
                            false => slot.map(Some).into_iter().collect(),
                        };
                        for gate in gates {
                            ways.extend(allowed.iter().map(|f| {
                                let mut more = plain(f);
                                more.extend(gate);
                                (more, Note::None)
                            }));
                        }
                    }
                }
            }
            for (more, note) in ways {
                let from = body.len();
                body.extend(more);
                self.rule(Fact::Can(s, a, obj), &body, note);
                body.truncate(from);
            }
        }
    }

    /// Whether a document of `s` allows a request and does not deny it, and what has to be revoked first.
    fn documents(
        &self,
        parts: &Parts,
        s: usize,
        some: impl Fn(&[&Statement]) -> bool,
    ) -> (bool, Vec<Fact>) {
        let t = &self.t;
        let mut own = some(&parts.own_allow);
        let mut layers = Vec::new();
        if some(&parts.own_deny) {
            layers.push(t.layer_of_set(s));
        }
        for (p, allow, deny) in &parts.policies {
            let denied = some(deny);
            own |= some(allow) && !denied;
            if denied {
                layers.push(t.layer_of_policy(*p));
            }
        }
        for (g, deny, ceiling) in &parts.guards {
            if some(deny) || ceiling.as_ref().is_some_and(|c| !some(c)) {
                layers.push(t.layer_of_guardrail(*g));
            }
        }
        (
            own,
            layers
                .into_iter()
                .map(|l| Fact::Revoked(l as u32))
                .collect(),
        )
    }

    /// What it gives when `s` does the request that `f` says it may.
    fn outcome(&mut self, s: u32, a: Action, obj: Object, f: Fact) {
        let m = self.m;
        let note = Note::Deed(s, a, obj);
        match (a, obj) {
            (Action::Assume, Object::Set(t)) => self.rule(Fact::Held(t.0), &[f], note),
            (Action::Pass, Object::Set(t)) => {
                self.rule(Fact::Held(t.0), &[f], note);
                self.rule(Fact::Started, &[f], note);
            }
            (Action::Grant, Object::Set(t)) => {
                let x = self.t.scope_index(m.permission_set(t).account);
                self.rule(Fact::Granted(t.0, x as u32), &[f], note);
            }
            (Action::Grant, Object::Account(x)) => self.rule(Fact::Granted(s, x.0), &[f], note),
            (Action::Grant, Object::Component(_)) => {
                let slot = self.t.slot(obj).expect("a shareable component");
                self.rule(Fact::Opened(slot as u32), &[f], note);
            }
            (Action::Revoke, _) => {
                let layer = match obj {
                    Object::Set(t) => self.t.layer_of_set(t.index()),
                    Object::Policy(p) => self.t.layer_of_policy(p.index()),
                    Object::Guardrail(g) => self.t.layer_of_guardrail(g.index()),
                    _ => unreachable!("a revoke is of a layer"),
                };
                self.rule(Fact::Revoked(layer as u32), &[f], note);
            }
            (_, Object::Component(c)) => {
                let locked = a == Action::Read && self.wanted.locks[c.index()];
                let mine = Fact::Can(s, a, obj);
                if locked && f != mine {
                    // Named, for the reads that ask for a key as well.
                    return self.rule(mine, &[f], Note::None);
                }
                if a == Action::Read {
                    let keys: Vec<ComponentId> = m.component(c).caller_keys().collect();
                    if !keys.is_empty() {
                        for key in keys {
                            let used = Fact::Can(s, a, Object::Component(key));
                            self.rule(Fact::Does(a, c), &[f, used], note);
                            // Whoever runs code on the key uses it for every reader.
                            self.rule(Fact::Does(a, c), &[f, Fact::Owned(key)], note);
                        }
                        return;
                    }
                }
                self.rule(Fact::Does(a, c), &[f], note);
            }
            _ => unreachable!("no such request is asked"),
        }
    }
}

/// What a check asks of the closure.
struct Asked {
    /// What the attacker starts with.
    start: Vec<Fact>,
    /// He has to come to one fact of each.
    goals: Vec<Vec<Fact>>,
}

impl Asked {
    /// The same question where anybody may send to, or call, each of `open`.
    fn with<'a>(&self, open: impl IntoIterator<Item = &'a ComponentId>) -> Asked {
        let open = open.into_iter().map(|&c| Fact::Open(c));
        Asked {
            start: self.start.iter().copied().chain(open).collect(),
            goals: self.goals.clone(),
        }
    }

    /// `X` of a `cannot` with footholds, sending and connecting from `origin`, or from every place.
    fn of_cannot(r: &mut Rules, holder: Holder, check: &CannotCheck) -> Asked {
        let m = r.m;
        let mut start = r.starts(check.origin);
        start.push(match holder {
            Holder::Set(s) => Fact::Held(s.0),
            // Whatever its kind, it is in the attacker's hands.
            Holder::Component(c) => Fact::Owned(c),
        });
        let from = start_sets(m, holder);
        let goals = check.goal.aims().map(|aim| match aim {
            Aim::Do(deed, data) => {
                let on = components_of(m, data);
                let deeds = deed.actions().iter();
                deeds
                    .flat_map(|&a| on.iter().map(move |&c| Fact::Does(a, c)))
                    .collect()
            }
            Aim::Hold(_) | Aim::HoldAny { .. } => {
                let sets = sets_of(&r.t, aim, |s| from.contains(&s));
                sets.into_iter().map(|t| Fact::Held(t.0)).collect()
            }
        });
        let goals = goals.collect();
        Asked { start, goals }
    }

    fn of_resists(r: &mut Rules, check: &CompromiseCheck) -> Asked {
        let start = r.starts(Some(check.origin));
        let mut goal = Vec::new();
        for c in members(r.m, check.target) {
            goal.push(match r.attack.is_channel(c) {
                true => r.at(Position::Channel(c)),
                false => Fact::Near(c),
            });
            goal.extend(Action::DATA.map(|a| Fact::Does(a, c)));
        }
        Asked {
            start,
            goals: vec![goal],
        }
    }
}

impl<'m> Rules<'m> {
    /// Where the attacker is and what he holds before he has done anything: on each network in `origin`, or in every
    /// place there is, with what everybody holds.
    fn starts(&mut self, origin: Option<NetworkId>) -> Vec<Fact> {
        let m = self.m;
        let networks: Vec<NetworkId> = match origin {
            Some(o) => self.attack.starts(o),
            None => (0..m.networks.len() as u32).map(NetworkId).collect(),
        };
        let mut out: Vec<Fact> = Vec::new();
        for n in networks {
            out.push(self.at(Position::Origin(n)));
        }
        if origin.is_none() {
            out.push(Fact::Place(self.places.class(Place::Elsewhere)));
            if m.networks.is_empty() {
                // Nor does anybody need one to send where everybody may.
                for ch in self.attack.channels().to_vec() {
                    if self.attack.may_send(ch, None) {
                        out.push(self.at(Position::Channel(ch)));
                    }
                }
                // No network to stand on: what may be anywhere and admits everybody admits him.
                for x in (0..m.components.len() as u32).map(ComponentId) {
                    if self.attack.admits_started(x) {
                        out.push(Fact::Near(x));
                        if !m.component(x).forwards_to.is_empty() {
                            let relay = self.at(Position::Relay(x, Kept::new()));
                            out.push(relay);
                        }
                    }
                }
            }
        }
        let anyone = m
            .permission_sets
            .iter()
            .enumerate()
            .filter(|(_, s)| s.anyone);
        out.extend(anyone.map(|(i, _)| Fact::Held(i as u32)));
        out
    }

    fn known(&self, facts: &[Fact]) -> Vec<u32> {
        facts
            .iter()
            .filter_map(|f| self.ids.get(f).copied())
            .collect()
    }

    /// The minimal sets of at most `most` holes with which the attacker of `asked` comes to its goals: all of them, or
    /// with `first` the smallest, of which the first by name leads.
    ///
    /// Each set is built in an order in which every component is near when its hole is used: a hole that is not near
    /// yet gives nothing, and one in a component that runs his code already gives nothing more, so no minimal set is
    /// left out. The closure of a set is that of the set before it and what one more hole adds.
    fn search(
        &mut self,
        asked: &Asked,
        most: usize,
        first: bool,
        stop: &Stop,
    ) -> Result<Vec<Vec<ComponentId>>, Stopped> {
        let start = self.grow(&asked.start, stop)?;
        let goals: Vec<Vec<u32>> = asked.goals.iter().map(|g| self.known(g)).collect();
        let mut run = Run {
            on: vec![false; self.facts.len()],
            left: self.rules.iter().map(|r| r.body.len() as u32).collect(),
            trail: Vec::new(),
        };
        run.add(self, &start, None);
        let mut sets: Vec<Vec<ComponentId>> = Vec::new();
        if reached(&run, &goals) {
            return Ok(vec![Vec::new()]);
        }
        let holes = self.holes(&mut run, &goals);
        let mut path = Path {
            stop,
            holes: &holes,
            goals: &goals,
            chosen: Vec::new(),
            seen: HashSet::new(),
            sets: Vec::new(),
        };
        for size in 1..=most.min(holes.len()) {
            path.seen.clear();
            let known = path.sets.len();
            self.deepen(&mut run, size, &mut path)?;
            if first && path.sets.len() > known {
                break;
            }
        }
        for set in path.sets {
            let mut set: Vec<ComponentId> = set.into_iter().map(|i| holes[i].0).collect();
            set.sort_by(|a, b| self.m.component(*a).name.cmp(&self.m.component(*b).name));
            sets.push(set);
        }
        let name = |c: &ComponentId| self.m.component(*c).name.as_str();
        sets.sort_by(|a, b| {
            a.len()
                .cmp(&b.len())
                .then_with(|| a.iter().map(name).cmp(b.iter().map(name)))
        });
        Ok(sets)
    }

    /// The holes that a goal can rest on, in name order, each with its facts `Hole`, `Near` and `Owned`; none when
    /// even all of them do not lead to the goals.
    fn holes(&self, run: &mut Run, goals: &[Vec<u32>]) -> Vec<(ComponentId, [u32; 3])> {
        let of = |f: Fact| self.ids.get(&f).copied();
        let all: Vec<(ComponentId, [u32; 3])> =
            super::names_order(self.m.components.iter().map(|c| c.name.as_str()))
                .into_iter()
                .map(|i| ComponentId(i as u32))
                .filter_map(|c| {
                    Some((
                        c,
                        [of(Fact::Hole(c))?, of(Fact::Near(c))?, of(Fact::Owned(c))?],
                    ))
                })
                .collect();
        let base = run.trail.len();
        let open: Vec<u32> = all.iter().map(|(_, f)| f[0]).collect();
        run.add(self, &open, None);
        let leads = reached(run, goals);
        let mut rests = vec![false; self.facts.len()];
        if leads {
            // Back from the goals, over the rules that some attacker of this check can use, to what needs a hole.
            let late: HashSet<u32> = run.trail[base..].iter().copied().collect();
            let mut next: Vec<u32> = goals.iter().flatten().copied().collect();
            next.retain(|f| late.contains(f));
            while let Some(f) = next.pop() {
                if std::mem::replace(&mut rests[f as usize], true) {
                    continue;
                }
                for &u in &self.gives_it[f as usize] {
                    if run.left[u as usize] == 0 {
                        let body = &self.rules[u as usize].body;
                        next.extend(body.iter().filter(|b| late.contains(b)));
                    }
                }
            }
        }
        run.undo(self, base);
        all.into_iter()
            .filter(|(_, [hole, _, owned])| rests[*hole as usize] && !run.on[*owned as usize])
            .collect()
    }

    fn deepen(&self, run: &mut Run, size: usize, path: &mut Path) -> Result<(), Stopped> {
        path.stop.check()?;
        for i in 0..path.holes.len() {
            let [hole, near, owned] = path.holes[i].1;
            if !run.on[near as usize] || run.on[owned as usize] {
                continue;
            }
            let at = path.chosen.partition_point(|&x| x < i);
            path.chosen.insert(at, i);
            let new = !path
                .sets
                .iter()
                .any(|s| s.iter().all(|x| path.chosen.contains(x)))
                && path.seen.insert(path.chosen.clone());
            if new {
                let before = run.trail.len();
                run.add(self, &[hole], None);
                if reached(run, path.goals) {
                    path.sets.push(path.chosen.clone());
                } else if path.chosen.len() < size {
                    self.deepen(run, size, path)?;
                }
                run.undo(self, before);
            }
            path.chosen.remove(at);
        }
        Ok(())
    }
}

impl Rules<'_> {
    /// The question whether at most `most` holes bring the attacker of `asked` to his goals, as one formula, and the
    /// literal that says so (docs/permission-questions.md, Implemented (P52e)): an input per hole, and per round the
    /// facts that the rules give of those of the round before, up to a round that turns none on. The search does not
    /// read it. It is what `--smt2` writes, so that another solver can check the search.
    fn formula(
        &mut self,
        asked: &Asked,
        most: usize,
        stop: &Stop,
    ) -> Result<(Formula<Batsat>, Lit), Stopped> {
        let start = self.grow(&asked.start, stop)?;
        let goals: Vec<Vec<u32>> = asked.goals.iter().map(|g| self.known(g)).collect();
        let mut f = Formula::new(Batsat::new(stop), true);
        // Only what a goal can rest on.
        let mut rests = vec![false; self.facts.len()];
        let mut heads: Vec<u32> = Vec::new();
        let mut next: Vec<u32> = goals.iter().flatten().copied().collect();
        while let Some(x) = next.pop() {
            if std::mem::replace(&mut rests[x as usize], true) {
                continue;
            }
            heads.push(x);
            for &u in &self.gives_it[x as usize] {
                if self.full.left[u as usize] == 0 {
                    next.extend(&self.rules[u as usize].body);
                }
            }
        }
        heads.sort_unstable();
        let mut now = vec![f.falsity(); self.facts.len()];
        let mut holes = Vec::new();
        for &x in &heads {
            if let Fact::Hole(c) = self.facts[x as usize] {
                now[x as usize] = f.input(&format!("a hole in {}", self.m.component(c).name));
                holes.push(now[x as usize]);
            }
        }
        for x in start {
            now[x as usize] = f.truth();
        }
        for round in 1.. {
            stop.check()?;
            let mut then = now.clone();
            for &x in &heads {
                let mut ways = vec![now[x as usize]];
                for &u in &self.gives_it[x as usize] {
                    if self.full.left[u as usize] == 0 {
                        let body = &self.rules[u as usize].body;
                        ways.push(f.and(body.iter().map(|&b| now[b as usize]).collect()));
                    }
                }
                then[x as usize] = f.or(ways);
            }
            if then == now {
                break;
            }
            let on = now.iter().zip(&then).filter(|(old, new)| old != new);
            let on: Vec<(Lit, Lit)> = on.map(|(&old, &new)| (old, new)).collect();
            let on = on.into_iter().map(|(old, new)| f.both(new, -old)).collect();
            let any = f.or(on);
            let more = f.decide(
                any,
                &format!("round {round} gives a fact that the one before has not"),
            )?;
            now = then;
            if !more {
                break;
            }
        }
        let mut all: Vec<Lit> = Vec::new();
        for goal in &goals {
            all.push(f.or(goal.iter().map(|&x| now[x as usize]).collect()));
        }
        let more = f.at_least(most + 1, holes);
        all.push(-more);
        let goal = f.and(all);
        Ok((f, goal))
    }
}

/// The way [`Rules::search`] has gone. Holes are given by their index in `holes`.
struct Path<'a> {
    stop: &'a Stop,
    holes: &'a [(ComponentId, [u32; 3])],
    goals: &'a [Vec<u32>],
    chosen: Vec<usize>,
    /// The sets tried in this round of sizes.
    seen: HashSet<Vec<usize>>,
    sets: Vec<Vec<usize>>,
}

fn reached(run: &Run, goals: &[Vec<u32>]) -> bool {
    goals.iter().all(|g| g.iter().any(|&f| run.on[f as usize]))
}

/// The checks of one model that join the two halves.
pub(crate) struct Joined<'m> {
    m: &'m Model,
    t: Rc<Table<'m>>,
    rules: Rules<'m>,
    /// By the components on no network that are read as on any, the rules of the model where they are.
    loose: HashMap<Vec<ComponentId>, Rules<'m>>,
    /// Where somebody may send or call whom the model does not name.
    unnamed: Vec<ComponentId>,
    /// The SMT-LIB files, when asked for: `(name, text)`.
    smt: Option<Files>,
    stop: Stop,
}

/// One question of a check for the SMT-LIB files: whether `asked` comes to its goals with at most `most` holes.
struct Question<'a> {
    /// The file, without its ending.
    name: String,
    asked: &'a Asked,
    most: usize,
    /// What the search said.
    answer: bool,
}

/// Writes `q`, when files are asked for. The answer in it is that of the search, so whoever solves the formula checks
/// the one against the other.
fn write(
    files: &mut Option<Files>,
    rules: &mut Rules,
    q: Question,
    stop: &Stop,
) -> Result<(), Stopped> {
    if let Some(files) = files {
        let (mut f, goal) = rules.formula(q.asked, q.most, stop)?;
        f.record(
            goal,
            &format!("the goal with at most {} holes", q.most),
            q.answer,
        );
        files.push((
            format!("{}.smt2", q.name),
            f.smt().unwrap_or_default().to_string(),
        ));
    }
    Ok(())
}

/// Whether a check cannot tell who connects to `c` when it names no network: any but a store, into which the permissions
/// are all that leads.
pub(crate) fn needs_a_network(c: &Component) -> bool {
    c.compromisable || !c.ty.as_deref().is_some_and(|t| STORES.contains(&t))
}

/// The components that are the subject of a `cannot` with footholds, and so in the hands of its attacker.
pub(crate) fn subjects(m: &Model) -> HashSet<ComponentId> {
    let checks = m.cannot.iter().filter(|c| c.footholds.is_some());
    let all = checks.flat_map(|c| subjects_of(m, c));
    all.filter_map(|h| match h {
        Holder::Component(c) => Some(c),
        Holder::Set(_) => None,
    })
    .collect()
}

fn subjects_of(m: &Model, check: &CannotCheck) -> Vec<Holder> {
    match &check.subject {
        Attackers::One(holder) => vec![*holder],
        Attackers::Each { pattern, except } => holders(m, &pattern.text, except, true),
    }
}

/// What a way to the goals uses that the model leaves open: whom somebody may send to or call, and the components on no
/// network that connect or are connected to.
#[derive(Default)]
struct Used {
    open: BTreeSet<ComponentId>,
    loose: BTreeSet<ComponentId>,
}

/// The end of the name of a file that asks the rules where what names no network may be on any.
const UNATTACHED: &str = "-unattached";
/// The same where anybody may send or call besides, for somebody whom the model does not name.
const OPEN: &str = "-open";

/// What a joined check comes to.
pub(crate) enum Outcome {
    Met,
    /// The holes, and the chain that is printed.
    Unmet(Vec<String>),
    NotDecided(String),
}

impl<'m> Joined<'m> {
    pub fn new(m: &'m Model, smt: bool, stop: &Stop) -> Self {
        let t = Rc::new(Table::new(m, formula::TRUTH));
        Joined {
            m,
            rules: Rules::new(Rc::clone(&t), Attack::new(m)),
            t,
            loose: HashMap::new(),
            unnamed: {
                let mut unnamed: Vec<ComponentId> = unnamed(m).into_iter().collect();
                unnamed.sort_unstable();
                unnamed
            },
            smt: smt.then(Vec::new),
            stop: stop.clone(),
        }
    }

    pub fn into_smt(self) -> Files {
        self.smt.unwrap_or_default()
    }

    /// The components of which the model does not say who connects to them, or to whom they connect: those on no
    /// network that can be taken over, relays, and what the check names. A channel is entered by sending, and a store
    /// by its permissions.
    fn unsaid(&self, named: &[ComponentId]) -> Vec<ComponentId> {
        let all = (0..self.m.components.len() as u32).map(ComponentId);
        all.filter(|&x| {
            let c = self.m.component(x);
            c.attaches.is_unwritten()
                && !self.rules.attack.is_channel(x)
                && needs_a_network(c)
                && (c.compromisable || !c.forwards_to.is_empty() || named.contains(&x))
        })
        .collect()
    }

    /// What a check that names `named` and that at most `most` holes do not reach rests on: the parts of which the model
    /// leaves something open, so that he comes to its goals when it is so. None when he does not even then, or when the
    /// model leaves nothing open. `asked` writes the question for the rules it is given, and `file` is its file.
    ///
    /// The rules are those of the model where what names no network may be on any. Every rule only adds, so with all of
    /// [`Joined::unnamed`] open as well they are the widest reading, and that is asked first. Of what the way there uses,
    /// each that can be closed again is left out.
    fn rests_on(
        &mut self,
        named: &[ComponentId],
        asked: impl Fn(&mut Rules<'m>) -> Asked,
        most: usize,
        file: String,
    ) -> Result<Option<String>, Stopped> {
        let loose = self.unsaid(named);
        if loose.is_empty() && self.unnamed.is_empty() {
            return Ok(None);
        }
        let (m, t, stop) = (self.m, &self.t, &self.stop);
        let rules = self.loose.entry(loose.clone()).or_insert_with(|| {
            let attack = Attack::anywhere(m, loose.into_iter().collect());
            Rules::new(Rc::clone(t), attack)
        });
        let asked = asked(rules);
        let wide = asked.with(&self.unnamed);
        let found = rules.search(&wide, most, true, stop)?;
        let end = match self.unnamed.is_empty() {
            true => UNATTACHED,
            false => OPEN,
        };
        let q = Question {
            name: file + end,
            asked: &wide,
            most,
            answer: !found.is_empty(),
        };
        write(&mut self.smt, rules, q, stop)?;
        let Some(set) = found.first() else {
            return Ok(None);
        };
        let mut used = rules.explain(&wide, set).1;
        let mut needed = 0;
        while let Some(&x) = used.open.iter().nth(needed) {
            let fewer = asked.with(used.open.iter().filter(|&&y| y != x));
            match rules.search(&fewer, most, true, stop)?.first() {
                // What was needed among more is needed still, so it is still the first.
                Some(set) => used = rules.explain(&fewer, set).1,
                None => needed += 1,
            }
        }
        Ok(Some(unsaid(m, &used.open, &used.loose)))
    }

    /// The components that the attacker of some check connects to when every hole is open. What only a message reaches is
    /// not among them. None where the run is stopped.
    pub fn near(&mut self) -> BTreeSet<ComponentId> {
        let m = self.m;
        let stop = self.stop.clone();
        let rules = &mut self.rules;
        let mut asked: Vec<Asked> = Vec::new();
        for check in m.compromise.iter().filter(|c| c.permissions) {
            asked.push(Asked::of_resists(rules, check));
        }
        for check in m.cannot.iter().filter(|c| c.footholds.is_some()) {
            for holder in subjects_of(m, check) {
                asked.push(Asked::of_cannot(rules, holder, check));
            }
        }
        for a in &asked {
            if rules.grow(&a.start, &stop).is_err() {
                return BTreeSet::new();
            }
        }
        let connects = |f: u32| match rules.facts[f as usize] {
            Fact::At(p) => !matches!(rules.positions[p as usize], Position::Channel(_)),
            _ => true,
        };
        let given = rules.rules.iter().zip(&rules.full.left);
        given
            .filter(|(rule, &left)| left == 0 && connects(rule.body[0]))
            .filter_map(|(rule, _)| match rules.facts[rule.head as usize] {
                Fact::Near(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    /// Some component is on a network, and the routes carry the attacker to none of them: a route may be missing.
    fn lost(&mut self, origin: Option<NetworkId>) -> bool {
        let attack = &mut self.rules.attack;
        let mut comps = self.m.components.iter().zip(0..);
        let placed =
            comps.any(|(c, i)| !c.attaches.is_unwritten() && !attack.is_channel(ComponentId(i)));
        let Some(origin) = origin else { return false };
        placed
            && !attack
                .starts(origin)
                .into_iter()
                .any(|n| attack.carries_somewhere(n))
    }

    /// The verdict of a `cannot` with footholds, the `i`th of the model, and who reaches its goal.
    pub fn cannot(&mut self, i: usize) -> Result<CannotVerdict, Stopped> {
        let m = self.m;
        let check = &m.cannot[i];
        let most = check.footholds.unwrap_or(0) as usize;
        let subjects = subjects_of(m, check);
        // One file for each subject.
        let file = |holder: Holder| match check.subject {
            Attackers::One(_) => format!("cannot-{}", i + 1),
            Attackers::Each { .. } => format!("cannot-{}-{}", i + 1, holder.name(m)),
        };
        let mut by = Vec::new();
        let mut chain = Vec::new();
        let stop = self.stop.clone();
        for &holder in &subjects {
            stop.check()?;
            let asked = Asked::of_cannot(&mut self.rules, holder, check);
            let found = self.rules.search(&asked, most, true, &stop)?;
            let q = Question {
                name: file(holder),
                asked: &asked,
                most,
                answer: !found.is_empty(),
            };
            write(&mut self.smt, &mut self.rules, q, &stop)?;
            if let Some(set) = found.first() {
                if by.is_empty() {
                    chain = self.rules.explain(&asked, set).0;
                }
                by.push(holder);
            }
        }
        if !by.is_empty() {
            return Ok(CannotVerdict::Unmet { by, chain });
        }
        if most > 0 && !subjects.is_empty() && self.lost(check.origin) {
            return Ok(CannotVerdict::NotDecided(NO_REACH.to_string()));
        }
        for &holder in &subjects {
            stop.check()?;
            let named: Vec<ComponentId> = match holder {
                Holder::Component(c) => vec![c],
                Holder::Set(_) => Vec::new(),
            };
            let asked = |r: &mut Rules<'m>| Asked::of_cannot(r, holder, check);
            if let Some(why) = self.rests_on(&named, asked, most, file(holder))? {
                return Ok(CannotVerdict::NotDecided(why));
            }
        }
        Ok(CannotVerdict::Met)
    }

    /// The minimal compromise sets of a `resistsCompromise` with permissions, the `i`th of the model, of at most `limit`
    /// components, and what it comes to.
    pub fn resists(
        &mut self,
        i: usize,
        limit: usize,
    ) -> Result<(Vec<Vec<ComponentId>>, Outcome), Stopped> {
        let m = self.m;
        let check = &m.compromise[i];
        let file = format!("resists-{}", i + 1);
        let stop = self.stop.clone();
        stop.check()?;
        let asked = Asked::of_resists(&mut self.rules, check);
        let sets = self.rules.search(&asked, limit, false, &stop)?;
        let n = check.n as usize;
        let answer = sets.first().is_some_and(|s| s.len() <= n);
        let q = Question {
            name: file.clone(),
            asked: &asked,
            most: n,
            answer,
        };
        write(&mut self.smt, &mut self.rules, q, &stop)?;
        if let Some(set) = sets.first().filter(|s| s.len() <= n) {
            let chain = self.rules.explain(&asked, set).0;
            return Ok((sets, Outcome::Unmet(chain)));
        }
        if self.lost(Some(check.origin)) {
            return Ok((sets, Outcome::NotDecided(NO_REACH.to_string())));
        }
        let asked = |r: &mut Rules<'m>| Asked::of_resists(r, check);
        Ok(
            match self.rests_on(&members(m, check.target), asked, n, file)? {
                Some(why) => (sets, Outcome::NotDecided(why)),
                None => (sets, Outcome::Met),
            },
        )
    }
}

impl Rules<'_> {
    /// How the attacker of `asked` comes to its goals with exactly the holes `set`: the lines of the chain, and the
    /// what it uses that the model leaves open. Each fact is explained by the first rule that gave it, whose
    /// body came before it, so the lines are in an order in which each step can be done.
    fn explain(&self, asked: &Asked, set: &[ComponentId]) -> (Vec<String>, Used) {
        let mut run = Run {
            on: vec![false; self.facts.len()],
            left: self.rules.iter().map(|r| r.body.len() as u32).collect(),
            trail: Vec::new(),
        };
        let mut by: Vec<Option<u32>> = vec![None; self.facts.len()];
        let mut start = self.known(&asked.start);
        start.extend(self.known(&set.iter().map(|&c| Fact::Hole(c)).collect::<Vec<_>>()));
        run.add(self, &start, Some(&mut by));
        let mut when = vec![usize::MAX; self.facts.len()];
        for (i, &f) in run.trail.iter().enumerate() {
            when[f as usize] = i;
        }
        let mut story = Story {
            r: self,
            by,
            told: HashSet::new(),
            order: Vec::new(),
            lines: Vec::new(),
        };
        for goal in &asked.goals {
            let first = self.known(goal).into_iter().filter(|&f| run.on[f as usize]);
            let Some(goal) = first.min_by_key(|&f| when[f as usize]) else {
                unreachable!("the search came to every goal");
            };
            story.tell(goal);
            if let Some(line) = story.at_the_end(goal) {
                story.say(line);
            }
        }
        story.finish(set)
    }
}

/// The chain, as it is written.
struct Story<'a, 'm> {
    r: &'a Rules<'m>,
    /// The rule that gave each fact first.
    by: Vec<Option<u32>>,
    told: HashSet<u32>,
    /// The facts told, each after those it rests on.
    order: Vec<u32>,
    lines: Vec<String>,
}

impl Story<'_, '_> {
    fn say(&mut self, line: String) {
        if !self.lines.contains(&line) {
            self.lines.push(line);
        }
    }

    fn rule(&self, f: u32) -> Option<&Rule> {
        self.by[f as usize].map(|u| &self.r.rules[u as usize])
    }

    fn body(&self, f: u32) -> Vec<Fact> {
        let rule = self.rule(f);
        rule.map_or(Vec::new(), |r| {
            r.body.iter().map(|&b| self.r.facts[b as usize]).collect()
        })
    }

    fn id(&self, f: Fact) -> u32 {
        self.r.ids[&f]
    }

    fn tell(&mut self, f: u32) {
        // Each fact after its body, without recursion: a chain can be as long as the model.
        let mut stack = vec![(f, false)];
        while let Some((f, ready)) = stack.pop() {
            if ready {
                self.order.push(f);
                for line in self.lines_of(f) {
                    self.say(line);
                }
                continue;
            }
            if !self.told.insert(f) {
                continue;
            }
            stack.push((f, true));
            if let Some(rule) = self.rule(f) {
                stack.extend(rule.body.iter().rev().map(|&b| (b, false)));
            }
        }
    }

    fn component(&self, c: ComponentId) -> &str {
        &self.r.m.component(c).name
    }

    /// What the attacker does from the position `p`, before the name of whom he does it to.
    fn sender_at(&self, p: u32) -> String {
        match &self.r.positions[p as usize] {
            Position::Origin(n) => {
                let name = &self.r.m.network(*n).name;
                match self.rule(self.id(Fact::At(p))) {
                    Some(_) => format!("compute started on {name} connects to"),
                    None => format!("{name} connects to"),
                }
            }
            Position::Owned(c) => format!("{} connects to", self.component(*c)),
            Position::Relay(c, _) => format!("{} forwards to", self.component(*c)),
            Position::Channel(c) => format!("{} delivers to", self.component(*c)),
        }
    }

    /// Whether a relay, or the code on one, calls `c` from the position `p`.
    fn is_call(&self, p: u32, c: ComponentId) -> bool {
        let p = &self.r.positions[p as usize];
        self.r.attack.invoked(p).contains(&c)
    }

    /// `Internet connects to Web`: the step that `f`, a `Near` or a position, comes from.
    fn step(&self, f: u32, c: ComponentId) -> String {
        let how = match self.body(f).first() {
            // It runs on what somebody put in it, which the line before says.
            Some(&Fact::At(p)) if self.r.positions[p as usize] == Position::Channel(c) => {
                "the message gets to".to_string()
            }
            Some(&Fact::At(p)) if self.is_call(p, c) => match &self.r.positions[p as usize] {
                Position::Owned(x) => format!("{} calls", self.component(*x)),
                _ => self.sender_at(p),
            },
            Some(&Fact::At(p)) => self.sender_at(p),
            Some(Fact::Started) => "compute that is started connects to".to_string(),
            _ => "the attacker connects to".to_string(),
        };
        format!("{how} {}", self.component(c))
    }

    /// ` from Office`, with whose place it is when it was gained.
    fn place(&self, s: u32, a: Action, obj: Object) -> String {
        let Some(&can) = self.r.ids.get(&Fact::Can(s, a, obj)) else {
            return String::new();
        };
        let mut body = self.body(can).into_iter();
        let Some(k) = body.find(|b| matches!(b, Fact::Place(_))) else {
            return String::new();
        };
        let Some(rule) = self.rule(self.id(k)) else {
            return " from elsewhere".to_string();
        };
        let Note::From(place) = rule.note else {
            unreachable!("the rule of a place says which")
        };
        let by = match self.r.facts[rule.body[0] as usize] {
            Fact::Owned(c) => format!(" ({})", self.component(c)),
            Fact::Started => " (compute that is started)".to_string(),
            _ => String::new(),
        };
        format!(" from {}{by}", place.name(self.r.m))
    }

    /// The lines of the rule that gave `f`; none where the line of a fact it leads to says it.
    fn lines_of(&self, f: u32) -> Vec<String> {
        let m = self.r.m;
        let t = &self.r.t;
        let fact = self.r.facts[f as usize];
        let Some(rule) = self.rule(f) else {
            return Vec::new();
        };
        let body = self.body(f);
        let sets = |sets: &[PermissionSetId]| {
            let names: BTreeSet<&str> = sets
                .iter()
                .map(|&s| m.permission_set(s).name.as_str())
                .collect();
            names.into_iter().collect::<Vec<_>>().join(", ")
        };
        if let Note::Deed(s, a, obj) = rule.note {
            let mut lines = Vec::new();
            let mut admitted = |obj: Object| {
                let can = self.r.ids.get(&Fact::Can(s, a, obj));
                if can
                    .and_then(|&c| self.rule(c))
                    .is_some_and(|r| r.note == Note::Admitted)
                {
                    lines.push(format!(
                        "{} admits {}",
                        t.object_name(obj),
                        t.holder_name(s as usize)
                    ));
                }
            };
            admitted(obj);
            let mut line = format!(
                "{} {} {}{}",
                t.holder_name(s as usize),
                a.verb(),
                t.object_name(obj),
                self.place(s, a, obj)
            );
            for b in &body {
                match *b {
                    Fact::Can(_, _, key) if key != obj => {
                        admitted(key);
                        let from = self.place(s, a, key);
                        line += &format!(", decrypting with {}{from}", t.object_name(key));
                    }
                    Fact::Owned(key) => {
                        line += &format!(", decrypting with {}", self.component(key))
                    }
                    _ => {}
                }
            }
            lines.push(line);
            return lines;
        }
        match (fact, body.first()) {
            (Fact::Owned(c), _) if body.contains(&Fact::Hole(c)) => {
                vec![format!(
                    "{}, which is exploited",
                    self.step(self.id(Fact::Near(c)), c)
                )]
            }
            (Fact::At(p), Some(Fact::At(from))) => match &self.r.positions[p as usize] {
                Position::Relay(c, _) => vec![self.step(f, *c)],
                Position::Channel(c) => {
                    let by = match &self.r.positions[*from as usize] {
                        Position::Origin(n) => m.network(*n).name.clone(),
                        Position::Owned(x) => self.component(*x).to_string(),
                        _ => return vec![self.step(f, *c)],
                    };
                    vec![format!("{by} puts a message in {}", self.component(*c))]
                }
                _ => Vec::new(),
            },
            (Fact::At(p), Some(Fact::Started)) => match &self.r.positions[p as usize] {
                Position::Relay(c, _) => vec![self.step(f, *c)],
                _ => Vec::new(),
            },
            (Fact::Held(_), Some(&Fact::Owned(c))) => {
                vec![format!(
                    "{} runs as {}",
                    self.component(c),
                    sets(&m.component(c).runs_as)
                )]
            }
            (Fact::Held(_), Some(&Fact::Does(_, c))) => {
                vec![format!(
                    "{} unlocks {}",
                    self.component(c),
                    sets(&m.component(c).unlocks)
                )]
            }
            (Fact::Does(Action::Write, c), Some(&Fact::Does(_, x))) => runs_code_of(m, x, c),
            (Fact::Does(Action::Delete, c), Some(&Fact::Does(_, x))) => lost_through(m, c, x),
            (Fact::Does(Action::Delete, c), Some(Fact::Owned(_))) => {
                vec![format!("the code on {} deletes it", self.component(c))]
            }
            _ => Vec::new(),
        }
    }

    /// The line of a goal that has none of its own: a connection, or what the code on a component does to it.
    fn at_the_end(&self, f: u32) -> Option<String> {
        if self.rule(f).is_some_and(|r| r.note != Note::None) {
            return None;
        }
        match (self.r.facts[f as usize], self.body(f).first()) {
            (Fact::Near(c), _) => Some(self.step(f, c)),
            (Fact::Does(a, c), Some(Fact::Owned(_))) => {
                Some(format!("the code on {} {} it", self.component(c), a.verb()))
            }
            _ => None,
        }
    }

    /// The holes, the components that run his code without one, and the chain; and what it uses that the model leaves open.
    fn finish(mut self, set: &[ComponentId]) -> (Vec<String>, Used) {
        let m = self.r.m;
        let names = |cs: Vec<ComponentId>| {
            let mut names: Vec<&str> = cs.iter().map(|&c| m.component(c).name.as_str()).collect();
            names.sort_unstable();
            match names.is_empty() {
                true => "none".to_string(),
                false => names.join(", "),
            }
        };
        let mut taken = BTreeSet::new();
        let mut used = Used::default();
        for &f in &self.order {
            let body = self.body(f);
            match self.r.facts[f as usize] {
                Fact::Open(c) => {
                    used.open.insert(c);
                }
                // To write compute is to run code on it, also where that is the end of the chain.
                Fact::Owned(c) if self.rule(f).is_some() && !body.contains(&Fact::Hole(c)) => {
                    taken.insert(c);
                }
                Fact::Does(Action::Write, c)
                    if m.component(c).compromisable && body.first() != Some(&Fact::Owned(c)) =>
                {
                    taken.insert(c);
                }
                _ => {}
            }
            // Who connects to whom in this step.
            let to = match self.r.facts[f as usize] {
                Fact::Near(c) => Some(c),
                Fact::At(p) => match &self.r.positions[p as usize] {
                    Position::Relay(c, _) => Some(*c),
                    _ => None,
                },
                _ => None,
            };
            let from = body.first().and_then(|b| match b {
                Fact::At(p) => match &self.r.positions[*p as usize] {
                    Position::Owned(c) | Position::Relay(c, _) => Some(*c),
                    _ => None,
                },
                _ => None,
            });
            if to.is_some() {
                used.loose.extend(
                    to.into_iter()
                        .chain(from)
                        .filter(|&c| self.r.attack.is_loose(c)),
                );
            }
        }
        let mut head = vec![format!("exploited: {}", names(set.to_vec()))];
        if !taken.is_empty() {
            head.push(format!(
                "runs the attacker's code without a hole: {}",
                names(taken.into_iter().collect())
            ));
        }
        let held = self
            .order
            .iter()
            .filter_map(|&f| match self.r.facts[f as usize] {
                Fact::Held(s) => Some(s as usize),
                _ => None,
            });
        let held = held.collect();
        super::print_creates(m, &mut self.lines, &held);
        head.append(&mut self.lines);
        (head, used)
    }
}
