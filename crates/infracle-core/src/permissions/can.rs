//! Whether somebody *can* (docs/permission-questions.md, Decisions 1 to 4).
//!
//! `cannot` asks whether an attacker reaches a deed when all that is unknown is in his favour. `can`
//! asks whether an operator does it at his work: by the rights he is given, from every place he may
//! sit in, on every target, whatever the unknown turns out to be. Nothing of the closure of a `cannot`
//! ([`super::Build`]) is read here, since each of its wide rules would be a way to a false `met`: an
//! operator grants, revokes, passes and takes over nothing, a `Policy` is not detached, and a key or a
//! source is not the deed asked about.
//!
//! **One formula per check.** Its inputs are the doubts ([`Doubt`]), each true when it is settled in the
//! subject's favour, and the account of each component that has none ([`Home`]). The places are no input:
//! the goal is built for each group of places that no condition tells apart, and equal gates are shared.
//!
//! - `met`: no choice of the inputs makes the goal false for some place and target.
//! - `unmet`: with every doubt in the subject's favour, no choice of the accounts makes the goal true
//!   for all of them.
//! - `not decided`: neither. The doubts that are enough for `met`, none of which can be left out, are
//!   what it rests on.
//!
//! With `.during(S)`, what is needed on the way has to be up as well: see [`outage`].
//!
//! A step takes one set that is held, so what is held after as many rounds as there are ways to hold a set
//! is all there is.

use super::formula::{Batsat, Formula, FxMap, Lit};
use super::{inside, policy_account, positions_of, start_sets};
use super::{Build, CannotVerdict, Fixpoint, Object, Position, Table, MOST_CLAUSES};
use crate::check::STORES;
use crate::compromise::Attack;
use crate::ids::*;
use crate::model::*;
use crate::stop::{Stop, Stopped};
use crate::terraform::iam::glob;
use std::collections::BTreeMap;
use std::rc::Rc;

mod outage;
pub(crate) use outage::warnings;
use outage::Outage;
pub(super) use outage::Plans;

/// The verdict of one `can`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanVerdict {
    /// However each unknown is settled, the subject may do it, from every place and to every target.
    Met,
    /// However each is settled, he may not.
    Unmet,
    /// It depends.
    NotDecided,
    /// Given up at the deadline or on a cancel: not decided.
    Stopped,
}

/// The verdict of one `can` and why: the way he does it, where or on what he does not, or what it
/// rests on.
#[derive(Clone, Debug)]
pub struct CanReport {
    /// The index of the check in `model.can`.
    pub check: usize,
    pub verdict: CanVerdict,
    pub because: Vec<String>,
}

/// Where a statement is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Owner {
    Set(PermissionSetId),
    Policy(PolicyId),
    Guardrail(GuardrailId),
    Unread(UnreadGuardrailId),
    Component(ComponentId),
}

/// Something the model does not know, which decides for the subject when it is settled in his favour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Doubt {
    /// An entry of `allow` or `admits` marked `.uncertain()`, by its place in the list: it is there.
    Allow(Owner, usize),
    /// An entry of `deny` marked `.uncertain()`, by its place in `maybe_deny`: it is not there.
    Deny(Owner, usize),
    /// `trusts: [uncertain(S)]`.
    Trust(PermissionSetId, PermissionSetId),
    TrustAccount(PermissionSetId, AccountId),
    /// `runsAs: [uncertain(S)]`, `unlocks: [uncertain(S)]`.
    RunsAs(ComponentId, PermissionSetId),
    Unlocks(ComponentId, PermissionSetId),
    /// `encryptedWith: [uncertain(caller(K))]`: the reader needs no key.
    Key(ComponentId, ComponentId),
    /// `encryptedWith: [K, caller(L)]`: the data asked for is not under `L`.
    OtherKey(ComponentId, ComponentId),
    /// The account of a generated component is one that lets the subject in, and so does its owner.
    Account(ComponentId),
    /// A generated set without an account: what binds it does not keep it.
    Unplaced(PermissionSetId),
    /// A login gets from the place to the component.
    Route(ComponentId),
    /// `attaches: [uncertain(N)]`: the component is on `N`.
    On(ComponentId, NetworkId),
    /// What the scenario names, and has no event of its own, is up.
    Eventless(Basic),
    /// What the set needs, which the import cannot know, is up.
    Requires(PermissionSetId),
    /// The component is in a place of its `oneOf` that the scenario does not stop.
    Placed(ComponentId),
    /// What the component needs, of which the import knows a part at best, is up.
    Needs(ComponentId),
    /// The component, which is down, serves a read or a write by the API of the provider.
    Answers(ComponentId),
    /// What the scenario stops is up after all. No check rests on it: it says what makes an `unmet` work.
    Down(Basic),
    /// The declarations of a file from before the marks hide nothing.
    Unmarked,
    /// An account says that what the guardrail stands for is not there (Decision 12). The verdict takes it at its
    /// word, and says so.
    Taken(UnreadGuardrailId),
}

/// Where a component lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Home {
    /// In no account, as a hand-written component that names none is read.
    Nowhere,
    /// In one that the model does not declare.
    Outside,
    In(AccountId),
}

/// A guardrail of [`Model::guardrails`] or of [`Model::unread_guardrails`].
#[derive(Clone, Copy)]
struct Guard<'m> {
    owner: Owner,
    is: &'m Guardrail,
}

/// Places that no condition and no route tells apart.
struct Group {
    places: Vec<Position>,
}

/// What an operator in one group of places does.
struct Site {
    /// The steps out of each set that may be held, by an `assume`.
    steps: BTreeMap<usize, Vec<(usize, Lit)>>,
    /// The sets that may be held.
    held: Vec<usize>,
    /// Per target, that he does the deed.
    goals: Vec<Lit>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Held {
    /// Whether he holds the set, and whether he does otherwise than by a login.
    any: Lit,
    plain: Lit,
}

/// One target of a check.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Component(Action, ComponentId),
    Set(PermissionSetId),
}

/// One check, decided, with the formula that its reasons are read from.
pub(super) struct Decided<'m> {
    ask: Ask<'m>,
    check: usize,
    verdict: Result<CanVerdict, Stopped>,
    /// Of a `not decided`, the account of each component without one that gives the subject the most.
    best: Vec<(ComponentId, Home)>,
}

/// The formula of one check.
struct Ask<'m> {
    m: &'m Model,
    check: &'m CanCheck,
    subject: Holder,
    /// The network of `.from`.
    asked_from: Option<NetworkId>,
    places: Rc<Places>,
    /// What is up, with `.during`.
    outage: Option<Outage>,
    f: Formula<Batsat>,
    doubts: Vec<(Doubt, Lit)>,
    doubt_at: FxMap<Doubt, Lit>,
    /// The choices of the account of each component that has none.
    homes: Vec<(ComponentId, Vec<(Home, Lit)>)>,
    /// The guardrails that bind each set, once asked for.
    guards: FxMap<usize, Vec<Guard<'m>>>,
    /// By group, set, deed and target.
    perms: FxMap<(usize, usize, Action, Object), Lit>,
    groups: Vec<Group>,
    /// Per group, the components a login surely gets to, of those it may act on.
    entered: Vec<Vec<ComponentId>>,
    targets: Vec<Target>,
    sites: Vec<Site>,
    stop: Stop,
}

/// Whether the import wrote a declaration: it names a resource, or says that its marks are written.
fn generated(terraform: &Option<TerraformRef>, marked: bool) -> bool {
    terraform.is_some() || marked
}

/// Whether the import could not say whose set it is, so that nobody knows what binds it. An `anyone` set
/// has no account by nature.
fn unplaced(set: &PermissionSet) -> bool {
    set.account.is_none() && !set.anyone && generated(&set.terraform, set.marked)
}

/// Decides `check`.
pub(super) fn decide<'m>(
    m: &'m Model,
    attack: &mut Attack<'m>,
    plans: &mut Plans,
    check: usize,
    smt: bool,
    stop: &Stop,
) -> Decided<'m> {
    let asked = &m.can[check];
    let places = Rc::new(Places::new(m, attack, asked));
    let outage = plans.outage(m, asked.during);
    let mut ask = Ask::new(m, places, asked, outage, smt, stop);
    let mut best = Vec::new();
    let verdict = ask.verdict(&mut best);
    Decided {
        ask,
        check,
        verdict,
        best,
    }
}

impl<'m> Decided<'m> {
    /// The report but for what [`Explained::escalate`] adds. A reason that is given up says so and leaves
    /// the verdict.
    pub(super) fn explain(mut self) -> Explained<'m> {
        let mut missed = Vec::new();
        let (verdict, because) = match self.verdict {
            Err(Stopped) => (CanVerdict::Stopped, Vec::new()),
            Ok(verdict) => {
                let because = match verdict {
                    CanVerdict::Met => self.ask.ways().and_then(|mut lines| {
                        lines.extend(self.ask.relies_on()?);
                        Ok(lines)
                    }),
                    CanVerdict::Unmet => self.ask.failures(&mut missed),
                    _ => self.ask.rests_on(&self.best),
                };
                let given_up = |_| vec![format!("why is not worked out ({STOPPED})")];
                (verdict, because.unwrap_or_else(given_up))
            }
        };
        let report = CanReport {
            check: self.check,
            verdict,
            because,
        };
        Explained {
            ask: self.ask,
            report,
            missed,
        }
    }
}

/// What the subject of an `unmet` does not do.
struct Missed {
    /// How many lines of the reason come before what is said of an attacker.
    at: usize,
    targets: Vec<Target>,
    places: Vec<Position>,
}

/// One check with its reason.
pub(super) struct Explained<'m> {
    ask: Ask<'m>,
    report: CanReport,
    missed: Vec<Missed>,
}

impl<'m> Explained<'m> {
    /// The report, which says of an `unmet` whether an attacker who holds the subject gets there, and the
    /// SMT-LIB text when it was asked for. This takes a whole closure of a `cannot`, so it comes after the
    /// verdicts and the reasons of every check.
    pub(super) fn escalate(mut self, table: &'m Table<'m>) -> (CanReport, Option<String>) {
        for missed in std::mem::take(&mut self.missed).into_iter().rev() {
            let lines = match self.ask.escalation(table, &missed.targets, missed.places) {
                Ok(None) => continue,
                Ok(Some(chain)) => {
                    let title = "an attacker reaches it, as `cannot` reads the model:".to_string();
                    let chain = chain.into_iter().map(|line| format!("  {line}"));
                    std::iter::once(title).chain(chain).collect()
                }
                Err(Stopped) => vec![format!(
                    "whether an attacker reaches it is not decided ({STOPPED})"
                )],
            };
            self.report.because.splice(missed.at..missed.at, lines);
        }
        (self.report, self.ask.f.smt().map(str::to_string))
    }
}

const STOPPED: &str = crate::compromise::STOPPED;

impl<'m> Ask<'m> {
    fn new(
        m: &'m Model,
        places: Rc<Places>,
        check: &'m CanCheck,
        outage: Option<Outage>,
        smt: bool,
        stop: &Stop,
    ) -> Self {
        let mut ask = Ask {
            m,
            check,
            subject: check.subject,
            asked_from: check.origin,
            places,
            outage,
            f: Formula::new(Batsat::new(stop), smt),
            doubts: Vec::new(),
            doubt_at: Default::default(),
            homes: Vec::new(),
            guards: Default::default(),
            perms: Default::default(),
            groups: Vec::new(),
            entered: Vec::new(),
            targets: targets(m, &check.access),
            sites: Vec::new(),
            stop: stop.clone(),
        };
        ask.group();
        ask
    }

    /// Puts the places together that no condition of the model, no route of a login and nothing that is down
    /// tells apart.
    fn group(&mut self) {
        let places = self.places.clone();
        let mut keys = Vec::new();
        for place in &places.all {
            let (sends, ways) = self.at(place.at, &places.acted, &place.entered);
            let key = (&place.told, &place.entered, sends, ways);
            match keys.iter().position(|k| *k == key) {
                Some(i) => self.groups[i].places.push(place.at),
                None => {
                    let entered = self.group_is(key.2, key.3.clone(), &place.entered);
                    self.groups.push(Group {
                        places: vec![place.at],
                    });
                    self.entered.push(entered);
                    keys.push(key);
                }
            }
        }
    }

    // ---- the unknown --------------------------------------------------------------------------------

    /// That `d` is settled in the subject's favour.
    fn settled(&mut self, d: Doubt) -> Lit {
        if let Some(&l) = self.doubt_at.get(&d) {
            return l;
        }
        let note = d.text(self.m, &self.groups, &self.entered);
        let l = self.f.input(&note);
        self.doubt_at.insert(d, l);
        self.doubts.push((d, l));
        l
    }

    /// Whether `c` lies where `is` says. What has no account and is not generated is nowhere.
    fn lies(&mut self, c: ComponentId, is: impl Fn(Home) -> bool) -> Lit {
        let comp = self.m.component(c);
        let known = match comp.account {
            Some(a) => Some(Home::In(a)),
            None if !generated(&comp.terraform, comp.marked) => Some(Home::Nowhere),
            None => None,
        };
        if let Some(home) = known {
            return if is(home) {
                self.f.truth()
            } else {
                self.f.falsity()
            };
        }
        let at = match self.homes.iter().position(|(x, _)| *x == c) {
            Some(at) => at,
            None => {
                let accounts = (0..self.m.accounts.len() as u32).map(AccountId);
                let all = [Home::Nowhere, Home::Outside]
                    .into_iter()
                    .chain(accounts.map(Home::In));
                let choices: Vec<(Home, Lit)> = all
                    .map(|home| {
                        let at = match home {
                            Home::Nowhere => "in no account",
                            Home::Outside => "in an account outside the model",
                            Home::In(a) => &self.m.account(a).name,
                        };
                        let note = format!("the account of {}: {at}", comp.name);
                        (home, self.f.input(&note))
                    })
                    .collect();
                let lits: Vec<Lit> = choices.iter().map(|&(_, l)| l).collect();
                self.f.exactly_one(&lits);
                self.homes.push((c, choices));
                self.homes.len() - 1
            }
        };
        let some = self.homes[at].1.iter().filter(|(home, _)| is(*home));
        let some = some.map(|&(_, l)| l).collect();
        self.f.or(some)
    }

    /// Whether what a set of another account may do by its own statements counts on `c`: the owner has
    /// to let it in as well, and the state that does not show whose `c` is does not show that either.
    /// An `override` that gives the account does not change what the import knew.
    fn counts(&mut self, s: usize, c: ComponentId) -> Lit {
        let (set, comp) = (&self.m.permission_sets[s], self.m.component(c));
        let sure = !generated(&comp.terraform, comp.marked)
            || comp.account.is_some() && !self.m.is_overridden(comp.span, "account")
            || set.account.is_none() && !generated(&set.terraform, set.marked);
        if sure {
            return self.f.truth();
        }
        let own = self.lies(c, |home| {
            set.account.is_some() && home == set.account.map_or(Home::Nowhere, Home::In)
        });
        if own == self.f.truth() {
            return own;
        }
        let settled = self.settled(Doubt::Account(c));
        self.f.either(own, settled)
    }

    // ---- one request --------------------------------------------------------------------------------

    /// Whether every condition of `st` holds at the places of group `g`.
    fn holds(&self, g: usize, st: &Statement) -> bool {
        let place = self.groups[g].places[0];
        let within = |nets: &[NetworkId]| match place {
            Position::Network(x) => nets.iter().any(|&n| inside(self.m, x, n)),
            Position::Elsewhere => false,
        };
        st.conditions.iter().all(|c| match c {
            Condition::From(nets) => within(nets),
            Condition::NotFrom(nets) => !within(nets),
        })
    }

    /// Whether `obj` is in the scope `scope` of a pattern (docs/grant-scope.md, Scope).
    fn in_scope(&mut self, scope: Option<AccountId>, obj: Object) -> Lit {
        let m = self.m;
        let within = move |a: Option<AccountId>| match (a, scope) {
            (Some(x), Some(a)) => m.within(x, a),
            _ => true,
        };
        match obj {
            Object::Component(c) => self.lies(c, |home| match home {
                Home::Nowhere => true,
                Home::Outside => scope.is_none(),
                Home::In(x) => within(Some(x)),
            }),
            Object::Set(s) => {
                let set = m.permission_set(s);
                let covered = !set.anyone && set.created_by.is_empty() && within(set.account);
                self.constant(covered)
            }
            _ => self.f.falsity(),
        }
    }

    fn constant(&self, is: bool) -> Lit {
        if is {
            self.f.truth()
        } else {
            self.f.falsity()
        }
    }

    /// Whether `st` names `obj`. `scope` is that of its patterns, `None` for a statement of which no
    /// pattern counts. `holder`: the set whose allow it is, whose own statements may not be enough.
    fn names(
        &mut self,
        st: &Statement,
        a: Action,
        obj: Object,
        scope: Option<Option<AccountId>>,
        holder: Option<usize>,
        giver: bool,
    ) -> Lit {
        if !st.action.covers(a) {
            return self.f.falsity();
        }
        let m = self.m;
        let mut any = Vec::new();
        for t in &st.targets {
            let named = match (t, obj) {
                (Grantee::Component(c), Object::Component(x)) => *c == x,
                (Grantee::Role(r), Object::Component(x)) => m.flat_members(*r).contains(&x),
                (Grantee::Set(s), Object::Set(x)) => *s == x,
                (Grantee::Pattern(p, _), _) => {
                    let (kind, name) = match obj {
                        Object::Component(c) => (st.action.on_components(), &m.component(c).name),
                        Object::Set(s) => (st.action.on_sets(), &m.permission_set(s).name),
                        _ => continue,
                    };
                    if let Some(scope) = scope.filter(|_| kind && glob(p, name, true)) {
                        any.push(self.in_scope(scope, obj));
                        let by_trust = holder.filter(|_| st.action == Action::Assume);
                        if let (Object::Set(t), Some(s)) = (obj, by_trust) {
                            any.extend(self.trusts(s, t.index()));
                        }
                    }
                    continue;
                }
                _ => false,
            };
            if !named {
                continue;
            }
            any.push(match (obj, holder) {
                (Object::Component(c), Some(s)) if giver => self.counts(s, c),
                _ => self.f.truth(),
            });
        }
        self.f.or(any)
    }

    /// The trust of `t` as it names `s`, and as it names an account that holds it.
    fn trusts(&mut self, s: usize, t: usize) -> [Lit; 2] {
        let m = self.m;
        let (id, target) = (PermissionSetId(t as u32), &m.permission_sets[t]);
        let me = PermissionSetId(s as u32);
        let named = match target.trusts.as_deref().unwrap_or_default().contains(&me) {
            true if target.uncertain_trusts.contains(&me) => self.settled(Doubt::Trust(id, me)),
            named => self.constant(named),
        };
        let mut by_account = Vec::new();
        for &a in &target.trust_accounts {
            if m.permission_sets[s].account.is_some_and(|x| m.within(x, a)) {
                by_account.push(match target.uncertain_trust_accounts.contains(&a) {
                    true => self.settled(Doubt::TrustAccount(id, a)),
                    false => self.f.truth(),
                });
            }
        }
        [named, self.f.or(by_account)]
    }

    /// The guardrails that bind set `s`, those that no state shows among them.
    fn guards(&mut self, s: usize) -> Vec<Guard<'m>> {
        let m = self.m;
        let set = &m.permission_sets[s];
        let read = m.guardrails.iter().enumerate();
        let read = read.map(|(i, is)| (Owner::Guardrail(GuardrailId(i as u32)), is));
        let unread = m.unread_guardrails.iter().enumerate();
        let unread = unread.map(|(i, is)| (Owner::Unread(UnreadGuardrailId(i as u32)), is));
        let binds = |g: &Guardrail| {
            g.bounds.iter().any(|b| match b {
                Grantee::Pattern(p, _) => glob(p, &set.name, true),
                Grantee::Set(x) => x.index() == s,
                Grantee::Account(a) => set.account.is_some_and(|sa| m.within(sa, *a)),
                _ => false,
            })
        };
        self.guards
            .entry(s)
            .or_insert_with(|| {
                let all = read.chain(unread).filter(|(_, is)| binds(is));
                all.map(|(owner, is)| Guard { owner, is }).collect()
            })
            .clone()
    }

    /// Whether `g` applies to `obj` (`over`).
    fn over(&mut self, g: &Guardrail, obj: Object) -> Lit {
        let m = self.m;
        let Some(over) = &g.over else {
            return self.f.truth();
        };
        let within = |a: AccountId| over.iter().any(|&o| m.within(a, o));
        match obj {
            Object::Component(c) => self.lies(c, |home| match home {
                Home::In(a) => within(a),
                Home::Nowhere | Home::Outside => false,
            }),
            Object::Set(s) => {
                let covered = m.permission_set(s).account.is_some_and(within);
                self.constant(covered)
            }
            _ => self.f.falsity(),
        }
    }

    /// What allows `s` to do `a` to `obj` by its own documents, and what keeps it from doing so.
    fn documents(&mut self, g: usize, s: usize, a: Action, obj: Object) -> (Lit, Lit) {
        let m = self.m;
        let set = &m.permission_sets[s];
        let own = Owner::Set(PermissionSetId(s as u32));
        let mut allowed = Vec::new();
        let mut denied = Vec::new();
        let mut documents = vec![(own, &set.allow, &set.deny, &set.maybe_deny, set.account)];
        for &p in &set.policies {
            let x = m.policy(p);
            let scope = policy_account(m, p);
            documents.push((Owner::Policy(p), &x.allow, &x.deny, &x.maybe_deny, scope));
        }
        // A pattern of a deny stops at the account of its set. Nobody knows that one, so the widest reading
        // is that it covers nothing; the narrow one lets the set do nothing at all.
        let stops = !unplaced(set);
        for (owner, allow, deny, maybe, scope) in documents {
            for (i, st) in allow.iter().enumerate() {
                if self.holds(g, st) {
                    let names = self.names(st, a, obj, Some(scope), Some(s), true);
                    let there = self.there(names, st, Doubt::Allow(owner, i));
                    allowed.push(there);
                }
            }
            let scope = stops.then_some(scope);
            denied.extend(self.denials(g, owner, deny, maybe, (a, obj), scope, Some(s)));
        }
        for Guard { owner, is } in self.guards(s) {
            let over = self.over(is, obj);
            if over == self.f.falsity() {
                continue;
            }
            let on = (a, obj);
            let scope = Some(is.account);
            let mut by = self.denials(g, owner, &is.deny, &is.maybe_deny, on, scope, None);
            if let Owner::Unread(id) = owner {
                for st in &is.taken {
                    if !self.holds(g, st) {
                        continue;
                    }
                    let names = self.names(st, a, obj, scope, None, false);
                    if names != self.f.falsity() {
                        let taken = self.settled(Doubt::Taken(id));
                        by.push(self.f.both(names, -taken));
                    }
                }
            }
            if let Some(ceiling) = &is.ceiling {
                let mut inside = Vec::new();
                for (i, st) in ceiling.iter().enumerate() {
                    if self.holds(g, st) {
                        let names = self.names(st, a, obj, scope, None, false);
                        inside.push(self.there(names, st, Doubt::Allow(owner, i)));
                    }
                }
                let inside = self.f.or(inside);
                by.push(-inside);
            }
            let by = self.f.or(by);
            denied.push(self.f.both(over, by));
        }
        (self.f.or(allowed), self.f.or(denied))
    }

    /// `names` for a right that is there, or that may be missing (`doubt`).
    fn there(&mut self, names: Lit, st: &Statement, doubt: Doubt) -> Lit {
        if !st.uncertain || names == self.f.falsity() {
            return names;
        }
        let settled = self.settled(doubt);
        self.f.both(names, settled)
    }

    /// What of the denials of `owner` covers the request, each that may hold unless it is settled.
    #[allow(clippy::too_many_arguments)]
    fn denials(
        &mut self,
        g: usize,
        owner: Owner,
        deny: &[Statement],
        maybe: &[Statement],
        (a, obj): (Action, Object),
        scope: Option<Option<AccountId>>,
        holder: Option<usize>,
    ) -> Vec<Lit> {
        let mut out = Vec::new();
        for st in deny
            .iter()
            .filter(|st| self.holds(g, st))
            .collect::<Vec<_>>()
        {
            out.push(self.names(st, a, obj, scope, holder, false));
        }
        for (i, st) in maybe.iter().enumerate() {
            if !self.holds(g, st) {
                continue;
            }
            let names = self.names(st, a, obj, scope, holder, false);
            if names != self.f.falsity() {
                let settled = self.settled(Doubt::Deny(owner, i));
                out.push(self.f.both(names, -settled));
            }
        }
        out
    }

    /// Set `s`, once held, may do the data action `a` to `c` itself.
    fn may(&mut self, g: usize, s: usize, a: Action, c: ComponentId) -> Lit {
        let obj = Object::Component(c);
        if let Some(&l) = self.perms.get(&(g, s, a, obj)) {
            return l;
        }
        let comp = self.m.component(c);
        let (own, denied) = self.documents(g, s, a, obj);
        let allowed = match &comp.admits {
            None => own,
            Some(admits) => {
                let [named, account] = self.admitted(g, s, a, c, admits);
                let mine = self.m.permission_sets[s].account;
                let same = self.lies(c, |home| match (mine, home) {
                    (None, _) | (_, Home::Nowhere) => true,
                    (Some(x), Home::In(y)) => x == y,
                    (Some(_), Home::Outside) => false,
                });
                let some = self.f.either(named, account);
                let abroad = self.f.both(own, some);
                let through = self.f.both(own, account);
                let home = self.f.either(named, through);
                let here = self.f.both(same, home);
                let there = self.f.both(-same, abroad);
                self.f.either(here, there)
            }
        };
        let all = vec![allowed, -denied, self.placed(s)];
        let l = self.f.and(all);
        self.perms.insert((g, s, a, obj), l);
        l
    }

    /// That the account of set `s` is known, when the import wrote it.
    fn placed(&mut self, s: usize) -> Lit {
        match unplaced(&self.m.permission_sets[s]) {
            true => self.settled(Doubt::Unplaced(PermissionSetId(s as u32))),
            false => self.f.truth(),
        }
    }

    /// The entries of `admits` that name set `s`, and those that name an account that holds it.
    fn admitted(
        &mut self,
        g: usize,
        s: usize,
        a: Action,
        c: ComponentId,
        admits: &[Statement],
    ) -> [Lit; 2] {
        let m = self.m;
        let mine = m.permission_sets[s].account;
        let mut out = [Vec::new(), Vec::new()];
        for (i, st) in admits.iter().enumerate() {
            if !st.action.covers(a) || !self.holds(g, st) {
                continue;
            }
            let by = [
                st.targets
                    .iter()
                    .any(|t| matches!(t, Grantee::Set(x) if x.index() == s)),
                st.targets.iter().any(|t| match t {
                    Grantee::Account(x) => mine.is_some_and(|mine| m.within(mine, *x)),
                    _ => false,
                }),
            ];
            for (list, _) in out.iter_mut().zip(by).filter(|(_, by)| *by) {
                let truth = self.f.truth();
                list.push(self.there(truth, st, Doubt::Allow(Owner::Component(c), i)));
            }
        }
        out.map(|list| self.f.or(list))
    }

    /// Set `s`, once held, does the data action `a` to `c`: a read asks the same set for the keys that the
    /// data may be under, each of them.
    fn does(&mut self, g: usize, s: usize, a: Action, c: ComponentId) -> Lit {
        let mut all = vec![self.may(g, s, a, c)];
        if a == Action::Read && all[0] != self.f.falsity() {
            let keys = &self.m.component(c).encrypted_with;
            let alone = keys.iter().all(|k| k.caller);
            for k in keys {
                let doubt = match (k.caller, k.caller_uncertain) {
                    (true, _) if alone => None,
                    (true, _) => Some(Doubt::OtherKey(c, k.key)),
                    (false, true) => Some(Doubt::Key(c, k.key)),
                    (false, false) => continue,
                };
                let used = self.may(g, s, Action::Read, k.key);
                all.push(match doubt {
                    Some(doubt) if used != self.f.truth() => {
                        let settled = self.settled(doubt);
                        self.f.either(used, settled)
                    }
                    _ => used,
                });
            }
        }
        self.f.and(all)
    }

    /// `s`, once held, assumes `t` (docs/grant-scope.md, Trust). Nobody assumes a set that is still to be
    /// created.
    fn assumes(&mut self, g: usize, s: usize, t: usize) -> Lit {
        let m = self.m;
        let (from, to) = (&m.permission_sets[s], &m.permission_sets[t]);
        let [named, account] = self.trusts(s, t);
        let trusted = self.f.either(named, account);
        let open = to.trusts.is_none();
        if !to.created_by.is_empty() || (!open && trusted == self.f.falsity()) {
            return self.f.falsity();
        }
        let obj = Object::Set(PermissionSetId(t as u32));
        let (own, denied) = self.documents(g, s, Action::Assume, obj);
        let same = from.account.is_none() || to.account.is_none() || from.account == to.account;
        let by_allow = match open {
            true => own,
            false => self.f.both(own, trusted),
        };
        let allowed = match same {
            true => self.f.either(by_allow, named),
            false => by_allow,
        };
        if allowed == self.f.falsity() {
            return allowed;
        }
        let all = vec![allowed, -denied, self.placed(s), self.placed(t)];
        self.f.and(all)
    }

    // ---- what an operator holds and does ------------------------------------------------------------

    /// That whoever holds a login at the places of `g` gets to `c`.
    fn enters(&mut self, g: usize, c: ComponentId) -> Lit {
        if let Some(l) = self.gets_to(g, c) {
            return l;
        }
        match self.entered[g].contains(&c) {
            true => self.f.truth(),
            false => self.settled(Doubt::Route(c)),
        }
    }

    /// What some held set does to `c`: one that is held by a login alone does it where the login leads.
    /// `aim`: the check asks about `c`, and does not only read it on the way.
    fn done(&mut self, g: usize, held: &[Held], a: Action, c: ComponentId, aim: bool) -> Lit {
        let f = self.f.falsity();
        let mut any = Vec::new();
        for (s, by) in held.iter().enumerate() {
            if by.any == f {
                continue;
            }
            let does = self.does(g, s, a, c);
            if does == f {
                continue;
            }
            self.acts(s, c, aim);
            let plain = self.takes(a, c, false, aim);
            let plain = self.f.both(by.plain, plain);
            let way = match by.any == by.plain {
                true => plain,
                false => {
                    let enters = self.enters(g, c);
                    let login = self.f.both(by.any, enters);
                    let takes = self.takes(a, c, true, aim);
                    let login = self.f.both(login, takes);
                    self.f.either(plain, login)
                }
            };
            any.push(self.f.both(way, does));
        }
        self.f.or(any)
    }

    /// The sets the subject starts with, and what makes each sure.
    fn start(&mut self) -> Vec<Held> {
        let f = self.f.falsity();
        let mut held = vec![Held { any: f, plain: f }; self.m.permission_sets.len()];
        let stands = self.stands();
        for s in start_sets(self.m, self.subject) {
            let anyone = self.m.permission_set(s).anyone;
            let l = match self.subject {
                Holder::Component(c)
                    if !anyone && self.m.component(c).uncertain.runs_as.contains(&s) =>
                {
                    self.settled(Doubt::RunsAs(c, s))
                }
                _ => self.f.truth(),
            };
            let usable = self.usable(s.index());
            let l = self.f.and(vec![l, stands, usable]);
            held[s.index()] = Held { any: l, plain: l };
        }
        held
    }

    /// Builds what is held and done in each group of places.
    fn build(&mut self) -> Result<(), Stopped> {
        let m = self.m;
        let f = self.f.falsity();
        let n = m.permission_sets.len();
        let unlocking: Vec<ComponentId> = (0..m.components.len() as u32)
            .map(ComponentId)
            .filter(|&c| !m.component(c).unlocks.is_empty())
            .collect();
        let start = self.start();
        // An identity of a file from before the marks names no resource, so nobody can tell it from a set
        // that somebody wrote, and one declaration of such a file is a doubt on all.
        let old = match unmarked(self.m).is_empty() {
            true => self.f.truth(),
            false => self.settled(Doubt::Unmarked),
        };
        for g in 0..self.groups.len() {
            let mut held = start.clone();
            let mut steps: BTreeMap<usize, Vec<(usize, Lit)>> = BTreeMap::new();
            // A way to hold a set is a chain of steps, each from one set that is held, by a login or not.
            for _ in 0..2 * n + 1 {
                self.stop.check()?;
                for s in (0..n).filter(|&s| held[s].any != f) {
                    if let std::collections::btree_map::Entry::Vacant(at) = steps.entry(s) {
                        let all = (0..n).filter(|&t| t != s);
                        let all = all.map(|t| (t, self.assumes(g, s, t)));
                        let all: Vec<(usize, Lit)> = all.filter(|&(_, l)| l != f).collect();
                        let used = all.into_iter().map(|(t, l)| {
                            let usable = self.usable(t);
                            (t, self.f.both(l, usable))
                        });
                        at.insert(used.collect());
                    }
                }
                let mut gains: Vec<(Vec<Lit>, Vec<Lit>)> = vec![Default::default(); n];
                for (&s, all) in &steps {
                    for &(t, step) in all {
                        gains[t].0.push(self.f.both(held[s].any, step));
                        gains[t].1.push(self.f.both(held[s].plain, step));
                    }
                }
                for &c in &unlocking {
                    let read = self.done(g, &held, Action::Read, c, false);
                    if read == f {
                        continue;
                    }
                    let comp = m.component(c);
                    for &t in &comp.unlocks {
                        let mut all = vec![read, self.placed(t.index()), self.usable(t.index())];
                        if comp.uncertain.unlocks.contains(&t) {
                            all.push(self.settled(Doubt::Unlocks(c, t)));
                        }
                        gains[t.index()].0.push(self.f.and(all));
                    }
                }
                let mut next = held.clone();
                for (at, (mut any, mut plain)) in next.iter_mut().zip(gains) {
                    plain.push(at.plain);
                    at.plain = self.f.or(plain);
                    any.extend([at.any, at.plain]);
                    at.any = self.f.or(any);
                }
                let same = next == held;
                held = next;
                if same {
                    break;
                }
            }
            let sends = self.sends(g);
            let mut goals = Vec::new();
            for target in self.targets.clone() {
                self.stop.check()?;
                let goal = match target {
                    Target::Component(a, c) => self.done(g, &held, a, c, true),
                    Target::Set(t) => held[t.index()].any,
                };
                goals.push(self.f.and(vec![goal, old, sends]));
            }
            let held = (0..n).filter(|&s| held[s].any != f).collect();
            self.sites.push(Site { steps, held, goals });
        }
        Ok(())
    }

    // ---- the verdict --------------------------------------------------------------------------------

    /// The goals of every place and target.
    fn goals(&self) -> Vec<Lit> {
        self.sites.iter().flat_map(|s| s.goals.clone()).collect()
    }

    /// What it means that the account of `c` is not settled: it lies somewhere, and nobody says where.
    fn lost(&self, c: ComponentId) -> Vec<Lit> {
        let choices = self.homes.iter().find(|(x, _)| *x == c);
        let nowhere = choices.map(|(_, all)| all[0].1);
        let settled = self.doubt_at.get(&Doubt::Account(c));
        nowhere
            .into_iter()
            .chain(settled.copied())
            .map(|l| -l)
            .collect()
    }

    fn verdict(&mut self, best: &mut Vec<(ComponentId, Home)>) -> Result<CanVerdict, Stopped> {
        // Of a target that names nothing, nothing is said.
        if self.targets.is_empty() {
            return Ok(CanVerdict::NotDecided);
        }
        self.build()?;
        let goals = self.goals();
        let fails = self.f.or(goals.iter().map(|&g| -g).collect());
        let mut asked = vec![fails];
        asked.extend(self.taken().into_iter().map(|d| self.doubt_at[&d]));
        for c in self.without_account() {
            asked.extend(self.lost(c));
        }
        let asked = self.f.and(asked);
        let note = "some place or target fails, for some settling of what is not known";
        if !self.f.query(asked, note)? {
            return Ok(CanVerdict::Met);
        }
        let mut asked = goals;
        asked.extend(self.doubts.iter().map(|&(_, l)| l));
        let asked = self.f.and(asked);
        let note = "every place and target works, with every doubt in the subject's favour";
        if !self.f.query(asked, note)? {
            return Ok(CanVerdict::Unmet);
        }
        for (c, choices) in &self.homes {
            let at = choices.iter().find(|(_, l)| self.f.value(*l));
            best.extend(at.map(|(home, _)| (*c, *home)));
        }
        Ok(CanVerdict::NotDecided)
    }

    /// The denials that an account says are not there, of those that would cover a step of the check.
    fn taken(&self) -> Vec<Doubt> {
        let all = self.doubts.iter().map(|&(d, _)| d);
        all.filter(|d| matches!(d, Doubt::Taken(_))).collect()
    }

    /// The components whose account is in doubt.
    fn without_account(&self) -> Vec<ComponentId> {
        let mut out: Vec<ComponentId> = self.homes.iter().map(|(c, _)| *c).collect();
        for (d, _) in &self.doubts {
            if let Doubt::Account(c) = d {
                if !out.contains(c) {
                    out.push(*c);
                }
            }
        }
        out
    }

    // ---- why ----------------------------------------------------------------------------------------

    /// The doubts that are enough for `met` when they are settled as the subject would have it, none of which
    /// can be left out. Each unknown account is settled as in `best`.
    fn rests_on(&mut self, best: &[(ComponentId, Home)]) -> Result<Vec<String>, Stopped> {
        if self.targets.is_empty() {
            return Ok(vec!["rests on a target: the check names none".to_string()]);
        }
        // The account of a component is one doubt, whether its place or its owner decides.
        let accounts = self.without_account().into_iter().map(Doubt::Account);
        let others = self.doubts.iter().map(|&(d, _)| d);
        let others = others.filter(|d| !matches!(d, Doubt::Account(_)));
        let all: Vec<Doubt> = others.chain(accounts).collect();
        // What an account claims is settled already: it is kept while the open ones are chosen, so that the claim
        // gives the same list as an `override` of each.
        let (taken, open): (Vec<Doubt>, Vec<Doubt>) =
            all.iter().partition(|d| matches!(d, Doubt::Taken(_)));
        let open = self.least(open, &taken, &all, best, &[])?;
        let taken = self.least(taken, &open, &all, best, &[])?;
        let text = |d: &Doubt| {
            let text = d.text(self.m, &self.groups, &self.entered);
            match d {
                Doubt::Taken(_) => text,
                _ => format!("rests on {text}"),
            }
        };
        Ok(open.iter().chain(&taken).map(text).collect())
    }

    /// Those of `some` that are enough for `met` beside `settled` where `given` holds, none of which can be left
    /// out, when all of them are enough. The others of `all` go against the subject.
    fn least(
        &mut self,
        some: Vec<Doubt>,
        settled: &[Doubt],
        all: &[Doubt],
        best: &[(ComponentId, Home)],
        given: &[Lit],
    ) -> Result<Vec<Doubt>, Stopped> {
        let mut kept = some.clone();
        // Whole stretches go at once: most of the doubts of a large state decide nothing.
        let mut stretches = vec![(0, some.len())];
        while let Some((from, to)) = stretches.pop() {
            if from == to {
                continue;
            }
            let rest: Vec<Doubt> = kept
                .iter()
                .copied()
                .filter(|d| !some[from..to].contains(d))
                .collect();
            if self.suffices(&[settled, &rest].concat(), all, best, given)? {
                kept = rest;
            } else if to - from > 1 {
                let mid = (from + to) / 2;
                stretches.push((mid, to));
                stretches.push((from, mid));
            }
        }
        Ok(kept)
    }

    /// Whether the check is met once `settled` are, and the others of `all` go against the subject, where `given`
    /// holds.
    fn suffices(
        &mut self,
        settled: &[Doubt],
        all: &[Doubt],
        best: &[(ComponentId, Home)],
        given: &[Lit],
    ) -> Result<bool, Stopped> {
        let goals = self.goals();
        let mut asked = given.to_vec();
        asked.push(self.f.or(goals.iter().map(|&g| -g).collect()));
        for d in all {
            let is = settled.contains(d);
            match d {
                Doubt::Account(c) if !is => asked.extend(self.lost(*c)),
                Doubt::Account(c) => {
                    asked.extend(self.doubt_at.get(d));
                    let home = best.iter().find(|(x, _)| x == c);
                    let choices = self.homes.iter().find(|(x, _)| x == c);
                    if let (Some((_, home)), Some((_, choices))) = (home, choices) {
                        let at = choices.iter().filter(|(x, _)| x == home);
                        asked.extend(at.map(|&(_, l)| l));
                    }
                }
                _ => {
                    let l = self.doubt_at[d];
                    asked.push(if is { l } else { -l });
                }
            }
        }
        let asked = self.f.and(asked);
        let note = format!("some place or target fails, with {} settled", settled.len());
        Ok(!self.f.query(asked, &note)?)
    }

    /// The denials that a `met` takes as not there since an account says so, but for those it does not need.
    fn relies_on(&mut self) -> Result<Vec<String>, Stopped> {
        let lost = self.without_account();
        let given: Vec<Lit> = lost.into_iter().flat_map(|c| self.lost(c)).collect();
        let all = self.taken();
        let taken = self.least(all.clone(), &[], &all, &[], &given)?;
        let text = |d: &Doubt| d.text(self.m, &self.groups, &self.entered);
        Ok(taken.iter().map(text).collect())
    }

    /// The way each place gives, places with the same one together.
    fn ways(&mut self) -> Result<Vec<String>, Stopped> {
        let mut ways: Vec<(Vec<Position>, Vec<String>)> = Vec::new();
        // One settling of the unknown stands for all: that which goes against the subject, with each account
        // outside the model.
        let against = self.doubts.iter().map(|&(d, l)| match d {
            Doubt::Taken(_) => l,
            _ => -l,
        });
        let against: Vec<Lit> = against.collect();
        let outside = self.homes.iter().map(|(_, all)| all[1].1);
        let against: Vec<Lit> = against.into_iter().chain(outside).collect();
        for g in 0..self.groups.len() {
            let goals = self.sites[g].goals.iter();
            let asked = self.f.and(goals.chain(&against).copied().collect());
            let note = format!("it works from {}", self.groups[g].places[0].name(self.m));
            let works = self.f.query(asked, &note)?;
            assert!(works, "a check that is met has a way");
            let way = self.way(g);
            let places = &self.groups[g].places;
            match ways.iter_mut().find(|(_, w)| *w == way) {
                Some((at, _)) => at.extend(places),
                None => ways.push((places.clone(), way)),
            }
        }
        if let [(_, way)] = &mut ways[..] {
            return Ok(std::mem::take(way));
        }
        let mut out = Vec::new();
        for (places, way) in ways {
            out.push(format!("from {}:", place_names(self.m, &places)));
            out.extend(way.into_iter().map(|line| format!("  {line}")));
        }
        Ok(out)
    }

    /// The steps to every target from the places of `g`, read from the model of the last query: the shortest
    /// chain to each set, by set name where there are several.
    fn way(&mut self, g: usize) -> Vec<String> {
        let m = self.m;
        let falsity = self.f.falsity();
        let names = |s: usize| m.permission_sets[s].name.as_str();
        let is_on = |ask: &Self, l: Lit| l != falsity && ask.f.value(l);
        let n = m.permission_sets.len();
        // Per set, the lines of the step that gains it, the set it is gained from, and whether by a login.
        type Step = (Vec<String>, Option<usize>, bool);
        let mut gained: Vec<Option<Step>> = vec![None; n];
        let mut starts: Vec<usize> = Vec::new();
        for s in start_sets(m, self.subject) {
            if let Holder::Component(c) = self.subject {
                // One that it may not run as is not what the verdict rests on.
                if self.is_against(Doubt::RunsAs(c, s)) && !m.permission_set(s).anyone {
                    continue;
                }
            }
            if !self.is_usable(s.index()) {
                continue;
            }
            gained[s.index()] = Some((Vec::new(), None, false));
            starts.push(s.index());
        }
        let mut order = super::names_order(m.permission_sets.iter().map(|s| s.name.as_str()));
        // The subject's own sets before those that everybody holds.
        order.sort_by_key(|&s| m.permission_sets[s].anyone);
        let comps = super::names_order(m.components.iter().map(|c| c.name.as_str()));
        loop {
            let mut new: Vec<(usize, Step)> = Vec::new();
            for &s in &order {
                let Some(login) = gained[s].as_ref().map(|(.., login)| *login) else {
                    continue;
                };
                for &(t, step) in self.sites[g].steps.get(&s).into_iter().flatten() {
                    if is_on(self, step) {
                        let line = format!("{} assumes {}", names(s), names(t));
                        new.push((t, (vec![line], Some(s), login)));
                    }
                }
                for &c in &comps {
                    let id = ComponentId(c as u32);
                    let comp = &m.components[c];
                    if comp.unlocks.is_empty()
                        || !self.is_done(g, s, login, Action::Read, id, false)
                    {
                        continue;
                    }
                    let sure = |t: &&PermissionSetId| {
                        !comp.uncertain.unlocks.contains(t) && self.is_usable(t.index())
                    };
                    let sure: Vec<PermissionSetId> =
                        comp.unlocks.iter().filter(sure).copied().collect();
                    let mut all: Vec<&str> = sure.iter().map(|t| names(t.index())).collect();
                    all.sort_unstable();
                    let lines = vec![
                        self.deed(s, Action::Read, id),
                        format!("{} unlocks {}", comp.name, all.join(", ")),
                    ];
                    for t in sure {
                        new.push((t.index(), (lines.clone(), Some(s), true)));
                    }
                }
            }
            let mut grew = false;
            for (t, step) in new {
                // A way without a login goes on where a login does not.
                let better = match &gained[t] {
                    None => true,
                    Some((.., login)) => *login && !step.2,
                };
                if better {
                    gained[t] = Some(step);
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        // What he does himself comes before what he does by way of another set.
        let steps_to = |s: usize| {
            let before = |&s: &usize| gained[s].as_ref().and_then(|(_, before, _)| *before);
            std::iter::successors(Some(s), before).count()
        };
        order.sort_by_key(|&s| (m.permission_sets[s].anyone, steps_to(s)));
        let mut lines: Vec<String> = Vec::new();
        let mut used: Vec<usize> = Vec::new();
        let mut last: Vec<(usize, String, Vec<String>)> = Vec::new();
        for target in self.targets.clone() {
            let by = match target {
                Target::Set(t) => t.index(),
                Target::Component(a, c) => {
                    let does = |s: &&usize| {
                        let login = gained[**s].as_ref().map(|(.., login)| *login);
                        login.is_some_and(|login| self.is_done(g, **s, login, a, c, true))
                    };
                    let Some(&by) = order.iter().find(does) else {
                        continue;
                    };
                    let line = self.deed(by, a, c);
                    let word = format!("{} {} ", names(by), a.verb());
                    let what = line[word.len()..].to_string();
                    match last.iter_mut().find(|(s, w, all)| {
                        *s == by
                            && *w == word
                            && !all.iter().chain([&what]).any(|x| x.contains(','))
                    }) {
                        Some((.., all)) => all.push(what),
                        None => last.push((by, word, vec![what])),
                    }
                    by
                }
            };
            // The steps that lead to it, first to last.
            let mut steps = Vec::new();
            let mut at = Some(by);
            while let Some(s) = at.filter(|s| !used.contains(s)) {
                used.push(s);
                let (of, before, _) = gained[s].as_ref().expect("it is held");
                steps.push(of);
                at = *before;
            }
            for line in steps.into_iter().rev().flatten() {
                if !lines.contains(line) {
                    lines.push(line.clone());
                }
            }
        }
        if let Holder::Component(c) = self.subject {
            let mut runs: Vec<&str> = m
                .component(c)
                .runs_as
                .iter()
                .map(|s| s.index())
                .filter(|s| used.contains(s) && starts.contains(s))
                .map(names)
                .collect();
            runs.sort_unstable();
            if !runs.is_empty() {
                let line = format!("{} runs as {}", m.component(c).name, runs.join(", "));
                lines.insert(0, line);
            }
        }
        lines.extend(
            last.into_iter()
                .map(|(_, word, all)| word + &all.join(", ")),
        );
        if lines.is_empty() {
            lines.push("held from the start".to_string());
        }
        lines
    }

    /// Whether `d` is settled against the subject in the model of the last query.
    fn is_against(&self, d: Doubt) -> bool {
        self.doubt_at.get(&d).is_some_and(|&l| !self.f.value(l))
    }

    /// Whether `s`, held `by_login` alone or not, does `a` to `c` in the model of the last query. Only what
    /// the formula asked is read, so that no gate is built after the solve.
    fn is_done(
        &self,
        g: usize,
        s: usize,
        by_login: bool,
        a: Action,
        c: ComponentId,
        aim: bool,
    ) -> bool {
        let may = |a, c| {
            let l = self.perms.get(&(g, s, a, Object::Component(c)));
            l.is_some_and(|&l| self.f.value(l))
        };
        let keys = self.m.component(c).encrypted_with.iter();
        let keyed = a != Action::Read
            || keys
                .filter(|k| k.caller || k.caller_uncertain)
                .all(|k| may(Action::Read, k.key));
        may(a, c)
            && keyed
            && (!by_login || self.is_there(g, c))
            && self.is_taken(a, c, by_login, aim)
    }

    /// The line of set `s` doing `a` to `c`.
    fn deed(&self, s: usize, a: Action, c: ComponentId) -> String {
        let m = self.m;
        let comp = m.component(c);
        let mut line = format!("{} {} {}", m.permission_sets[s].name, a.verb(), comp.name);
        let keys = comp.encrypted_with.iter();
        let keys: Vec<&str> = keys
            .filter(|k| a == Action::Read && (k.caller || k.caller_uncertain))
            .map(|k| m.component(k.key).name.as_str())
            .collect();
        if !keys.is_empty() {
            line += &format!(", decrypting with {}", keys.join(", "));
        }
        line
    }

    /// From where, and on what, the subject does not do it even with every doubt in his favour.
    fn failures(&mut self, missed: &mut Vec<Missed>) -> Result<Vec<String>, Stopped> {
        let m = self.m;
        let doubts: Vec<Lit> = self.doubts.iter().map(|&(_, l)| l).collect();
        // The targets that fail from the same places, with those.
        let mut fails: Vec<(Vec<Target>, Vec<usize>)> = Vec::new();
        for (i, &target) in self.targets.clone().iter().enumerate() {
            let mut from = Vec::new();
            for g in 0..self.groups.len() {
                let goal = self.sites[g].goals[i];
                let asked = self.f.and([goal].iter().chain(&doubts).copied().collect());
                let place = self.groups[g].places[0].name(m);
                let note = format!("it works on {} from {place}", target.name(m));
                if !self.f.query(asked, &note)? {
                    from.push(g);
                }
            }
            if from.is_empty() {
                continue;
            }
            match fails.iter_mut().find(|(_, at)| *at == from) {
                Some((all, _)) => all.push(target),
                None => fails.push((vec![target], from)),
            }
        }
        let who = self.subject.name(m);
        if fails.is_empty() {
            let all: Vec<&str> = self
                .homes
                .iter()
                .map(|(c, _)| m.component(*c).name.as_str())
                .collect();
            return Ok(vec![format!(
                "no one account of {} lets {who} do it from every place and to every target",
                all.join(", ")
            )]);
        }
        let mut out = Vec::new();
        for (targets, from) in fails {
            let names: Vec<&str> = targets.iter().map(|t| t.name(m)).collect();
            let word = match targets[0] {
                Target::Component(a, _) => a.word(),
                Target::Set(_) => "come to hold",
            };
            let places: Vec<Position> = from
                .iter()
                .flat_map(|&g| self.groups[g].places.clone())
                .collect();
            let at = match from.len() == self.groups.len() {
                true => String::new(),
                false => format!(" from {}", place_names(m, &places)),
            };
            let line = format!("{who} does not {word} {}{at}", names.join(", "));
            let asked = targets.iter().map(|t| {
                let at = self.targets.iter().position(|x| x == t);
                at.expect("a target of the check")
            });
            // An attacker is not stopped by an outage, so nothing is said of one where it is the reason.
            if let Some((down, way)) = self.cut_by(&asked.collect::<Vec<_>>(), &places)? {
                out.push(format!("{line} while {down}"));
                if !way.is_empty() {
                    out.push("with that up:".to_string());
                    out.extend(way.into_iter().map(|line| format!("  {line}")));
                }
                continue;
            }
            out.push(line);
            missed.push(Missed {
                at: out.len(),
                targets,
                places,
            });
        }
        Ok(out)
    }

    /// The chain of the `cannot` for the first of `targets` that the subject reaches from one of `places`
    /// by any escalation.
    fn escalation(
        &self,
        table: &'m Table<'m>,
        targets: &[Target],
        places: Vec<Position>,
    ) -> Result<Option<Vec<String>>, Stopped> {
        let literal = Fixpoint::Literal { most: MOST_CLAUSES };
        let mut b = Build::sent_from(table, self.subject, places, false, &self.stop, literal)?;
        for target in targets {
            let aim = match *target {
                Target::Component(a, c) => {
                    let deed = Deed::parse(a.word()).expect("a data action is a deed");
                    Aim::Do(deed, Data::Component(c))
                }
                Target::Set(s) => Aim::Hold(s),
            };
            if let CannotVerdict::Unmet { chain, .. } = b.cannot(self.subject, &Goal::One(aim))? {
                return Ok(Some(chain));
            }
        }
        Ok(None)
    }
}

impl Target {
    fn name(self, m: &Model) -> &str {
        match self {
            Target::Component(_, c) => &m.component(c).name,
            Target::Set(s) => &m.permission_set(s).name,
        }
    }
}

impl Owner {
    fn name(self, m: &Model) -> &str {
        match self {
            Owner::Set(x) => &m.permission_set(x).name,
            Owner::Policy(x) => &m.policy(x).name,
            Owner::Guardrail(x) => &m.guardrail(x).name,
            Owner::Unread(x) => &m.unread_guardrail(x).name,
            Owner::Component(x) => &m.component(x).name,
        }
    }

    /// Its `allow` or `admits`, and its marked denies.
    fn statements(self, m: &Model) -> (&'static str, &[Statement], &[Statement]) {
        match self {
            Owner::Set(x) => {
                let x = m.permission_set(x);
                ("allow", &x.allow, &x.maybe_deny)
            }
            Owner::Policy(x) => ("allow", &m.policy(x).allow, &m.policy(x).maybe_deny),
            Owner::Guardrail(_) | Owner::Unread(_) => {
                let x = match self {
                    Owner::Guardrail(x) => m.guardrail(x),
                    Owner::Unread(x) => m.unread_guardrail(x),
                    _ => unreachable!("a guardrail"),
                };
                let ceiling = x.ceiling.as_deref().unwrap_or_default();
                ("allow", ceiling, &x.maybe_deny)
            }
            Owner::Component(x) => {
                let admits = m.component(x).admits.as_deref().unwrap_or_default();
                ("admits", admits, &[])
            }
        }
    }
}

impl Doubt {
    /// Where the model writes it, or what it does not say.
    fn text(self, m: &Model, groups: &[Group], entered: &[Vec<ComponentId>]) -> String {
        let comp = |c: ComponentId| &m.component(c).name;
        let set = |s: PermissionSetId| &m.permission_set(s).name;
        match self {
            Doubt::Allow(owner, i) => {
                let (field, all, _) = owner.statements(m);
                format!("{}.{field}: {}", owner.name(m), all[i].text(m))
            }
            Doubt::Deny(owner, i) => {
                let (_, _, all) = owner.statements(m);
                format!("{}.deny: {}", owner.name(m), all[i].text(m))
            }
            Doubt::Trust(t, s) => format!("{}.trusts: {}", set(t), set(s)),
            Doubt::TrustAccount(t, a) => format!("{}.trusts: {}", set(t), m.account(a).name),
            Doubt::RunsAs(c, s) => format!("{}.runsAs: {}", comp(c), set(s)),
            Doubt::Unlocks(c, s) => format!("{}.unlocks: {}", comp(c), set(s)),
            Doubt::Key(c, k) => format!("{}.encryptedWith: caller({})", comp(c), comp(k)),
            Doubt::OtherKey(c, k) => format!(
                "which key the data of {} is under: some may need {}",
                comp(c),
                comp(k)
            ),
            Doubt::Account(c) if m.component(c).account.is_some() => format!(
                "whether the owner of {} lets in a set of another account",
                comp(c)
            ),
            Doubt::Account(c) => {
                format!("the account of {}, which the model does not give", comp(c))
            }
            Doubt::Unplaced(s) => {
                format!("the account of {}, which the model does not give", set(s))
            }
            Doubt::Route(c) => {
                let without = groups
                    .iter()
                    .zip(entered)
                    .filter(|(_, to)| !to.contains(&c));
                let without = without.flat_map(|(g, _)| g.places.iter().copied());
                format!(
                    "the route to {} from {}, which the model does not prove",
                    comp(c),
                    place_names(m, &without.collect::<Vec<_>>())
                )
            }
            Doubt::On(c, n) => format!(
                "whether {} is on {}: its `attaches` says `uncertain({1})`",
                comp(c),
                m.network(n).name
            ),
            Doubt::Eventless(b) => format!(
                "whether {0} is up: the scenario names it, and it has no event of its own that the scenario could stop",
                m.basic_name(b)
            ),
            Doubt::Requires(s) => format!(
                "what has to be up to use {}, which the state does not show; write it as `requires` in an `override`",
                set(s)
            ),
            Doubt::Needs(c) => format!(
                "what {} requires, which the state does not show in full; write it as `requires` in an `override`",
                comp(c)
            ),
            Doubt::Placed(c) => format!(
                "where {} is, which its `oneOf` leaves open: the scenario stops some of those places",
                comp(c)
            ),
            Doubt::Answers(c) => format!(
                "whether the data of {} can be reached while it is down, which the model does not say",
                comp(c)
            ),
            Doubt::Down(b) => format!("{} being up", m.basic_name(b)),
            Doubt::Taken(g) => {
                let g = m.unread_guardrail(g);
                let mut by: Vec<&str> = Vec::new();
                for &a in &g.unseen_in {
                    let says = m.no_unseen_denials(a).expect("each account says so");
                    if !by.contains(&m.account(says).name.as_str()) {
                        by.push(&m.account(says).name);
                    }
                }
                format!(
                    "takes {} as denying nothing, as `noUnseenDenials` of {} says",
                    g.name,
                    by.join(", ")
                )
            }
            Doubt::Unmarked => {
                let all = unmarked(m);
                let (what, count) = (all[0], all.len());
                let more = match count {
                    1 => String::new(),
                    _ => format!(" and {} more", count - 1),
                };
                format!(
                    "what the import did not say: {what}{more} with `terraform` and without `marked: true`, as before the import wrote marks"
                )
            }
        }
    }
}

/// The components, sets, policies and guardrails that name a resource and do not say that their marks are written, in the
/// order of the model.
fn unmarked(m: &Model) -> Vec<&str> {
    let components = m.components.iter();
    let components = components.map(|x| (&x.name, &x.terraform, x.marked));
    let sets = m.permission_sets.iter();
    let sets = sets.map(|x| (&x.name, &x.terraform, x.marked));
    let policies = m.policies.iter();
    let policies = policies.map(|x| (&x.name, &x.terraform, x.marked));
    let guardrails = m.guardrails.iter();
    let guardrails = guardrails.map(|x| (&x.name, &x.terraform, x.marked));
    let all = components.chain(sets).chain(policies).chain(guardrails);
    all.filter(|(_, terraform, marked)| terraform.is_some() && !marked)
        .map(|(name, ..)| name.as_str())
        .collect()
}

/// The targets of `access`, in name order.
fn targets(m: &Model, access: &Access) -> Vec<Target> {
    match access {
        Access::Do(a, data) => {
            let all = super::each::components_of(m, data).into_iter();
            all.map(|c| Target::Component(*a, c)).collect()
        }
        Access::Hold(SetRef::Set(s)) => vec![Target::Set(*s)],
        Access::Hold(SetRef::Pattern(p)) => {
            let all = super::names_order(m.permission_sets.iter().map(|s| s.name.as_str()));
            all.into_iter()
                .filter(|&s| glob(&p.text, &m.permission_sets[s].name, true))
                .map(|s| Target::Set(PermissionSetId(s as u32)))
                .collect()
        }
    }
}

/// One place that a check asks about.
struct Place {
    at: Position,
    /// Whether it is in each network that a condition of the model names.
    told: Vec<bool>,
    /// The components a login surely gets to, of those it may act on, when nothing is down.
    entered: Vec<ComponentId>,
}

/// The places of a check.
struct Places {
    all: Vec<Place>,
    /// The components a login may act on.
    acted: Vec<ComponentId>,
}

impl Places {
    fn new<'m>(m: &'m Model, attack: &mut Attack<'m>, check: &CanCheck) -> Places {
        let admits = m.components.iter().flat_map(|c| c.admits.iter().flatten());
        let all = m.statements().chain(m.maybe_denies()).chain(admits);
        let mut told: Vec<NetworkId> = Vec::new();
        for c in all.flat_map(|st| &st.conditions) {
            let (Condition::From(nets) | Condition::NotFrom(nets)) = c;
            for n in nets {
                if !told.contains(n) {
                    told.push(*n);
                }
            }
        }
        // A login is held once a component that unlocks it is read, and then acts on the others and the targets.
        let all = (0..m.components.len() as u32).map(ComponentId);
        let mut acted: Vec<ComponentId> = all
            .filter(|&c| !m.component(c).unlocks.is_empty())
            .collect();
        if !acted.is_empty() {
            for t in targets(m, &check.access) {
                match t {
                    Target::Component(_, c) if !acted.contains(&c) => acted.push(c),
                    _ => {}
                }
            }
        }
        let all = positions_of(m, check.origin).into_iter().map(|place| {
            let told = told.iter().map(|&n| match place {
                Position::Network(x) => inside(m, x, n),
                Position::Elsewhere => false,
            });
            let told: Vec<bool> = told.collect();
            let mut enters = |c: &ComponentId| {
                let comp = m.component(*c);
                if comp.attaches.is_unwritten() {
                    // A generated component on no network the import could name may be behind any.
                    let stores = comp.ty.as_deref().is_some_and(|t| STORES.contains(&t));
                    return stores || !generated(&comp.terraform, comp.marked);
                }
                match place {
                    Position::Network(n) => attack.surely_connects(n, *c),
                    Position::Elsewhere => false,
                }
            };
            let entered: Vec<ComponentId> = acted.iter().copied().filter(|c| enters(c)).collect();
            Place {
                at: place,
                told,
                entered,
            }
        });
        Places {
            all: all.collect(),
            acted,
        }
    }
}

/// `places` as a check names them: a network stands for its parts when all of them are there.
fn place_names(m: &Model, places: &[Position]) -> String {
    let there = |n: NetworkId| places.contains(&Position::Network(n));
    let whole = |n: NetworkId| {
        let mut all = (0..m.networks.len() as u32).map(NetworkId);
        all.all(|x| there(x) || !inside(m, x, n))
    };
    let mut places = places.to_vec();
    places.sort_by_key(|p| match p {
        Position::Network(n) => (false, n.index()),
        Position::Elsewhere => (true, 0),
    });
    let mut names = Vec::new();
    for p in places {
        names.push(match p {
            Position::Elsewhere => "elsewhere".to_string(),
            Position::Network(n) => {
                if m.network(n).part_of.is_some_and(whole) {
                    continue;
                }
                match whole(n) {
                    true => m.network(n).name.clone(),
                    false => format!("{} itself", m.network(n).name),
                }
            }
        });
    }
    names.join(", ")
}
