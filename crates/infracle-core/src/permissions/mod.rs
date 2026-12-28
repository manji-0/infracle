//! The damage of a stolen credential (docs/permissions.md, docs/grant-scope.md): what an
//! attacker who holds a permission set, or a component that runs as some, comes to hold and do.
//!
//! Each subject is one formula ([`formula`]) over monotone bits per round `k`: `h[k][s]` (the
//! attacker holds `s`), `g[k][s][A]` (`s` is granted `any("*")` with scope `A`, an account or
//! none), `r[k][l]` (layer `l` is revoked: a set's own deny, a `Policy` or a `Guardrail`), and
//! `o[k][c]` (the policy of the `shareable` component `c` is rewritten: docs/data-policies.md,
//! Decision 5). From an `o` bit on, the sets of `c`'s account are allowed on it, and so is a
//! principal of the attacker's own outside, the "outsider". A component with `admits` also asks
//! its own policy (Decision 6), and one with `encryptedWith` its keys (Decision 7): both are read
//! per request and per goal, and add no bit. Whoever reads a component with `unlocks` holds those
//! sets in the next round (Decision 9): one more way to turn an `h` bit on. Whoever writes a
//! component writes those that take their code from it (`codeFrom`, docs/compute-roles.md,
//! Decision 7). The model alone says which those are, at any depth, so a chain of them adds no bit
//! and no round: a write on one is asked as a write on each of [`Model::code_of`].
//! A one-hot choice of the attacker's position is made for each request a condition covers, and
//! the goals are asked under assumptions. Rounds keep a cycle of escalations from holding itself
//! up; each round turns on a bit or the closure is fixed, so the number of bits bounds them.

mod bits;
mod can;
mod each;
pub mod formula;
pub(crate) mod join;
mod table;

use crate::ids::*;
use crate::model::*;
use crate::stop::{Stop, Stopped};
use crate::terraform::iam::glob;
use bits::{ones, BitRows};
pub(crate) use can::warnings as during_warnings;
pub use can::{CanReport, CanVerdict};
use each::{components_of, matches_some, sets_of, Atom, Known};
pub use each::{holders, who, Who, WhoTarget};
use formula::{Batsat, Formula, FxMap, Lit};
use std::collections::{BTreeSet, HashSet};
use std::rc::Rc;
use table::{Admission, Ask, Assume, Picked, Request, Requests, Table};

/// Where the attacker sends a request from: a network of the model, or one it does not declare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    Network(NetworkId),
    Elsewhere,
}

impl Position {
    fn name(self, m: &Model) -> &str {
        match self {
            Position::Network(n) => &m.network(n).name,
            Position::Elsewhere => "elsewhere",
        }
    }
}

/// The places in `origin`, or every place there is.
fn positions_of(m: &Model, origin: Option<NetworkId>) -> Vec<Position> {
    let networks = (0..m.networks.len() as u32).map(NetworkId);
    match origin {
        Some(o) => networks
            .filter(|&x| inside(m, x, o))
            .map(Position::Network)
            .collect(),
        None => networks
            .map(Position::Network)
            .chain([Position::Elsewhere])
            .collect(),
    }
}

/// What a request is done to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Object {
    Component(ComponentId),
    Set(PermissionSetId),
    Account(AccountId),
    Policy(PolicyId),
    Guardrail(GuardrailId),
}

/// The block `compromise` prints for one permission set, read from anywhere: what it reaches, or
/// [`Stopped`] when its formula was given up.
#[derive(Clone, Debug)]
pub struct SetBlock {
    pub set: PermissionSetId,
    pub reach: Result<Reach, Stopped>,
}

/// What the attacker who holds a set comes to hold and do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    /// In name order, the set itself among them.
    pub holds: Vec<PermissionSetId>,
    /// The components it reads, writes and deletes, in name order.
    pub read: Vec<ComponentId>,
    pub write: Vec<ComponentId>,
    pub delete: Vec<ComponentId>,
}

impl Reach {
    /// The components it does the data action `a` to.
    fn of(&mut self, a: Action) -> &mut Vec<ComponentId> {
        match a {
            Action::Read => &mut self.read,
            Action::Write => &mut self.write,
            Action::Delete => &mut self.delete,
            _ => unreachable!("a block asks for the data actions"),
        }
    }
}

/// How one `cannot` came out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CannotVerdict {
    Met,
    /// With the chain the solver's model gives ([`Build::cannot`]).
    Unmet {
        /// The subjects that reach the goal, all of them; the one asked about when it is one.
        by: Vec<Holder>,
        /// That of the first of them.
        chain: Vec<String>,
    },
    /// With footholds: the model leaves out what could make it unmet.
    NotDecided(String),
    /// The check was given up at the deadline or on a cancel: not decided.
    Stopped,
}

/// How one `cannot` came out with its SMT-LIB text when asked for, or [`Stopped`].
type Decided = Result<(CannotVerdict, Option<String>), Stopped>;

/// The verdict of one `cannot`.
#[derive(Clone, Debug)]
pub struct CannotReport {
    pub check: usize,
    pub verdict: CannotVerdict,
}

/// Everything the permission checks print, and the SMT-LIB text of each formula when asked.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub blocks: Vec<SetBlock>,
    pub checks: Vec<CannotReport>,
    /// Every `can`, in source order.
    pub can: Vec<CanReport>,
    /// `(file name, text)`: `<Set>.smt2` for a block, `cannot-<i>.smt2` for a check, and one per
    /// further formula a check with a pattern as its subject reads ([`each`]); none for a subject
    /// that was stopped. `can-<i>.smt2` for a `can`.
    pub smt: Vec<(String, String)>,
}

/// The set blocks (when `blocks`) and every `cannot` verdict of `model`. `stop` is checked
/// before each block and each check, before each round of its formula, and during each solve
/// (docs/lsp.md, stage 3); what it stops is not decided. The CLI passes [`Stop::never`].
pub fn analyse(model: &Model, blocks: bool, smt: bool, stop: &Stop) -> Report {
    let mut report = Report::default();
    let table = Table::new(model, formula::TRUTH);
    let mut known = Known::new(&table, smt, stop);
    if blocks {
        for i in 0..model.permission_sets.len() {
            let s = PermissionSetId(i as u32);
            let reach = stop.check().and_then(|()| set_block(&table, s, smt, stop));
            let reach = reach.map(|(reach, text)| {
                if let Some(text) = text {
                    let name = format!("{}.smt2", model.permission_set(s).name);
                    report.smt.push((name, text));
                }
                known.learn(s, &reach);
                reach
            });
            report.blocks.push(SetBlock { set: s, reach });
        }
    }
    // The checks with one subject first: those with a pattern take a formula per subject, and at a
    // deadline they are not to leave the others undecided.
    let mut decided: Vec<(usize, Decided)> = Vec::new();
    let mut each = Vec::new();
    let mut footholds = Vec::new();
    for (i, check) in model.cannot.iter().enumerate() {
        match &check.subject {
            _ if check.footholds.is_some() => footholds.push(i),
            Attackers::One(holder) => {
                decided.push((i, one_cannot(&table, *holder, check, smt, stop)))
            }
            Attackers::Each { pattern, except } => {
                each.push((i, check, holders(model, &pattern.text, except, false)))
            }
        }
    }
    let mut attack = crate::compromise::Attack::new(model);
    let mut plans = can::Plans::default();
    let all = 0..model.can.len();
    let cans: Vec<_> = all
        .map(|i| can::decide(model, &mut attack, &mut plans, i, smt, stop))
        .collect();
    // Those of the checks that join the permissions with the network.
    let mut joined_smt = Vec::new();
    if model.joins_permissions() && (smt || !footholds.is_empty()) {
        let mut joined = join::Joined::new(model, smt, stop);
        for i in footholds {
            decided.push((i, joined.cannot(i).map(|verdict| (verdict, None))));
        }
        // Their verdicts are those of [`crate::compromise::Attack::report`].
        for i in (0..model.compromise.len()).filter(|&i| smt && model.compromise[i].permissions) {
            if joined.resists(i, model.compromise[i].n as usize).is_err() {
                break;
            }
        }
        joined_smt = joined.into_smt();
    }
    for (i, check, subjects) in each {
        decided.push((i, known.each_cannot(&subjects, check)));
    }
    decided.sort_by_key(|&(i, _)| i);
    for (i, decided) in decided {
        let verdict = match decided {
            Ok((verdict, text)) => {
                let text = text.map(|text| (format!("cannot-{}.smt2", i + 1), text));
                report.smt.extend(text);
                verdict
            }
            Err(Stopped) => CannotVerdict::Stopped,
        };
        report.checks.push(CannotReport { check: i, verdict });
    }
    // Every verdict before the reasons of a `can`, and what asks for the most time last.
    let explained: Vec<_> = cans.into_iter().map(can::Decided::explain).collect();
    for explained in explained {
        let (can, text) = explained.escalate(&table);
        let name = format!("can-{}.smt2", can.check + 1);
        report.smt.extend(text.map(|text| (name, text)));
        report.can.push(can);
    }
    report.smt.extend(known.into_smt());
    report.smt.extend(joined_smt);
    report
}

/// The verdict of `check` for `holder` alone, and its SMT-LIB text when `smt`. Its formula,
/// numbering and query stay as before P49: the chain is read from the model batsat finds for them
/// (docs/sat-performance.md, Decision 1).
fn one_cannot(
    table: &Table,
    holder: Holder,
    check: &CannotCheck,
    smt: bool,
    stop: &Stop,
) -> Decided {
    stop.check()?;
    let literal = Fixpoint::Literal { most: MOST_CLAUSES };
    let mut b = Build::new(table, holder, check.origin, smt, stop, literal)?;
    let verdict = b.cannot(holder, &check.goal)?;
    Ok((verdict, b.f.smt().map(str::to_string)))
}

/// The block of set `s`, and its SMT-LIB text when `smt`. Its rounds stop at the first round
/// equal to the one before as a function (Decision 3), and its goals are read from models
/// ([`answer_together`], Decision 2): only answers are printed, so any SAT-sound encoding gives
/// the same block (docs/sat-performance.md).
fn set_block(
    table: &Table,
    s: PermissionSetId,
    smt: bool,
    stop: &Stop,
) -> Result<(Reach, Option<String>), Stopped> {
    // The goals in the order the block prints them: the sets held, then each deed on each
    // component.
    let atoms: Vec<Atom> = each::every_atom(table);
    let mut b = Build::new(table, Holder::Set(s), None, smt, stop, Fixpoint::Function)?;
    let answers = b.answers(&atoms)?;
    let mut reach = Reach {
        holds: Vec::new(),
        read: Vec::new(),
        write: Vec::new(),
        delete: Vec::new(),
    };
    for (&atom, &reached) in atoms.iter().zip(&answers) {
        match atom {
            _ if !reached => {}
            Atom::Hold(t) => reach.holds.push(t),
            Atom::Do(a, c) => reach.of(a).push(c),
        }
    }
    Ok((reach, b.f.smt().map(str::to_string)))
}

/// Whether each goal can be true (Decision 2, (R)). One query asks the disjunction of the goals
/// still open; every goal true in its model can be true, and the rest are asked again together,
/// until a disjunction is unsatisfiable, which settles every goal in it as false. Each
/// satisfiable query settles at least one goal (its model makes the disjunction true), so the
/// queries are at most the goals that can be true, plus one.
fn answer_together(f: &mut Formula<Batsat>, goals: &[Lit]) -> Result<Vec<bool>, Stopped> {
    let mut known: Vec<Option<bool>> = goals
        .iter()
        .map(|&g| (g == f.falsity()).then_some(false))
        .collect();
    loop {
        let open: Vec<usize> = (0..goals.len()).filter(|&j| known[j].is_none()).collect();
        if open.is_empty() {
            break;
        }
        let any = f.or(open.iter().map(|&j| goals[j]).collect());
        if !f.query(any, &format!("some of {} open goals", open.len()))? {
            for j in open {
                known[j] = Some(false);
            }
            break;
        }
        let mut settled = false;
        for j in open {
            if f.value(goals[j]) {
                known[j] = Some(true);
                settled = true;
            }
        }
        assert!(settled, "a model of a disjunction makes none of it true");
    }
    Ok(known.into_iter().map(|x| x == Some(true)).collect())
}

/// The indices of `names`, in name order.
fn names_order<'a>(names: impl Iterator<Item = &'a str>) -> Vec<usize> {
    let mut v: Vec<(&str, usize)> = names.enumerate().map(|(i, n)| (n, i)).collect();
    v.sort();
    v.into_iter().map(|(_, i)| i).collect()
}

/// The sets the attacker of `subject` holds from the start: the subject, or the sets a component
/// subject runs as, and every `anyone` set (docs/grant-scope.md, Outsiders).
pub fn start_sets(m: &Model, subject: Holder) -> Vec<PermissionSetId> {
    let mut out: Vec<PermissionSetId> = match subject {
        Holder::Set(s) => vec![s],
        Holder::Component(c) => m.component(c).runs_as.clone(),
    };
    for (i, s) in m.permission_sets.iter().enumerate() {
        let id = PermissionSetId(i as u32);
        if s.anyone && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// The account a `Policy` lives in: its own, or else that of the set it is attached to
/// (docs/grant-scope.md, Scope: a `Policy` lives in its set's account).
pub fn policy_account(m: &Model, p: PolicyId) -> Option<AccountId> {
    m.policy(p).account.or_else(|| {
        m.permission_sets
            .iter()
            .find(|s| s.policies.contains(&p))
            .and_then(|s| s.account)
    })
}

/// The formula of one subject.
struct Build<'m> {
    m: &'m Model,
    f: Formula<Batsat>,
    positions: Vec<Position>,
    start: Vec<bool>,
    /// What the documents say, shared with the formulas of the other subjects.
    t: &'m Table<'m>,
    /// The requests that are not in [`Table::requests`].
    requests: FxMap<(usize, Action, Object), Rc<Request>>,
    /// Per set held in some round, its requests and their literals.
    holders: Vec<Option<Held>>,
    /// The round the literals of `holders` are of ([`Build::enter`]).
    round: usize,
    /// Per request, the literals its last [`Build::perm`] read (the grants of its scopes and its
    /// layers' revokes) and the literal it gave. The same inputs give the same gates, which exist
    /// already, so reusing the literal adds no variable, no clause and no SMT-LIB line.
    perms: FxMap<(usize, Action, Object), (Vec<Lit>, Lit)>,
    /// Whether a component is written itself at the end, once a goal on one that runs its code asked.
    written: FxMap<ComponentId, Lit>,
    /// `h[k][s]`, `g[k][s][scope]` (scope: an account's index, or the number of accounts for
    /// none; the sets' rows after one another) and `r[k][layer]` (a set, then the policies, then
    /// the guardrails), per round. Rounds with the same literals share them.
    h: Vec<Row>,
    g: Vec<Row>,
    r: Vec<Row>,
    /// `o[k][i]`: the policy of `shareable[i]` is rewritten.
    o: Vec<Row>,
    /// Checked before each round; the solver checks it during each solve.
    stop: Stop,
    fixpoint: Fixpoint,
}

/// The literals of one kind of bit in one round.
type Row = Rc<Vec<Lit>>;

/// A set the attacker holds in some round: its plain requests, and what each gives in the round
/// the formula is at. The same inputs give the same gates, which exist already, so a literal read
/// here instead of built again adds no variable, no clause and no SMT-LIB line.
struct Held {
    requests: Rc<Requests>,
    /// Counts the changes of what the requests read: the grants of the set and the revokes of its
    /// layers. A literal below is good for the version it was built at.
    version: u32,
    /// Per plain request: whether the set may do it, and whether a layer blocks it.
    may: Vec<(u32, Lit)>,
    blocked: Vec<(u32, Lit)>,
}

/// What differs in a round from the one before, for the held sets.
struct Changes {
    /// The sets that were not held, or for which something a request of theirs reads is another
    /// literal: what they may do is asked again. In order.
    asked: Vec<usize>,
    /// In one row, the sets that were held by another literal.
    moved: BitRows,
}

impl Changes {
    fn has(&self, s: usize) -> bool {
        self.moved.has(0, s) || self.asked.binary_search(&s).is_ok()
    }
}

/// The clauses the rounds of a `cannot` may add before they stop as those of a set block do
/// (docs/sat-performance.md, Decision 8). The largest formula of the models in the repository has 13,080.
const MOST_CLAUSES: usize = 1_000_000;

/// Where the rounds stop: both at a round equal to the one before, which is the fixpoint (each
/// round is a function of the one before), and at the bound `K` otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fixpoint {
    /// Equal literal by literal: a `cannot`, whose formula stays as it was (Decision 1). When the
    /// rounds up to `K` would add more than `most` clauses, as many each as the last one did, equal
    /// as functions, asked of a second solver (Decision 8).
    Literal { most: usize },
    /// Equal as functions of the inputs, asked by one solve per round after the literal test:
    /// a set block (Decision 3).
    Function,
}

impl<'m> Build<'m> {
    fn new(
        t: &'m Table<'m>,
        subject: Holder,
        origin: Option<NetworkId>,
        smt: bool,
        stop: &Stop,
        fixpoint: Fixpoint,
    ) -> Result<Self, Stopped> {
        let m = t.m;
        Build::sent_from(t, subject, positions_of(m, origin), smt, stop, fixpoint)
    }

    /// [`Build::new`] for an attacker who sends from one of `positions`.
    fn sent_from(
        t: &'m Table<'m>,
        subject: Holder,
        positions: Vec<Position>,
        smt: bool,
        stop: &Stop,
        fixpoint: Fixpoint,
    ) -> Result<Self, Stopped> {
        let m = t.m;
        let n = m.permission_sets.len();
        let mut start = vec![false; n];
        for s in start_sets(m, subject) {
            start[s.index()] = true;
        }
        let mut f = Formula::new(Batsat::new(stop), smt);
        if matches!(fixpoint, Fixpoint::Literal { .. }) {
            f = f.with_second(Batsat::new(stop));
        }
        let mut b = Build {
            m,
            f,
            positions,
            start,
            t,
            requests: Default::default(),
            holders: (0..n).map(|_| None).collect(),
            round: 0,
            perms: Default::default(),
            written: Default::default(),
            h: Vec::new(),
            g: Vec::new(),
            r: Vec::new(),
            o: Vec::new(),
            stop: stop.clone(),
            fixpoint,
        };
        b.rounds()?;
        Ok(b)
    }

    fn top(&self) -> usize {
        self.h.len() - 1
    }

    fn position_name(&self, p: Position) -> &str {
        p.name(self.m)
    }

    /// The request a condition covers or whose target has a policy of its own, built once.
    fn request(&mut self, s: usize, a: Action, obj: Object) -> Rc<Request> {
        if let Some(r) = self.requests.get(&(s, a, obj)) {
            return Rc::clone(r);
        }
        let m = self.m;
        // The outsider holds no document: only an opened policy lets it in.
        let set = m.permission_sets.get(s);
        let scope = set.and_then(|x| x.account);
        let slot = self.t.slot(obj).filter(|_| {
            let xa = self.t.account_of(obj);
            set.is_none() || scope.is_none() || xa.is_none() || scope == xa
        });
        // The entries of the target's own policy: whether each names the set, or its account.
        let entries: Option<(Picked, Picked)> = match (obj, set) {
            (Object::Component(c), Some(_)) if self.t.applies(a, obj) => {
                m.component(c).admits.as_deref().map(|list| {
                    let who = |hit: &dyn Fn(&Grantee) -> bool| {
                        list.iter()
                            .filter(|st| st.action.covers(a) && st.targets.iter().any(hit))
                            .collect::<Picked>()
                    };
                    (
                        who(&|t| matches!(t, Grantee::Set(x) if x.index() == s)),
                        who(&|t| match t {
                            Grantee::Account(x) => scope.is_some_and(|sa| m.within(sa, *x)),
                            _ => false,
                        }),
                    )
                })
            }
            _ => None,
        };
        let parts = self.t.parts(s, a, obj);
        let conditional = parts.conditional()
            || entries
                .iter()
                .flat_map(|(x, y)| x.iter().chain(y))
                .any(|st| !st.conditions.is_empty());
        let context = conditional.then(|| {
            let lits: Vec<(Position, Lit)> = self
                .positions
                .clone()
                .into_iter()
                .map(|p| {
                    let note = format!(
                        "{} {} {} from {}",
                        self.t.holder_name(s),
                        a.word(),
                        self.t.object_name(obj),
                        self.position_name(p)
                    );
                    (p, self.f.input(&note))
                })
                .collect();
            let only: Vec<Lit> = lits.iter().map(|&(_, l)| l).collect();
            self.f.exactly_one(&only);
            lits
        });
        let ctx = context.as_deref();
        let any = |b: &mut Self, list: &[&Statement]| -> Lit {
            let lits = list.iter().map(|st| b.condition(st, ctx)).collect();
            b.f.or(lits)
        };
        let mut own = vec![any(self, &parts.own_allow)];
        let mut layers = Vec::new();
        if set.is_some() {
            layers.push((self.t.layer_of_set(s), any(self, &parts.own_deny)));
        }
        for (p, allows, denies) in &parts.policies {
            let allowed = any(self, allows);
            let denied = any(self, denies);
            own.push(self.f.both(allowed, -denied));
            layers.push((self.t.layer_of_policy(*p), denied));
        }
        for (g, denies, ceiling) in &parts.guards {
            let denied = any(self, denies);
            let outside = match ceiling {
                Some(c) => {
                    let inside = any(self, c);
                    -inside
                }
                None => self.f.falsity(),
            };
            let blocks = self.f.or(vec![denied, outside]);
            layers.push((self.t.layer_of_guardrail(*g), blocks));
        }
        let falsity = self.f.falsity();
        layers.retain(|&(_, l)| l != falsity);
        // A block prints answers only, so it leaves out a way in that another term of the same
        // disjunction has already: a `cannot` keeps it, for the chain that names the set.
        let known = self.fixpoint == Fixpoint::Function
            && set.is_some()
            && self.t.slot(obj).is_some()
            && !self.t.by_one_identity(a, obj)
            && self.outsider_as_well(a, obj, &layers);
        let opened = slot.filter(|_| !known);
        let admission = entries.map(|(named, account)| {
            let same = scope.is_none() || self.t.account_of(obj).is_none_or(|x| Some(x) == scope);
            Admission {
                named: any(self, &named),
                account: any(self, &account),
                same,
                opened: self.t.slot(obj).filter(|_| !same && !known),
            }
        });
        let r = Rc::new(Request {
            own: self.f.or(own),
            granted: parts.granted,
            opened,
            admission,
            layers,
            context,
        });
        self.requests.insert((s, a, obj), Rc::clone(&r));
        r
    }

    /// Whether what a set with `layers` does to `obj` through its opened policy is done without
    /// it too. The bit of the policy itself is in every disjunction `grant` on it is in; the
    /// outsider's request is in every other one ([`Build::outside`]), and is let in whenever the
    /// set is, when each layer that blocks the outsider blocks the set as well.
    fn outsider_as_well(&mut self, a: Action, obj: Object, layers: &[(usize, Lit)]) -> bool {
        if a == Action::Grant {
            return true;
        }
        let truth = self.f.truth();
        let outsider = self.request(self.t.outsider(), a, obj);
        outsider.layers.iter().all(|&(l, covered)| {
            layers
                .iter()
                .any(|&(x, by)| x == l && (by == truth || by == covered))
        })
    }

    /// The statement's conditions, all true at the request's position.
    fn condition(&mut self, st: &Statement, context: Option<&[(Position, Lit)]>) -> Lit {
        let Some(context) = context else {
            return self.f.truth();
        };
        let mut all = Vec::new();
        for c in &st.conditions {
            let (nets, negated) = match c {
                Condition::From(n) => (n, false),
                Condition::NotFrom(n) => (n, true),
            };
            let at: Vec<Lit> = context
                .iter()
                .filter(|(p, _)| match p {
                    Position::Network(x) => nets.iter().any(|&n| inside(self.m, *x, n)),
                    Position::Elsewhere => false,
                })
                .map(|&(_, l)| l)
                .collect();
            let any = self.f.or(at);
            all.push(if negated { self.f.not(any) } else { any });
        }
        self.f.and(all)
    }

    /// Some layer that still holds after `k` rounds blocks the request.
    fn blocked(&mut self, k: usize, r: &Request) -> Lit {
        let lits = r
            .layers
            .iter()
            .map(|&(l, covered)| {
                let lifted = self.r[k][l];
                self.f.both(covered, -lifted)
            })
            .collect();
        self.f.or(lits)
    }

    /// The bit of the grant to set `s` with scope `x` after `k` rounds.
    fn grant_bit(&self, k: usize, s: usize, x: usize) -> Lit {
        self.g[k][s * (self.t.none_scope() + 1) + x]
    }

    /// Moves to round `k`, the next one or the same: gives each set held in it its requests, and
    /// returns what differs from the round before for the held sets.
    fn enter(&mut self, k: usize) -> Changes {
        self.round = k;
        let scopes = self.t.none_scope() + 1;
        let f = self.f.falsity();
        let other = |rows: &[Row]| k > 0 && !Rc::ptr_eq(&rows[k], &rows[k - 1]);
        let (granted, revoked) = (other(&self.g), other(&self.r));
        let mut asked = Vec::new();
        let mut moved = BitRows::new(1, self.holders.len());
        for s in 0..self.holders.len() {
            let held = self.h[k][s];
            if held == f {
                continue;
            }
            let Some(holder) = &mut self.holders[s] else {
                let requests = self.t.requests(s);
                let none = vec![(0, f); requests.plain.len()];
                self.holders[s] = Some(Held {
                    requests,
                    version: 1,
                    may: none.clone(),
                    blocked: none,
                });
                asked.push(s);
                continue;
            };
            let row = s * scopes..(s + 1) * scopes;
            let reads_other = granted && self.g[k][row.clone()] != self.g[k - 1][row]
                || revoked
                    && holder
                        .requests
                        .layers
                        .iter()
                        .any(|&l| self.r[k][l] != self.r[k - 1][l]);
            if reads_other {
                holder.version += 1;
                asked.push(s);
            }
            if k > 0 && held != self.h[k - 1][s] {
                moved.insert(0, s);
            }
        }
        Changes { asked, moved }
    }

    /// The plain request of `a` on `obj` by `s`, when it is one.
    fn plain(&self, s: usize, a: Action, obj: Object) -> Option<usize> {
        let holder = self.holders.get(s)?.as_ref()?;
        holder.requests.plain_at(self.t.place(a, obj)?)
    }

    /// `s` may do `a` to `obj` after `k` rounds: some document allows it and does not deny it,
    /// and no layer that still holds blocks it.
    fn perm(&mut self, k: usize, s: usize, a: Action, obj: Object) -> Lit {
        if let Some(i) = self.plain(s, a, obj) {
            debug_assert_eq!(k, self.round);
            let holder = self.holders[s].as_ref().expect("it has the request");
            let version = holder.version;
            let (at, l) = holder.may[i];
            if at == version {
                return l;
            }
            let r = Rc::clone(&holder.requests.plain[i]);
            let l = self.may(k, s, &r);
            self.holders[s].as_mut().expect("as above").may[i] = (version, l);
            return l;
        }
        let r = self.request(s, a, obj);
        let read: Vec<Lit> = r
            .granted
            .iter()
            .map(|&x| self.grant_bit(k, s, x))
            .chain(r.opened.map(|i| self.o[k][i]))
            .chain(r.admission.and_then(|x| x.opened).map(|i| self.o[k][i]))
            .chain(r.layers.iter().map(|&(l, _)| self.r[k][l]))
            .collect();
        if let Some((last, l)) = self.perms.get(&(s, a, obj)) {
            if *last == read {
                return *l;
            }
        }
        let l = self.may(k, s, &r);
        self.perms.insert((s, a, obj), (read, l));
        l
    }

    /// The literal of request `r` of `s` after `k` rounds.
    fn may(&mut self, k: usize, s: usize, r: &Request) -> Lit {
        let mut allowed = vec![r.own];
        allowed.extend(r.granted.iter().map(|&x| self.grant_bit(k, s, x)));
        let opened = r.opened.map(|i| self.o[k][i]);
        let allowed = match r.admission {
            None => {
                allowed.extend(opened);
                self.f.or(allowed)
            }
            Some(x) => {
                let own = self.f.or(allowed);
                if x.same {
                    let through = self.f.both(own, x.account);
                    let ways = [x.named, through].into_iter().chain(opened).collect();
                    self.f.or(ways)
                } else {
                    let policy = x.opened.map(|i| self.o[k][i]);
                    let gates = [x.named, x.account].into_iter().chain(policy).collect();
                    let admitted = self.f.or(gates);
                    self.f.both(own, admitted)
                }
            }
        };
        // Asked also when nothing allows the request: the gates of a formula and their order are
        // part of what a `cannot` prints (docs/sat-performance.md, Decision 1).
        let blocked = self.blocked(k, r);
        self.f.both(allowed, -blocked)
    }

    /// `s` assumes `t` after `k` rounds (docs/grant-scope.md, Trust).
    fn assumes(&mut self, k: usize, s: usize, t: usize) -> Lit {
        let ts = Object::Set(PermissionSetId(t as u32));
        let holder = self.holders[s].as_ref().expect("a held set");
        match holder.requests.assume[t] {
            Assume::Never => self.f.falsity(),
            Assume::Asked => self.perm(k, s, Action::Assume, ts),
            Assume::Trusted => {
                let Some(i) = self.plain(s, Action::Assume, ts) else {
                    let r = self.request(s, Action::Assume, ts);
                    return -self.blocked(k, &r);
                };
                let holder = self.holders[s].as_ref().expect("as above");
                let version = holder.version;
                let (at, l) = holder.blocked[i];
                if at == version {
                    return -l;
                }
                let r = Rc::clone(&holder.requests.plain[i]);
                let l = self.blocked(k, &r);
                self.holders[s].as_mut().expect("as above").blocked[i] = (version, l);
                -l
            }
        }
    }

    /// The escalation from `s` to `t` in round `k`.
    fn escalation(&mut self, k: usize, s: usize, t: usize) -> Lit {
        let table = self.t;
        let ts = Object::Set(PermissionSetId(t as u32));
        let assumes = self.assumes(k, s, t);
        let passes = self.perm(k, s, Action::Pass, ts);
        if table.running[t].is_empty() {
            return self.f.either(assumes, passes);
        }
        let mut ways = vec![assumes, passes];
        for x in &table.running[t] {
            ways.push(self.perm(k, s, Action::Write, Object::Component(x.write)));
        }
        self.f.or(ways)
    }

    /// `s`, held after `k` rounds, does what `can` says.
    fn holds_and(&mut self, k: usize, s: usize, can: Lit) -> Lit {
        if can == self.f.falsity() {
            return can;
        }
        self.f.both(self.h[k][s], can)
    }

    /// Whom to ask for each bit of `ask`: for each set of `asked`, the bits no plain request
    /// decides, and the first bit each plain request does. [`Build::refresh`] adds the others of a
    /// request that gives something. A bit left out has a false term, whose gates, those of the
    /// layers, exist since the first one was asked: skipping it leaves the formula as it is.
    fn visit(&self, ask: Ask, asked: &[usize], visits: &mut Visits) {
        for &s in asked {
            let holder = self.holders[s].as_ref().expect("a held set");
            let of = holder.requests.bits(ask);
            for &bit in &of.always {
                visits.add(bit, s);
            }
            for &bit in of.by_plain.iter().filter_map(|bits| bits.first()) {
                visits.add(bit, s);
                visits.first.insert(bit, s);
            }
        }
    }

    /// The terms of `bit` for round `k`: a held set, and what `can` says it does. `can` is asked of
    /// the sets `visits` has for the bit, and for any other its answer is the literal it was: a set
    /// that is held by another literal needs only the gate of the two.
    fn refresh(
        &mut self,
        k: usize,
        terms: &mut Terms,
        bit: usize,
        moved: &BitRows,
        visits: &mut Visits,
        mut can: impl FnMut(&mut Self, usize) -> Lit,
    ) {
        let table = self.t;
        let f = self.f.falsity();
        let visited = std::mem::take(&mut visits.any[bit]);
        for (w, &moved) in moved.row(0).iter().enumerate() {
            if moved == 0 && !visited {
                continue;
            }
            let asked = visits.sets.row(bit)[w];
            for s in ones(w, asked | terms.sets.row(bit)[w] & moved) {
                let can = if asked & (1 << (s % 64)) != 0 {
                    can(self, s)
                } else {
                    terms.can[terms.at(bit, s)]
                };
                if visits.first.has(bit, s) {
                    let holder = self.holders[s].as_ref().expect("a held set");
                    for (a, obj) in table.deciding(&holder.requests, visits.ask, bit) {
                        let Some(i) = self.plain(s, a, obj) else {
                            continue;
                        };
                        let bits = &holder.requests.bits(visits.ask).by_plain[i];
                        if bits.first() == Some(&bit) && holder.may[i].1 != f {
                            for &later in &bits[1..] {
                                visits.add(later, s);
                            }
                        }
                    }
                }
                if can != f {
                    let term = self.f.both(self.h[k][s], can);
                    terms.set(bit, s, can, term);
                }
            }
        }
        if visited {
            visits.sets.clear(bit);
            visits.first.clear(bit);
        }
    }

    /// The rounds from the start to the fixpoint, or [`Stopped`] before one of them.
    ///
    /// Each bit of a round is the disjunction of the bit before and of one term per held set. The
    /// order of the gates is that of the bits, and for each bit of the sets. A term is built again
    /// only for a set [`Build::enter`] names, and a disjunction only when something in it
    /// changed: any other would only find gates that exist, so the formula is the one that builds
    /// them all (docs/sat-performance.md, (H) and Implemented (P51)).
    fn rounds(&mut self) -> Result<(), Stopped> {
        let table = self.t;
        let n = self.m.permission_sets.len();
        let scopes = table.none_scope() + 1;
        let layers = table.layers();
        let (t, f) = (self.f.truth(), self.f.falsity());
        let start = self.start.iter().map(|&b| if b { t } else { f }).collect();
        self.h.push(Rc::new(start));
        self.g.push(Rc::new(vec![f; n * scopes]));
        self.r.push(Rc::new(vec![f; layers]));
        let slots = table.shareable.len();
        self.o.push(Rc::new(vec![f; slots]));
        // Every bit is monotone, and a round that turns none on is the fixpoint.
        let bound = n + n * scopes + layers + slots;
        let mut escalates = Terms::new(n, n);
        let mut grants = Terms::new(n, n);
        let mut revokes = Terms::new(layers, n);
        let mut opens = Terms::new(slots, n);
        let mut reads = Terms::new(table.unlocking.len(), n);
        let mut escalators = Visits::new(Ask::Escalate, n, n);
        let mut granters = Visits::new(Ask::Grant, n, n);
        let mut revokers = Visits::new(Ask::Revoke, layers, n);
        // Per set, its `grant` of each account.
        let mut grants_account: Vec<Vec<Lit>> = vec![Vec::new(); n];
        for k in 0..bound {
            self.stop.check()?;
            let clauses = self.f.clauses();
            let changes = self.enter(k);
            let (asked, moved) = (&changes.asked, &changes.moved);
            // Every held set: asked again where a policy that decides the bit was rewritten.
            let held: Vec<usize> = (0..n).filter(|&s| self.h[k][s] != f).collect();
            let opened: Vec<bool> = (0..slots)
                .map(|i| k > 0 && self.o[k][i] != self.o[k - 1][i])
                .collect();
            let reopened = |c: ComponentId| {
                table
                    .slot(Object::Component(c))
                    .is_some_and(|slot| opened[slot])
            };
            // Who reads each component with `unlocks`: as for the escalations, but the policy of a
            // key is asked as well.
            let mut unlocked = vec![Vec::new(); n];
            for (i, &c) in table.unlocking.iter().enumerate() {
                let keys: Vec<ComponentId> = self.m.component(c).caller_keys().collect();
                let again = reopened(c) || keys.iter().any(|&key| reopened(key));
                for &s in &held {
                    if again || changes.has(s) {
                        let term = self.does(k, s, Action::Read, c, &keys);
                        if term != f {
                            reads.set(i, s, term, term);
                        }
                    }
                }
                let outside = self.outside_does(k, Action::Read, c, &keys);
                let read = reads.or(&mut self.f, i, f, outside);
                for set in &self.m.component(c).unlocks {
                    unlocked[set.index()].push(read);
                }
            }
            let mut h = Rc::clone(&self.h[k]);
            self.visit(Ask::Escalate, asked, &mut escalators);
            for (tt, mut also) in unlocked.into_iter().enumerate() {
                if table.running[tt].iter().any(|x| reopened(x.write)) {
                    for &s in &held {
                        escalators.add(tt, s);
                    }
                }
                self.refresh(k, &mut escalates, tt, moved, &mut escalators, |b, s| {
                    b.escalation(k, s, tt)
                });
                for x in &table.running[tt] {
                    also.extend(self.outside(k, Action::Write, x.write));
                }
                let bit = escalates.or(&mut self.f, tt, self.h[k][tt], also);
                set_bit(&mut h, tt, bit);
            }
            let mut g = Rc::clone(&self.g[k]);
            self.visit(Ask::Grant, asked, &mut granters);
            for tt in 0..n {
                let ts = Object::Set(PermissionSetId(tt as u32));
                let x = table.scope_index(self.m.permission_sets[tt].account);
                self.refresh(k, &mut grants, tt, moved, &mut granters, |b, s| {
                    b.perm(k, s, Action::Grant, ts)
                });
                let before = self.grant_bit(k, tt, x);
                let bit = grants.or(&mut self.f, tt, before, None);
                set_bit(&mut g, tt * scopes + x, bit);
                if self.h[k][tt] != f && changes.has(tt) {
                    grants_account[tt] = (0..self.m.accounts.len() as u32)
                        .map(|a| {
                            let obj = Object::Account(AccountId(a));
                            let can = self.perm(k, tt, Action::Grant, obj);
                            let got = self.holds_and(k, tt, can);
                            // The gate of each account comes before the request of the next.
                            let at = tt * scopes + a as usize;
                            let bit = self.f.either(g[at], got);
                            set_bit(&mut g, at, bit);
                            got
                        })
                        .collect();
                } else {
                    for (a, &got) in grants_account[tt].iter().enumerate() {
                        if got != f {
                            let bit = self.f.either(g[tt * scopes + a], got);
                            set_bit(&mut g, tt * scopes + a, bit);
                        }
                    }
                }
            }
            let mut r = Rc::clone(&self.r[k]);
            self.visit(Ask::Revoke, asked, &mut revokers);
            for l in 0..layers {
                let obj = table.layer_object(l);
                self.refresh(k, &mut revokes, l, moved, &mut revokers, |b, s| {
                    b.perm(k, s, Action::Revoke, obj)
                });
                let bit = revokes.or(&mut self.f, l, self.r[k][l], None);
                set_bit(&mut r, l, bit);
            }
            // The outsider's own `grant` needs the policy opened already, so it opens none.
            let mut o = Rc::clone(&self.o[k]);
            for (i, &c) in table.shareable.iter().enumerate() {
                // No plain request is on a component with a policy of its own.
                for &s in &held {
                    if opened[i] || changes.has(s) {
                        let can = self.perm(k, s, Action::Grant, Object::Component(c));
                        let term = self.holds_and(k, s, can);
                        if term != f {
                            opens.set(i, s, can, term);
                        }
                    }
                }
                let bit = opens.or(&mut self.f, i, self.o[k][i], None);
                set_bit(&mut o, i, bit);
            }
            // A row is copied only when a bit of it changes.
            let same = |new: &Row, old: &[Row]| Rc::ptr_eq(new, &old[k]);
            let fixed =
                same(&h, &self.h) && same(&g, &self.g) && same(&r, &self.r) && same(&o, &self.o);
            self.h.push(h);
            self.g.push(g);
            self.r.push(r);
            self.o.push(o);
            if fixed {
                // Each round is a function of the one before: nothing changes from here on.
                break;
            }
            let turns_on = match self.fixpoint {
                Fixpoint::Function => self.turns_a_bit_on(k)?,
                Fixpoint::Literal { most } => {
                    let added = self.f.clauses() - clauses;
                    added * (bound - k - 1) <= most || self.turns_a_bit_on_beside(k)?
                }
            };
            if !turns_on {
                // Round k + 1 equals round k for every choice of the inputs, so every later
                // round equals it too.
                break;
            }
        }
        // The goals and the chain ask what is held at the end.
        self.enter(self.top());
        Ok(())
    }

    /// Whether some bit of round `k + 1` can be on where round `k`'s is off, for some choice of
    /// the inputs (one solve; a constant needs none). Every bit is monotone, so when none can,
    /// the two rounds are equal as functions.
    fn turns_a_bit_on(&mut self, k: usize) -> Result<bool, Stopped> {
        let changed = self.changed(k);
        let on = changed.into_iter().map(|(new, old)| self.f.both(new, -old));
        let on = on.collect();
        let any = self.f.or(on);
        let note = format!("round {} turns on a bit round {k} has off", k + 1);
        self.f.decide(any, &note)
    }

    /// [`Build::turns_a_bit_on`], asked of the second solver: the formula stays as it is.
    fn turns_a_bit_on_beside(&mut self, k: usize) -> Result<bool, Stopped> {
        let changed = self.changed(k);
        let on = self.f.some_turns_on(&changed)?;
        if !on {
            self.f.comment(&format!(
                "the rounds end here: round {} turns on no bit round {k} has off",
                k + 1
            ));
        }
        Ok(on)
    }

    /// The literals of round `k + 1` that are not those of round `k`, each with that one.
    fn changed(&self, k: usize) -> Vec<(Lit, Lit)> {
        let rows = [&self.h, &self.g, &self.r, &self.o].into_iter();
        let rows = rows.filter(|r| !Rc::ptr_eq(&r[k + 1], &r[k]));
        let bits = rows.flat_map(|r| r[k + 1].iter().copied().zip(r[k].iter().copied()));
        bits.filter(|(new, old)| new != old).collect()
    }

    /// The outsider does `a` to `c` after `k` rounds; none for a component without a policy to
    /// rewrite.
    fn outside(&mut self, k: usize, a: Action, c: ComponentId) -> Option<Lit> {
        let obj = Object::Component(c);
        self.t.slot(obj)?;
        Some(self.perm(k, self.t.outsider(), a, obj))
    }

    /// Some held set, or the outsider, does `a` to `c` at the end. A delete is also one of a key
    /// its data is lost with, and a read asks the reader for a key as well where every key is
    /// `caller(K)` (docs/data-policies.md, Decision 7). A write is also one of a component whose code
    /// it runs (docs/compute-roles.md, Decision 7).
    fn goal(&mut self, a: Action, c: ComponentId) -> Lit {
        let keys: Vec<ComponentId> = match a {
            Action::Read => self.m.component(c).caller_keys().collect(),
            _ => Vec::new(),
        };
        let mut any = Vec::new();
        if a == Action::Write && !self.m.component(c).code_from.is_empty() {
            for on in self.reached_by(a, c) {
                let written = match self.written.get(&on) {
                    Some(&l) => l,
                    None => {
                        let mut ways = Vec::new();
                        self.who_does(a, on, &keys, &mut ways);
                        let l = self.f.or(ways);
                        self.written.insert(on, l);
                        l
                    }
                };
                any.push(written);
            }
        } else {
            for on in self.reached_by(a, c) {
                self.who_does(a, on, &keys, &mut any);
            }
        }
        self.f.or(any)
    }

    /// The literals of each held set, and of the outsider, doing `a` to `on` at the end.
    fn who_does(&mut self, a: Action, on: ComponentId, keys: &[ComponentId], any: &mut Vec<Lit>) {
        let k = self.top();
        for s in 0..self.m.permission_sets.len() {
            if self.h[k][s] == self.f.falsity() {
                continue;
            }
            let does = self.does(k, s, a, on, keys);
            if does != self.f.falsity() {
                any.push(does);
            }
        }
        any.extend(self.outside_does(k, a, on, keys));
    }

    /// `s` is held after `k` rounds and does `a` to `on`; with `keys`, it may read one of them
    /// itself.
    fn does(
        &mut self,
        k: usize,
        s: usize,
        a: Action,
        on: ComponentId,
        keys: &[ComponentId],
    ) -> Lit {
        let p = self.perm(k, s, a, Object::Component(on));
        if keys.is_empty() {
            return self.holds_and(k, s, p);
        }
        let mut all = vec![self.h[k][s], p];
        {
            let uses = keys
                .iter()
                .map(|&key| self.perm(k, s, Action::Read, Object::Component(key)))
                .collect();
            all.push(self.f.or(uses));
        }
        self.f.and(all)
    }

    /// [`Build::does`] for the outsider; none for a component without a policy to rewrite.
    fn outside_does(
        &mut self,
        k: usize,
        a: Action,
        on: ComponentId,
        keys: &[ComponentId],
    ) -> Option<Lit> {
        let p = self.outside(k, a, on)?;
        if keys.is_empty() {
            return Some(p);
        }
        let uses = keys
            .iter()
            .filter_map(|&key| self.outside(k, Action::Read, key))
            .collect();
        let uses = self.f.or(uses);
        Some(self.f.both(p, uses))
    }

    /// The components on which `a` is `a` on `c`: itself, for a delete the keys its data is lost
    /// with, and for a write those whose code it runs, nearest first.
    fn reached_by(&self, a: Action, c: ComponentId) -> Vec<ComponentId> {
        let mut out = vec![c];
        match a {
            Action::Delete => out.extend(self.m.keys_of(c)),
            Action::Write => out.extend(self.m.code_of(c)),
            _ => {}
        }
        out
    }

    /// Whether `holder` reaches what is `asked`, with the chain read from the model of its one query.
    ///
    /// The aims of a `both` are asked together. An attacker who reaches each of them reaches them
    /// in one model: a request keeps the position it has at its first use, and nothing it gains
    /// afterwards takes that away (docs/permission-questions.md, Decision 7).
    fn cannot(&mut self, holder: Holder, asked: &Goal) -> Result<CannotVerdict, Stopped> {
        let k = self.top();
        let m = self.m;
        let mut each = Vec::new();
        for aim in asked.aims() {
            let lits = match aim {
                Aim::Hold(_) | Aim::HoldAny { .. } => {
                    let targets = self.target_sets(aim);
                    targets.iter().map(|&t| self.h[k][t.index()]).collect()
                }
                Aim::Do(deed, data) => {
                    let targets = components_of(m, data);
                    let mut lits = Vec::new();
                    for &a in deed.actions() {
                        for &c in &targets {
                            lits.push(self.goal(a, c));
                        }
                    }
                    lits
                }
            };
            each.push(self.f.or(lits));
        }
        let (goal, note) = match asked {
            Goal::One(aim) => {
                let (word, target) = aim.text(m);
                (each[0], format!("cannot {word} {target}"))
            }
            Goal::Both { .. } => (self.f.and(each), format!("cannot {}", asked.text(m))),
        };
        if !self.f.query(goal, &note)? {
            return Ok(CannotVerdict::Met);
        }
        let mut chain = Chain::default();
        let mut last: Vec<String> = Vec::new();
        for aim in asked.aims() {
            // Two aims may end in the same line, as `write(X)` and `any(X)` do.
            for line in self.explain_aim(aim, &mut chain) {
                if !last.contains(&line) {
                    last.push(line);
                }
            }
        }
        let mut lines = Vec::new();
        if let Holder::Component(c) = holder {
            let runs: BTreeSet<usize> = m
                .component(c)
                .runs_as
                .iter()
                .map(|s| s.index())
                .filter(|s| chain.starts.contains(s))
                .collect();
            if !runs.is_empty() {
                let names: BTreeSet<&str> = runs
                    .iter()
                    .map(|&s| m.permission_sets[s].name.as_str())
                    .collect();
                let names: Vec<&str> = names.into_iter().collect();
                lines.push(format!(
                    "{} runs as {}",
                    m.component(c).name,
                    names.join(", ")
                ));
            }
        }
        for (_, step) in chain.steps {
            lines.extend(step);
        }
        lines.extend(last);
        print_creates(m, &mut lines, &chain.held);
        Ok(CannotVerdict::Unmet {
            by: vec![holder],
            chain: lines,
        })
    }

    /// Puts why the attacker reaches `aim` into the chain, and returns the lines of the deed itself:
    /// none for a `"hold"`, whose last step is the one that gains the set.
    fn explain_aim(&mut self, aim: &Aim, chain: &mut Chain) -> Vec<String> {
        let k = self.top();
        let m = self.m;
        let mut last = Vec::new();
        match aim {
            Aim::Hold(_) | Aim::HoldAny { .. } => {
                // The target held in the earliest round (none for the subject itself), then by
                // name.
                let targets = self.target_sets(aim);
                let found = targets
                    .iter()
                    .filter_map(|&t| self.first(&self.h, t.index()).map(|k| (k, t.index())))
                    .min_by_key(|&(k, _)| k);
                if let Some((_, t)) = found {
                    self.explain_held(t, chain);
                }
            }
            Aim::Do(deed, data) => {
                // The request done in the earliest round, then by deed, target and set name.
                let targets = components_of(m, data);
                let mut found: Option<(usize, usize, Action, ComponentId, ComponentId)> = None;
                for &a in deed.actions() {
                    for &c in &targets {
                        for on in self.reached_by(a, c) {
                            for s in self.t.sets.iter().copied().chain([self.t.outsider()]) {
                                let obj = Object::Component(on);
                                let done = |j: usize| {
                                    self.held(j, s)
                                        && self.can(j, s, a, obj)
                                        && (!needs_key(m, a, c) || self.key_used(j, s, c).is_some())
                                };
                                // What is done in a round is done in every later one.
                                let j = first_of(k, done);
                                if j <= k && found.is_none_or(|(best, ..)| j < best) {
                                    found = Some((j, s, a, c, on));
                                }
                            }
                        }
                    }
                }
                if let Some((j, s, a, c, on)) = found {
                    let key = self.key_used(j, s, c).filter(|_| needs_key(m, a, c));
                    last.extend(self.explain_deed(j, s, a, on, key, chain));
                    last.extend(match a {
                        Action::Write => runs_code_of(m, on, c),
                        _ => lost_through(m, c, on),
                    });
                }
            }
        }
        last
    }

    /// The lines of `s` doing `a` to `on` in round `k`, using `key` where it needs one: who admits
    /// it, then the deed. Why it may goes into the chain.
    fn explain_deed(
        &mut self,
        k: usize,
        s: usize,
        a: Action,
        on: ComponentId,
        key: Option<ComponentId>,
        chain: &mut Chain,
    ) -> Vec<String> {
        let m = self.m;
        let obj = Object::Component(on);
        let mut lines: Vec<String> = self.let_in(k, s, a, obj).into_iter().collect();
        self.explain_request(k, s, a, obj, chain);
        let mut line = format!(
            "{} {} {}{}",
            self.t.holder_name(s),
            a.verb(),
            m.component(on).name,
            self.from(s, a, obj)
        );
        if let Some(key) = key {
            let used = Object::Component(key);
            lines.extend(self.let_in(k, s, Action::Read, used));
            self.explain_request(k, s, Action::Read, used, chain);
            line += &format!(
                ", decrypting with {}{}",
                m.component(key).name,
                self.from(s, Action::Read, used)
            );
        }
        lines.push(line);
        lines
    }

    /// The sets a `"hold"` asks about, for the subject of this formula.
    fn target_sets(&self, aim: &Aim) -> Vec<PermissionSetId> {
        sets_of(self.t, aim, |s| self.start[s.index()])
    }

    /// ` from N` when a condition covers the request, `N` the position the model chose.
    fn from(&self, s: usize, a: Action, obj: Object) -> String {
        match self
            .requests
            .get(&(s, a, obj))
            .and_then(|r| r.context.as_ref())
        {
            Some(context) => context
                .iter()
                .find(|(_, l)| self.f.value(*l))
                .map(|&(p, _)| format!(" from {}", self.position_name(p)))
                .unwrap_or_default(),
            None => String::new(),
        }
    }

    /// The request of `s`, when the formula asked it.
    fn asked(&self, s: usize, a: Action, obj: Object) -> Option<Rc<Request>> {
        match self.plain(s, a, obj) {
            Some(i) => {
                let holder = self.holders[s].as_ref()?;
                Some(Rc::clone(&holder.requests.plain[i]))
            }
            None => self.requests.get(&(s, a, obj)).cloned(),
        }
    }

    /// Whether a layer that still holds in round `k` blocks the request, read from the model.
    fn is_blocked(&self, k: usize, r: &Request) -> bool {
        r.layers
            .iter()
            .any(|&(l, covered)| self.f.value(covered) && !self.f.value(self.r[k][l]))
    }

    /// Whether the attacker acts as `s` in round `k`, read from the model: always as the outsider.
    fn held(&self, k: usize, s: usize) -> bool {
        s == self.t.outsider() || self.f.value(self.h[k][s])
    }

    /// Whether `s` may do the request in round `k`, read from the model: no gate is built after
    /// the solve, so every literal read here was part of it.
    fn can(&self, k: usize, s: usize, a: Action, obj: Object) -> bool {
        let Some(r) = self.asked(s, a, obj) else {
            return false;
        };
        let allowed = self.f.value(r.own)
            || r.granted
                .iter()
                .any(|&x| self.f.value(self.grant_bit(k, s, x)));
        let opened = |o: Option<usize>| o.is_some_and(|i| self.f.value(self.o[k][i]));
        let allowed = match r.admission {
            None => allowed || opened(r.opened),
            Some(x) if x.same => {
                self.f.value(x.named) || (allowed && self.f.value(x.account)) || opened(r.opened)
            }
            Some(x) => {
                allowed && (self.f.value(x.named) || self.f.value(x.account) || opened(x.opened))
            }
        };
        allowed && !self.is_blocked(k, &r)
    }

    /// The key of `c` that `s` itself may use in round `k`, for data every key of which is
    /// `caller(K)`.
    fn key_used(&self, k: usize, s: usize, c: ComponentId) -> Option<ComponentId> {
        self.m
            .component(c)
            .caller_keys()
            .find(|&key| self.can(k, s, Action::Read, Object::Component(key)))
    }

    /// `K admits S`, when that alone lets `s` in: no allow of its own says it may.
    fn let_in(&self, k: usize, s: usize, a: Action, obj: Object) -> Option<String> {
        let r = self.asked(s, a, obj)?;
        let x = r.admission.filter(|x| x.same && self.f.value(x.named))?;
        let own = self.f.value(r.own)
            || r.granted
                .iter()
                .any(|&g| self.f.value(self.grant_bit(k, s, g)));
        (!own || !self.f.value(x.account)).then(|| {
            format!(
                "{} admits {}",
                self.t.object_name(obj),
                self.t.holder_name(s)
            )
        })
    }

    /// Whether `s` assumes `t` in round `k`, read from the model.
    fn can_assume(&self, k: usize, s: usize, t: usize) -> bool {
        let ts = Object::Set(PermissionSetId(t as u32));
        let (sa, ta) = (
            self.m.permission_sets[s].account,
            self.m.permission_sets[t].account,
        );
        let same = sa.is_none() || ta.is_none() || sa == ta;
        let trusts = &self.m.permission_sets[t].trusts;
        let named = trusts
            .as_ref()
            .is_some_and(|l| l.contains(&PermissionSetId(s as u32)));
        if same && named {
            return self
                .asked(s, Action::Assume, ts)
                .is_some_and(|r| !self.is_blocked(k, &r));
        }
        (trusts.is_none() || self.t.trust_names(s, t)) && self.can(k, s, Action::Assume, ts)
    }

    /// The first round whose bit `i` is on in the model. A bit that is on stays on.
    fn first(&self, rows: &[Row], i: usize) -> Option<usize> {
        let k = rows.partition_point(|row| !self.f.value(row[i]));
        (k < rows.len()).then_some(k)
    }

    /// Why `s` may do the request in round `k`: it is held, granted when only a grant allows
    /// it, let in by a rewritten policy when only that does, and every layer that would block it is revoked.
    fn explain_request(&mut self, k: usize, s: usize, a: Action, obj: Object, chain: &mut Chain) {
        if s != self.t.outsider() {
            self.explain_held(s, chain);
        }
        let Some(r) = self.asked(s, a, obj) else {
            return;
        };
        let own = self.f.value(r.own);
        let granted = r
            .granted
            .iter()
            .copied()
            .find(|&x| self.f.value(self.grant_bit(k, s, x)));
        // Which of the ways in it is: a grant that gives the allow, a policy that was rewritten.
        let (by_grant, by_policy) = match r.admission {
            None => (!own, r.opened.filter(|_| !own && granted.is_none())),
            Some(x) if self.f.value(x.named) => (!own && !x.same, None),
            Some(x) if self.f.value(x.account) && (own || granted.is_some()) => (!own, None),
            Some(x) if x.same => (false, r.opened),
            Some(x) => (!own, x.opened),
        };
        if let Some(x) = granted.filter(|_| by_grant) {
            self.explain_granted(s, x, chain);
        }
        if let Some(i) = by_policy {
            self.explain_opened(i, chain);
        }
        self.explain_lifts(k, &r, chain);
    }

    /// The revokes that lift the layers that would block a request in round `k`.
    fn explain_lifts(&mut self, k: usize, r: &Request, chain: &mut Chain) {
        for &(l, covered) in &r.layers {
            if self.f.value(covered) && self.f.value(self.r[k][l]) {
                self.explain_revoked(l, chain);
            }
        }
    }

    fn explain_held(&mut self, t: usize, chain: &mut Chain) {
        if !chain.held.insert(t) {
            return;
        }
        let Some(k0) = self.first(&self.h, t) else {
            return;
        };
        if k0 == 0 {
            chain.starts.insert(t);
            return;
        }
        let k = k0 - 1;
        let m = self.m;
        let tname = &m.permission_sets[t].name;
        let ts = Object::Set(PermissionSetId(t as u32));
        let outsider = self.t.outsider();
        for s in self.t.sets.iter().copied().chain([outsider]) {
            if !self.held(k, s) {
                continue;
            }
            let sname = self.t.holder_name(s).to_string();
            let (a, obj, lines) = if s != outsider && self.can_assume(k, s, t) {
                let lines = vec![format!(
                    "{sname} assumes {tname}{}",
                    self.from(s, Action::Assume, ts)
                )];
                (Action::Assume, ts, lines)
            } else if self.can(k, s, Action::Pass, ts) {
                let lines = vec![format!(
                    "{sname} passes {tname}{}",
                    self.from(s, Action::Pass, ts)
                )];
                (Action::Pass, ts, lines)
            } else {
                let mut found = None;
                for x in &self.t.running[t] {
                    let obj = Object::Component(x.write);
                    if self.can(k, s, Action::Write, obj) {
                        let comp = m.component(x.compute);
                        let names: BTreeSet<&str> = comp
                            .runs_as
                            .iter()
                            .map(|x| m.permission_set(*x).name.as_str())
                            .collect();
                        let names: Vec<&str> = names.into_iter().collect();
                        let mut lines: Vec<String> =
                            self.let_in(k, s, Action::Write, obj).into_iter().collect();
                        lines.push(format!(
                            "{sname} writes {}{}",
                            m.component(x.write).name,
                            self.from(s, Action::Write, obj)
                        ));
                        lines.extend(runs_code_of(m, x.write, x.compute));
                        lines.push(format!("{} runs as {}", comp.name, names.join(", ")));
                        found = Some((Action::Write, obj, lines));
                        break;
                    }
                }
                let Some(found) = found else {
                    if let Some(lines) = self.explain_unlocked(k, s, t, chain) {
                        chain.steps.insert((k, lines));
                        return;
                    }
                    continue;
                };
                found
            };
            chain.steps.insert((k, lines));
            self.explain_request(k, s, a, obj, chain);
            return;
        }
    }

    /// The lines of `s` reading a component that unlocks `t` in round `k`, when it does.
    fn explain_unlocked(
        &mut self,
        k: usize,
        s: usize,
        t: usize,
        chain: &mut Chain,
    ) -> Option<Vec<String>> {
        let m = self.m;
        let set = PermissionSetId(t as u32);
        for &c in &self.t.unlocking {
            let sealed = needs_key(m, Action::Read, c);
            let key = self.key_used(k, s, c).filter(|_| sealed);
            if m.component(c).unlocks.contains(&set)
                && self.can(k, s, Action::Read, Object::Component(c))
                && (key.is_some() || !sealed)
            {
                let mut lines = self.explain_deed(k, s, Action::Read, c, key, chain);
                let unlocks = &m.component(c).unlocks;
                let names: BTreeSet<&str> = unlocks
                    .iter()
                    .map(|x| m.permission_set(*x).name.as_str())
                    .collect();
                let names: Vec<&str> = names.into_iter().collect();
                lines.push(format!(
                    "{} unlocks {}",
                    m.component(c).name,
                    names.join(", ")
                ));
                return Some(lines);
            }
        }
        None
    }

    /// Why `t` is granted `any("*")` with scope `x`: a set grants `t`, or `t` grants itself an
    /// account.
    fn explain_granted(&mut self, t: usize, x: usize, chain: &mut Chain) {
        if !chain.granted.insert((t, x)) {
            return;
        }
        let bit = t * (self.t.none_scope() + 1) + x;
        let Some(k1) = self.first(&self.g, bit) else {
            return;
        };
        if k1 == 0 {
            return;
        }
        let k = k1 - 1;
        if x < self.t.none_scope() {
            let obj = Object::Account(AccountId(x as u32));
            if self.f.value(self.h[k][t]) && self.can(k, t, Action::Grant, obj) {
                let line = format!(
                    "{} grants {}{}",
                    self.m.permission_sets[t].name,
                    self.t.object_name(obj),
                    self.from(t, Action::Grant, obj)
                );
                chain.steps.insert((k, vec![line]));
                self.explain_request(k, t, Action::Grant, obj, chain);
                return;
            }
        }
        let ts = Object::Set(PermissionSetId(t as u32));
        for &s in &self.t.sets {
            if self.f.value(self.h[k][s]) && self.can(k, s, Action::Grant, ts) {
                let line = format!(
                    "{} grants {}{}",
                    self.m.permission_sets[s].name,
                    self.m.permission_sets[t].name,
                    self.from(s, Action::Grant, ts)
                );
                chain.steps.insert((k, vec![line]));
                self.explain_request(k, s, Action::Grant, ts, chain);
                return;
            }
        }
    }

    /// Why the policy of `shareable[i]` is rewritten: a held set grants the component.
    fn explain_opened(&mut self, i: usize, chain: &mut Chain) {
        if !chain.opened.insert(i) {
            return;
        }
        let Some(k1) = self.first(&self.o, i) else {
            return;
        };
        if k1 == 0 {
            return;
        }
        let k = k1 - 1;
        let obj = Object::Component(self.t.shareable[i]);
        for &s in &self.t.sets {
            if self.f.value(self.h[k][s]) && self.can(k, s, Action::Grant, obj) {
                let line = format!(
                    "{} grants {}{}",
                    self.m.permission_sets[s].name,
                    self.t.object_name(obj),
                    self.from(s, Action::Grant, obj)
                );
                let mut lines: Vec<String> =
                    self.let_in(k, s, Action::Grant, obj).into_iter().collect();
                lines.push(line);
                chain.steps.insert((k, lines));
                self.explain_request(k, s, Action::Grant, obj, chain);
                return;
            }
        }
    }

    /// Why layer `l` is revoked: a held set revokes it.
    fn explain_revoked(&mut self, l: usize, chain: &mut Chain) {
        if !chain.revoked.insert(l) {
            return;
        }
        let Some(k1) = self.first(&self.r, l) else {
            return;
        };
        if k1 == 0 {
            return;
        }
        let k = k1 - 1;
        let obj = self.t.layer_object(l);
        for &s in &self.t.sets {
            if self.f.value(self.h[k][s]) && self.can(k, s, Action::Revoke, obj) {
                let line = format!(
                    "{} revokes {}{}",
                    self.m.permission_sets[s].name,
                    self.t.object_name(obj),
                    self.from(s, Action::Revoke, obj)
                );
                chain.steps.insert((k, vec![line]));
                self.explain_request(k, s, Action::Revoke, obj, chain);
                return;
            }
        }
    }
}

/// Puts `S creates T` before the first step that names a created set `T`
/// (docs/grant-scope.md, Output): `S` is the creator that step starts with, else a creator
/// the attacker holds.
fn print_creates(m: &Model, lines: &mut Vec<String>, held: &HashSet<usize>) {
    let words = |line: &str| -> Vec<String> {
        line.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .map(str::to_string)
            .collect()
    };
    for set in &m.permission_sets {
        if set.created_by.is_empty() {
            continue;
        }
        let Some(at) = lines.iter().position(|l| words(l).contains(&set.name)) else {
            continue;
        };
        let first = words(&lines[at]).into_iter().next();
        let creator = set
            .created_by
            .iter()
            .find(|c| first.as_deref() == Some(m.permission_sets[c.index()].name.as_str()))
            .or_else(|| set.created_by.iter().find(|c| held.contains(&c.index())))
            .or(set.created_by.first());
        if let Some(c) = creator {
            lines.insert(
                at,
                format!("{} creates {}", m.permission_sets[c.index()].name, set.name),
            );
        }
    }
}

/// The first of `0..=top` for which `on` holds, `top + 1` when it holds for none; `on` keeps
/// holding once it does.
fn first_of(top: usize, on: impl Fn(usize) -> bool) -> usize {
    if !on(top) {
        return top + 1;
    }
    let (mut off, mut at) = (0, top);
    while off < at {
        let mid = (off + at) / 2;
        if on(mid) {
            at = mid;
        } else {
            off = mid + 1;
        }
    }
    at
}

/// Whether `a` on `c` asks the one who does it for a key as well (docs/data-policies.md, Decision 7).
fn needs_key(m: &Model, a: Action, c: ComponentId) -> bool {
    a == Action::Read && m.component(c).caller_keys().next().is_some()
}

/// Why the data of `c` is gone once the key `on` is deleted: one line for each thing `on` takes
/// with it, from the key to `c`. None when `on` is `c` itself.
fn lost_through(m: &Model, c: ComponentId, on: ComponentId) -> Vec<String> {
    let mut lines = Vec::new();
    let mut at = c;
    while at != on {
        let next = m
            .component(at)
            .encrypted_with
            .iter()
            .map(|k| k.key)
            .find(|&k| k == on || m.keys_of(k).contains(&on))
            .expect("`on` is a key of `c`");
        lines.push(format!(
            "{} is encrypted with {}, so its data is lost",
            m.component(at).name,
            m.component(next).name
        ));
        at = next;
    }
    lines.reverse();
    lines
}

/// One line for each component that the code of `source` gets into, up to `c`.
fn runs_code_of(m: &Model, source: ComponentId, c: ComponentId) -> Vec<String> {
    let name = |c: ComponentId| &m.component(c).name;
    let path = m.code_path(source, c);
    let steps = path.windows(2);
    steps
        .map(|w| format!("{} takes its code from {}", name(w[1]), name(w[0])))
        .collect()
}

/// Sets a bit of a round's row, copied from the round before when the first one changes.
fn set_bit(row: &mut Row, i: usize, bit: Lit) {
    if row[i] != bit {
        Rc::make_mut(row)[i] = bit;
    }
}

/// The sets a round asks for each bit of one kind.
struct Visits {
    ask: Ask,
    /// Per bit, the sets, and whether there are any.
    sets: BitRows,
    any: Vec<bool>,
    /// Those for which the bit is the first of some plain request.
    first: BitRows,
}

impl Visits {
    fn new(ask: Ask, bits: usize, sets: usize) -> Self {
        Visits {
            ask,
            sets: BitRows::new(bits, sets),
            any: vec![false; bits],
            first: BitRows::new(bits, sets),
        }
    }

    fn add(&mut self, bit: usize, s: usize) {
        self.sets.insert(bit, s);
        self.any[bit] = true;
    }
}

/// The disjunctions of one kind of bit over the rounds: per bit, the terms of the held sets, the
/// false ones left out, and the gate they last gave.
struct Terms {
    /// The number of sets.
    width: usize,
    /// Per bit, the sets with a term.
    sets: BitRows,
    /// Per bit and set ([`Terms::at`]), what the set may do and its term.
    can: Vec<Lit>,
    term: Vec<Lit>,
    gates: Vec<Disjunction>,
}

#[derive(Clone, Default)]
struct Disjunction {
    /// Some term is not what it was when the gate was built.
    changed: bool,
    /// The bit before, what else was in the disjunction, and its literal; none before the first
    /// round.
    last: Option<(Lit, Vec<Lit>, Lit)>,
}

impl Terms {
    fn new(bits: usize, width: usize) -> Self {
        Terms {
            width,
            sets: BitRows::new(bits, width),
            can: vec![0; bits * width],
            term: vec![0; bits * width],
            gates: vec![Disjunction::default(); bits],
        }
    }

    fn at(&self, bit: usize, s: usize) -> usize {
        bit * self.width + s
    }

    /// The term of set `s` for `bit` is `term` from this round on, which is not false. Bits are
    /// monotone, so it does not become false later.
    fn set(&mut self, bit: usize, s: usize, can: Lit, term: Lit) {
        let i = self.at(bit, s);
        self.sets.insert(bit, s);
        self.can[i] = can;
        if self.term[i] != term {
            self.term[i] = term;
            self.gates[bit].changed = true;
        }
    }

    /// The disjunction of `before`, the terms of `bit` and `also`. The same inputs as in the round
    /// before give the gate that exists.
    fn or(
        &mut self,
        f: &mut Formula<Batsat>,
        bit: usize,
        before: Lit,
        also: impl IntoIterator<Item = Lit>,
    ) -> Lit {
        let d = &mut self.gates[bit];
        let also: Vec<Lit> = also.into_iter().collect();
        if let Some((last, with, l)) = &d.last {
            if !d.changed && *last == before && *with == also {
                return *l;
            }
        }
        d.changed = false;
        let words = self.sets.row(bit).iter().enumerate();
        let row = &self.term[bit * self.width..];
        let terms = words.flat_map(|(w, &bits)| ones(w, bits)).map(|s| row[s]);
        let all = std::iter::once(before).chain(also.iter().copied());
        let l = f.or(all.chain(terms).collect());
        d.last = Some((before, also, l));
        l
    }
}

/// The steps of a counterexample, in the round they happen, then by text.
#[derive(Default)]
struct Chain {
    steps: BTreeSet<(usize, Vec<String>)>,
    starts: BTreeSet<usize>,
    held: HashSet<usize>,
    granted: HashSet<(usize, usize)>,
    revoked: HashSet<usize>,
    opened: HashSet<usize>,
}

/// `UnmatchedPattern`: a pattern of a statement (of a set, a `Policy` or a `Guardrail`), of a
/// guardrail's `bounds`, or the subject, an exception or the target of a `cannot`, that matches no
/// declaration of the kinds it is matched against. A set marked `anyone` or `createdBy` and a guardrail with no account and no
/// `managedFrom` are matched by no pattern (docs/grant-scope.md, Scope).
pub fn unmatched(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let any_component = |p: &str| model.components.iter().any(|c| glob(p, &c.name, true));
    let any_shareable = |p: &str| {
        model
            .components
            .iter()
            .any(|c| c.shareable && glob(p, &c.name, true))
    };
    let shareable = model.components.iter().any(|c| c.shareable);
    let any_set = |p: &str| {
        model
            .permission_sets
            .iter()
            .any(|s| !s.anyone && s.created_by.is_empty() && glob(p, &s.name, true))
    };
    let any_layer = |p: &str| {
        model.policies.iter().any(|x| glob(p, &x.name, true))
            || model.guardrails.iter().any(|g| {
                (g.account.is_some() || !g.managed_from.is_empty()) && glob(p, &g.name, true)
            })
    };
    let any_account = |p: &str| model.accounts.iter().any(|a| glob(p, &a.name, true));
    let mut out = Vec::new();
    let mut warn = |p: &str, span, kinds: &str| {
        out.push(crate::diag::Diagnostic::new(
            crate::diag::Code::UnmatchedPattern,
            span,
            format!("pattern \"{p}\" matches no {kinds}"),
        ));
    };
    // A marked deny keeps nobody from anything here, and a mistyped one would be missing where a
    // check asks whether somebody can. `"*"` there stands for whatever the state does not show.
    let named = |t: &&Grantee| !matches!(t, Grantee::Pattern(p, _) if p == "*");
    let maybe = model.maybe_denies();
    let maybe = maybe.flat_map(|st| st.targets.iter().filter(named).map(move |t| (st, t)));
    let there = model.statements();
    let there = there.flat_map(|st| st.targets.iter().map(move |t| (st, t)));
    for (st, t) in there.chain(maybe) {
        let Grantee::Pattern(p, span) = t else {
            continue;
        };
        let a = st.action;
        let on_components = match a {
            Action::Grant => any_shareable(p),
            _ => a.on_components() && any_component(p),
        };
        let hit = on_components
            || (a.on_sets() && any_set(p))
            || (a.on_layers() && any_layer(p))
            || (a.on_accounts() && any_account(p));
        if !hit {
            let mut kinds = Vec::new();
            if a == Action::Grant {
                if shareable {
                    kinds.push("shareable component");
                }
            } else if a.on_components() {
                kinds.push("component");
            }
            if a.on_sets() {
                kinds.push("permission set");
            }
            if a.on_layers() {
                kinds.push("policy or guardrail");
            }
            if a.on_accounts() {
                kinds.push("account");
            }
            warn(p, *span, &kinds.join(" or "));
        }
    }
    let bounds = model.guardrails.iter().flat_map(|g| &g.bounds);
    let unread = model.unread_guardrails.iter().flat_map(|g| &g.bounds);
    for b in bounds.chain(unread.filter(named)) {
        let Grantee::Pattern(p, span) = b else {
            continue;
        };
        if !model.permission_sets.iter().any(|s| glob(p, &s.name, true)) {
            warn(p, *span, "permission set");
        }
    }
    for check in &model.cannot {
        for aim in check.goal.aims() {
            let (p, hit, kinds) = match aim {
                Aim::Hold(_) | Aim::Do(_, Data::Component(_) | Data::Role(_)) => continue,
                Aim::HoldAny { pattern, .. } => {
                    let mut sets = model.permission_sets.iter();
                    let hit = sets.any(|s| glob(&pattern.text, &s.name, true));
                    (pattern, hit, "permission set")
                }
                Aim::Do(_, Data::Pattern(pattern)) => {
                    (pattern, any_component(&pattern.text), "component")
                }
            };
            if !hit {
                warn(&p.text, p.span, kinds);
            }
        }
        let Attackers::Each { pattern, except } = &check.subject else {
            continue;
        };
        let excepted = except.iter().filter_map(|x| match x {
            SetRef::Pattern(p) => Some(p),
            SetRef::Set(_) => None,
        });
        for p in std::iter::once(pattern).chain(excepted) {
            if !matches_some(model, &p.text) {
                warn(&p.text, p.span, "permission set");
            }
        }
    }
    for check in &model.can {
        let (p, hit, kind) = match &check.access {
            Access::Hold(SetRef::Pattern(p)) => {
                let mut sets = model.permission_sets.iter();
                let hit = sets.any(|s| glob(&p.text, &s.name, true));
                (p, hit, "permission set")
            }
            Access::Do(_, Data::Pattern(p)) => (p, any_component(&p.text), "component"),
            _ => continue,
        };
        if !hit {
            warn(&p.text, p.span, kind);
        }
    }
    out
}

/// `NotShareable`: a `grant` that names a component with no `shareable`, or a role none of whose
/// members has it. It gives nothing there (docs/data-policies.md, Decision 5).
pub fn not_shareable(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let mut out = Vec::new();
    for st in model.statements().filter(|st| st.action == Action::Grant) {
        for t in &st.targets {
            let message = match t {
                Grantee::Component(c) if !model.component(*c).shareable => format!(
                    "component `{}` is not `shareable`: it has no policy of its own to rewrite, so `grant` gives nothing on it",
                    model.component(*c).name
                ),
                Grantee::Role(r)
                    if !model
                        .flat_members(*r)
                        .iter()
                        .any(|&c| model.component(c).shareable) =>
                {
                    format!(
                        "no member of role `{}` is `shareable`, so `grant` gives nothing on it",
                        model.role(*r).name
                    )
                }
                _ => continue,
            };
            out.push(crate::diag::Diagnostic::new(
                crate::diag::Code::NotShareable,
                st.span,
                message,
            ));
        }
    }
    out
}

/// What a component's `admits` and `encryptedWith` say to no effect (docs/data-policies.md,
/// Decisions 6 and 7): `NotShareable`, an entry of `admits` for `grant` where there is no policy to
/// rewrite; `AdmitsNoAccount`, an account that is to let in a set with no `account`;
/// `KeyNotRequired`, `caller(K)` beside a key a reader does not need.
pub fn own_policies(model: &Model) -> Vec<crate::diag::Diagnostic> {
    use crate::diag::{Code, Diagnostic};
    let mut out = Vec::new();
    for (i, comp) in model.components.iter().enumerate() {
        let here = ComponentId(i as u32);
        for st in comp.admits.iter().flatten() {
            if st.action == Action::Grant && !comp.shareable {
                out.push(Diagnostic::new(
                    Code::NotShareable,
                    st.span,
                    format!(
                        "component `{}` is not `shareable`: it has no policy of its own to rewrite, so `grant` in its `admits` admits nobody",
                        comp.name
                    ),
                ));
            }
            let Some(account) = st.targets.iter().find_map(|t| match t {
                Grantee::Account(x) => Some(*x),
                _ => None,
            }) else {
                continue;
            };
            for (j, set) in model.permission_sets.iter().enumerate() {
                let named = comp.admits.iter().flatten().any(|x| {
                    let same = x.action.covers(st.action) || st.action == Action::Any;
                    same && x.targets.contains(&Grantee::Set(PermissionSetId(j as u32)))
                });
                let allows = set
                    .allow
                    .iter()
                    .chain(set.policies.iter().flat_map(|&p| &model.policy(p).allow))
                    .filter(|x| x.action.covers(st.action) || st.action == Action::Any)
                    .filter(|x| x.action.on_components())
                    .flat_map(|x| &x.targets)
                    .any(|t| match t {
                        Grantee::Component(c) => *c == here,
                        Grantee::Role(r) => model.flat_members(*r).contains(&here),
                        Grantee::Pattern(p, _) => glob(p, &comp.name, true),
                        _ => false,
                    });
                if set.account.is_none() && allows && !named {
                    out.push(Diagnostic::new(
                        Code::AdmitsNoAccount,
                        st.span,
                        format!(
                            "`{}` admits account `{}`, and set `{}`, whose allow covers it, has no `account`: the entry does not admit it",
                            comp.name,
                            model.account(account).name,
                            set.name
                        ),
                    ));
                }
            }
        }
        let plain = comp.encrypted_with.iter().find(|k| !k.caller);
        for k in comp.encrypted_with.iter().filter(|k| k.caller) {
            if let Some(other) = plain {
                out.push(Diagnostic::new(
                    Code::KeyNotRequired,
                    k.span,
                    format!(
                        "`caller({})` has no effect: `{}` is encrypted with `{}` as well, without `caller`, so a reader is asked for no key",
                        model.component(k.key).name,
                        comp.name,
                        model.component(other.key).name
                    ),
                ));
            }
        }
    }
    out
}

/// `VacuousClaim`: a `noUnseenDenials` of an account that nothing in the model has a doubt about, for instance
/// since the file was generated before `unseenIn` (docs/permission-questions.md, Decision 12).
pub fn claims(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let unseen = model.unread_guardrails.iter().flat_map(|g| &g.unseen_in);
    let unseen: Vec<AccountId> = unseen.copied().collect();
    let all = (0..model.accounts.len() as u32).map(AccountId);
    let vacuous = all.filter(|&a| {
        model.account(a).no_unseen_denials && !unseen.iter().any(|&x| model.within(x, a))
    });
    let warn = |a: AccountId| {
        crate::diag::Diagnostic::new(
            crate::diag::Code::VacuousClaim,
            model.account(a).span,
            format!(
                "`noUnseenDenials` of account `{}` settles nothing: no guardrail has `unseenIn` with it or an account below it; a file that was generated before `unseenIn` has to be imported again",
                model.account(a).name
            ),
        )
    };
    vacuous.map(warn).chain(claims_of_callers(model)).collect()
}

/// `VacuousClaim`: a `noUnseenCallers` that settles nothing, on a component that nobody calls through the provider or on
/// an account with none that leaves it to say (docs/callers.md, Decision 4).
fn claims_of_callers(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let all = (0..model.components.len() as u32).map(ComponentId);
    let (called, others): (Vec<ComponentId>, Vec<ComponentId>) =
        all.partition(|&x| model.is_called(x));
    let left: Vec<AccountId> = called
        .iter()
        .map(|&x| model.component(x))
        .filter(|c| c.no_unseen_callers.is_none())
        .filter_map(|c| c.account)
        .collect();
    let claims = |c: &&Component| c.no_unseen_callers == Some(true);
    let alone = others.iter().map(|&x| model.component(x)).filter(claims);
    let alone = alone.map(|c| {
        let message = format!(
            "`noUnseenCallers` of `{}` settles nothing: it is no function or service that an import wrote, and only of these a check asks who else may call them",
            c.name
        );
        (c.span, message)
    });
    let accounts = (0..model.accounts.len() as u32).map(AccountId);
    let empty = accounts.filter(|&a| {
        model.account(a).no_unseen_callers && !left.iter().any(|&x| model.within(x, a))
    });
    let empty = empty.map(|a| {
        let a = model.account(a);
        let message = format!(
            "`noUnseenCallers` of account `{}` settles nothing: no function or service that an import wrote is in it, or in an account below it, and leaves it to the account",
            a.name
        );
        (a.span, message)
    });
    let warn = |(span, message)| {
        crate::diag::Diagnostic::new(crate::diag::Code::VacuousClaim, span, message)
    };
    alone.chain(empty).map(warn).collect()
}

/// The `cannot` checks whose verdict the subject decides before any statement is read (P46):
/// `VacuousSubject`, a component that runs as no set, so the check is met with nothing to
/// escalate from; `HeldFromStart`, a `"hold"` whose target names a set the attacker holds from
/// the start (the subject, a set of a component subject's `runsAs`, or an `anyone` set), so the
/// check is unmet. A pattern leaves out the sets held from the start (docs/grant-scope.md,
/// Decision 14), so only a name is warned about.
pub fn subjects(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let mut out = Vec::new();
    for check in &model.cannot {
        if let Attackers::One(Holder::Component(c)) = check.subject {
            if model.component(c).runs_as.is_empty() && check.footholds.is_none() {
                out.push(crate::diag::Diagnostic::new(
                    crate::diag::Code::VacuousSubject,
                    check.span,
                    format!(
                        "component `{}` runs as no permission set; the check is met with nothing \
                         to escalate from",
                        model.component(c).name
                    ),
                ));
            }
        }
        if let Attackers::Each { pattern, except } = &check.subject {
            let text = &pattern.text;
            // A pattern that matches nothing has a warning of its own ([`unmatched`]).
            if matches_some(model, text)
                && holders(model, text, except, check.footholds.is_some()).is_empty()
            {
                out.push(crate::diag::Diagnostic::new(
                    crate::diag::Code::VacuousSubject,
                    check.span,
                    format!(
                        "no subject of \"{text}\" is left; the check is met and asks about nobody"
                    ),
                ));
            }
        }
        // In a `both`, the other deeds decide.
        let Goal::One(Aim::Hold(t)) = &check.goal else {
            continue;
        };
        let name = &model.permission_set(*t).name;
        let message = match &check.subject {
            Attackers::One(holder) if start_sets(model, *holder).contains(t) => {
                format!("set `{name}` is held from the start; the check is unmet whatever the sets allow")
            }
            Attackers::Each { pattern, except } => {
                let subjects = holders(model, &pattern.text, except, check.footholds.is_some());
                let Some(first) = subjects.iter().find(|&&h| start_sets(model, h).contains(t))
                else {
                    continue;
                };
                format!(
                    "set `{name}` is held from the start by `{}`, a subject of \"{}\"; the check is unmet whatever the sets allow",
                    first.name(model),
                    pattern.text
                )
            }
            Attackers::One(_) => continue,
        };
        out.push(crate::diag::Diagnostic::new(
            crate::diag::Code::HeldFromStart,
            check.span,
            message,
        ));
    }
    out
}

/// `x` is `n` or a network that is part of it, at any depth.
fn inside(m: &Model, x: NetworkId, n: NetworkId) -> bool {
    let mut at = Some(x);
    let mut hops = 0;
    while let Some(a) = at {
        if a == n {
            return true;
        }
        hops += 1;
        if hops > m.networks.len() {
            return false;
        }
        at = m.network(a).part_of;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    /// Sets `S0` to `S{n-1}`, each assuming the next: one more set held each round.
    fn chain(n: usize) -> Model {
        let mut text = String::new();
        for i in 0..n {
            let next = (i + 1).min(n - 1);
            text += &format!(
                "const S{i}: PermissionSet = {{ label: \"s\", allow: [assume(S{next})] }}\n"
            );
        }
        let (model, diags) = crate::load(vec![("chain.infra".to_string(), text)]);
        assert!(!crate::diag::has_errors(&diags), "{diags:?}");
        model
    }

    #[test]
    fn a_formula_is_given_up_before_a_round_once_the_stop_holds() {
        let model = chain(5);
        let s0 = Holder::Set(PermissionSetId(0));
        let table = Table::new(&model, formula::TRUTH);
        let literal = Fixpoint::Literal { most: MOST_CLAUSES };
        let free = Build::new(&table, s0, None, false, &Stop::never(), literal).unwrap();
        assert_eq!(
            free.top(),
            5,
            "four rounds turn a bit on, the fifth is the fixpoint"
        );
        let raised = Stop::new(None, Arc::new(AtomicBool::new(true)));
        // No solve is asked while the rounds are built: only the check before a round stops it.
        assert!(matches!(
            Build::new(&table, s0, None, false, &raised, literal),
            Err(Stopped)
        ));
    }

    /// What takes its code from what is in the model, so a chain of sources adds no round to those of
    /// the sets, however long it is, and Decision 8 stops at the same one.
    #[test]
    fn a_chain_of_sources_adds_no_round() {
        let model = |n: usize| {
            let mut text = String::from(
                r#"
                const Lan: Network = { label: "lan" }
                const Wan: Network = { label: "wan" }
                const A: PermissionSet = { label: "a", allow: [write(C0).from(Lan), assume(B).from(Wan)] }
                const B: PermissionSet = { label: "b", allow: [write(C0)] }
                const Got: PermissionSet = { label: "got", allow: [assume(More)], trusts: [] }
                const More: PermissionSet = { label: "more" }
                const Not: PermissionSet = { label: "not", trusts: [] }
                cannot(A, "hold", More)
                cannot(A, "hold", Not)
                "#,
            );
            text += "const C0: Component = { label: \"c\", type: \"s3\", scope: \"global\" }\n";
            for i in 1..=n {
                let from = i - 1;
                let runs = if i == n { ", runsAs: [Got]" } else { "" };
                text += &format!(
                    "const C{i}: Component = {{ label: \"c\", type: \"container\", scope: \"global\", codeFrom: [C{from}]{runs} }}\n"
                );
            }
            let (model, diags) = crate::load(vec![("m.infra".to_string(), text)]);
            assert!(!crate::diag::has_errors(&diags), "{diags:?}");
            model
        };
        let run = |model: &Model, most: usize| {
            let table = Table::new(model, formula::TRUTH);
            let one = |check: &CannotCheck| {
                let Attackers::One(holder) = check.subject else {
                    panic!("one subject")
                };
                let literal = Fixpoint::Literal { most };
                let never = Stop::never();
                let mut b = Build::new(&table, holder, None, false, &never, literal).unwrap();
                let unmet = matches!(
                    b.cannot(holder, &check.goal).unwrap(),
                    CannotVerdict::Unmet { .. }
                );
                (b.top(), unmet)
            };
            model.cannot.iter().map(one).collect::<Vec<_>>()
        };
        let (short, long) = (model(1), model(300));
        for most in [MOST_CLAUSES, 0] {
            let of = run(&long, most);
            assert_eq!(of, run(&short, most), "{most}");
            assert!(of[0].1 && !of[1].1, "{of:?}");
        }
        assert!(run(&long, 0)[0].0 < run(&long, MOST_CLAUSES)[0].0);
    }

    /// `C` has two ways in, each under a condition, so its bit is another literal in every round
    /// and the literal test never holds (docs/sat-performance.md, The cause).
    #[test]
    fn a_check_over_its_clauses_ends_at_the_round_that_changes_nothing() {
        let text = r#"
            const Vpc: Network = { label: "vpc" }
            const Lan: Network = { label: "lan" }
            const A: PermissionSet = { label: "a", allow: [assume(B1).from(Vpc), assume(B2).from(Lan)] }
            const B1: PermissionSet = { label: "b1", allow: [assume(C)] }
            const B2: PermissionSet = { label: "b2", allow: [assume(C)] }
            const C: PermissionSet = { label: "c", allow: [assume(D)] }
            const D: PermissionSet = { label: "d" }
            const E: PermissionSet = { label: "e" }
            cannot(A, "hold", D)
            cannot(A, "hold", E)
        "#;
        let (model, diags) = crate::load(vec![("m.infra".to_string(), text.to_string())]);
        assert!(!crate::diag::has_errors(&diags), "{diags:?}");
        let table = Table::new(&model, formula::TRUTH);
        let run = |most: usize, check: &CannotCheck| {
            let literal = Fixpoint::Literal { most };
            let never = Stop::never();
            let Attackers::One(holder) = check.subject else {
                panic!("one subject")
            };
            let mut b = Build::new(&table, holder, None, true, &never, literal).unwrap();
            let unmet = matches!(
                b.cannot(holder, &check.goal).unwrap(),
                CannotVerdict::Unmet { .. }
            );
            let says = b.f.smt().unwrap().contains("the rounds end here: round 4");
            (b.top(), unmet, says)
        };
        let whole = run(MOST_CLAUSES, &model.cannot[0]).0;
        assert!(whole > 4, "{whole}");
        for (check, unmet) in model.cannot.iter().zip([true, false]) {
            assert_eq!(run(MOST_CLAUSES, check), (whole, unmet, false));
            assert_eq!(run(0, check), (4, unmet, true));
        }
    }
}
