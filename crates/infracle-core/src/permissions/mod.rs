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
//! sets in the next round (Decision 9): one more way to turn an `h` bit on.
//! A one-hot choice of the attacker's position is made for each request a condition covers, and
//! the goals are asked under assumptions. Rounds keep a cycle of escalations from holding itself
//! up; each round turns on a bit or the closure is fixed, so the number of bits bounds them.

pub mod formula;

use crate::ids::*;
use crate::model::*;
use crate::stop::{Stop, Stopped};
use crate::terraform::iam::glob;
use formula::{Batsat, Formula, FxMap, Lit};
use std::collections::{BTreeSet, HashSet};

/// Where the attacker sends a request from: a network of the model, or one it does not declare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    Network(NetworkId),
    Elsewhere,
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

/// How one `cannot` came out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CannotVerdict {
    Met,
    /// With the chain the solver's model gives ([`Build::cannot`]).
    Unmet {
        chain: Vec<String>,
    },
    /// The check was given up at the deadline or on a cancel: not decided.
    Stopped,
}

/// The verdict of one `cannot`.
#[derive(Clone, Debug)]
pub struct CannotReport {
    pub check: usize,
    pub verdict: CannotVerdict,
}

/// Everything the permission checks print, and the SMT-LIB text of each subject when asked.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub blocks: Vec<SetBlock>,
    pub checks: Vec<CannotReport>,
    /// `(file name, text)`: `<Set>.smt2` for a block, `cannot-<i>.smt2` for a check; none for a
    /// subject that was stopped.
    pub smt: Vec<(String, String)>,
}

/// The set blocks (when `blocks`) and every `cannot` verdict of `model`. `stop` is checked
/// before each block and each check, before each round of its formula, and during each solve
/// (docs/lsp.md, stage 3); what it stops is not decided. The CLI passes [`Stop::never`].
pub fn analyse(model: &Model, blocks: bool, smt: bool, stop: &Stop) -> Report {
    let mut report = Report::default();
    if blocks {
        for i in 0..model.permission_sets.len() {
            let s = PermissionSetId(i as u32);
            let reach = stop.check().and_then(|()| set_block(model, s, smt, stop));
            let reach = reach.map(|(reach, text)| {
                if let Some(text) = text {
                    let name = format!("{}.smt2", model.permission_set(s).name);
                    report.smt.push((name, text));
                }
                reach
            });
            report.blocks.push(SetBlock { set: s, reach });
        }
    }
    for (i, check) in model.cannot.iter().enumerate() {
        let decided = stop.check().and_then(|()| {
            // Its formula, numbering and query stay as before P49: the chain is read from the
            // model batsat finds for them (docs/sat-performance.md, Decision 1).
            let mut b = Build::new(
                model,
                check.subject,
                check.origin,
                smt,
                stop,
                Fixpoint::Literal,
            )?;
            let verdict = b.cannot(check)?;
            Ok((verdict, b.f.smt().map(str::to_string)))
        });
        let verdict = match decided {
            Ok((verdict, text)) => {
                if let Some(text) = text {
                    report.smt.push((format!("cannot-{}.smt2", i + 1), text));
                }
                verdict
            }
            Err(Stopped) => CannotVerdict::Stopped,
        };
        report.checks.push(CannotReport { check: i, verdict });
    }
    report
}

/// The block of set `s`, and its SMT-LIB text when `smt`. Its rounds stop at the first round
/// equal to the one before as a function (Decision 3), and its goals are read from models
/// ([`answer_together`], Decision 2): only answers are printed, so any SAT-sound encoding gives
/// the same block (docs/sat-performance.md).
fn set_block(
    model: &Model,
    s: PermissionSetId,
    smt: bool,
    stop: &Stop,
) -> Result<(Reach, Option<String>), Stopped> {
    let mut b = Build::new(model, Holder::Set(s), None, smt, stop, Fixpoint::Function)?;
    let (sets, comps) = (b.sets.clone(), b.comps.clone());
    let top = b.top();
    // The goals in the order the block prints them: the sets held, then each deed on each
    // component.
    let mut goals: Vec<(Lit, String)> = sets
        .iter()
        .map(|&t| {
            let note = format!("hold {}", model.permission_sets[t].name);
            (b.h[top][t], note)
        })
        .collect();
    for a in Action::DATA {
        for &c in &comps {
            let c = ComponentId(c as u32);
            let goal = b.goal(a, c);
            goals.push((goal, format!("{} {}", a.word(), model.component(c).name)));
        }
    }
    let lits: Vec<Lit> = goals.iter().map(|&(l, _)| l).collect();
    let answers = answer_together(&mut b.f, &lits)?;
    b.f.comment(
        "the answers of the block, each true in the model of a query above or false by an \
         unsatisfiable one",
    );
    for ((goal, note), &answer) in goals.iter().zip(&answers) {
        b.f.record(*goal, note, answer);
    }
    let pick = |range: std::ops::Range<usize>, ids: &[usize]| -> Vec<usize> {
        range
            .zip(ids)
            .filter(|&(j, _)| answers[j])
            .map(|(_, &x)| x)
            .collect()
    };
    let (ns, nc) = (sets.len(), comps.len());
    let components = |v: Vec<usize>| v.into_iter().map(|x| ComponentId(x as u32)).collect();
    let reach = Reach {
        holds: pick(0..ns, &sets)
            .into_iter()
            .map(|x| PermissionSetId(x as u32))
            .collect(),
        read: components(pick(ns..ns + nc, &comps)),
        write: components(pick(ns + nc..ns + 2 * nc, &comps)),
        delete: components(pick(ns + 2 * nc..ns + 3 * nc, &comps)),
    };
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

/// The statements of one document that cover a request.
type Picked<'m> = Vec<&'m Statement>;

/// One request's parts (docs/grant-scope.md, Adds and removes): what some document allows with no
/// deny of the same document (`own`), the scopes whose granted `any("*")` covers it, the layers
/// that block it unless revoked, and the position chosen for it when a condition covers it.
#[derive(Clone)]
struct Request {
    own: Lit,
    granted: Vec<usize>,
    /// The bit of `o` that allows it: the target's, when it is `shareable` and the holder is let
    /// in by a policy the attacker writes there.
    opened: Option<usize>,
    /// What the target's own policy says of the holder, for a component with `admits`.
    admission: Option<Admission>,
    /// `(layer, covered)`: the set's own deny, a `Policy`'s deny, a guardrail's deny or ceiling.
    layers: Vec<(usize, Lit)>,
    context: Option<Vec<(Position, Lit)>>,
}

/// Whom the `admits` of a component lets in (docs/data-policies.md, Decision 6). In one account an
/// entry that names the set is enough, and one that names the account lets the set's own allow
/// count. Across accounts the set's own allow is needed beside either.
#[derive(Clone, Copy)]
struct Admission {
    /// An entry names the set.
    named: Lit,
    /// An entry names an account that holds the set.
    account: Lit,
    same: bool,
    /// Across accounts: the bit of `o` by which a policy the attacker wrote admits the set.
    opened: Option<usize>,
}

/// The formula of one subject.
struct Build<'m> {
    m: &'m Model,
    f: Formula<Batsat>,
    positions: Vec<Position>,
    start: Vec<bool>,
    /// The account of each `Policy` ([`policy_account`]).
    policy_accounts: Vec<Option<AccountId>>,
    /// The guardrails that bound each set, then those that bound the outsider.
    bounding: Vec<Vec<usize>>,
    requests: FxMap<(usize, Action, Object), Request>,
    /// Per request, the literals its last [`Build::perm`] read (the grants of its scopes and its
    /// layers' revokes) and the literal it gave. The same inputs give the same gates, which exist
    /// already, so reusing the literal adds no variable, no clause and no SMT-LIB line.
    perms: FxMap<(usize, Action, Object), (Vec<Lit>, Lit)>,
    /// The compromisable compute components that run as each set, in name order.
    running: Vec<Vec<ComponentId>>,
    /// The components with `unlocks`, in name order.
    unlocking: Vec<ComponentId>,
    /// `h[k][s]`, `g[k][s][scope]` (scope: an account's index, or the number of accounts for
    /// none) and `r[k][layer]` (a set, then the policies, then the guardrails), per round.
    h: Vec<Vec<Lit>>,
    g: Vec<Vec<Vec<Lit>>>,
    r: Vec<Vec<Lit>>,
    /// `o[k][i]`: the policy of `shareable[i]` is rewritten.
    o: Vec<Vec<Lit>>,
    /// The components with a policy to rewrite.
    shareable: Vec<ComponentId>,
    sets: Vec<usize>,
    comps: Vec<usize>,
    /// Checked before each round; the solver checks it during each solve.
    stop: Stop,
    fixpoint: Fixpoint,
}

/// Where the rounds stop: both at a round equal to the one before, which is the fixpoint (each
/// round is a function of the one before), and at the bound `K` otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fixpoint {
    /// Equal literal by literal: a `cannot`, whose formula stays as it was (Decision 1).
    Literal,
    /// Equal as functions of the inputs, asked by one solve per round after the literal test:
    /// a set block (Decision 3).
    Function,
}

impl<'m> Build<'m> {
    fn new(
        m: &'m Model,
        subject: Holder,
        origin: Option<NetworkId>,
        smt: bool,
        stop: &Stop,
        fixpoint: Fixpoint,
    ) -> Result<Self, Stopped> {
        let n = m.permission_sets.len();
        let positions = match origin {
            Some(o) => (0..m.networks.len() as u32)
                .map(NetworkId)
                .filter(|&x| inside(m, x, o))
                .map(Position::Network)
                .collect(),
            None => (0..m.networks.len() as u32)
                .map(|x| Position::Network(NetworkId(x)))
                .chain([Position::Elsewhere])
                .collect(),
        };
        let mut start = vec![false; n];
        for s in start_sets(m, subject) {
            start[s.index()] = true;
        }
        let policy_accounts = (0..m.policies.len() as u32)
            .map(|p| policy_account(m, PolicyId(p)))
            .collect();
        let mut bounding: Vec<Vec<usize>> = (0..n)
            .map(|s| {
                let set = &m.permission_sets[s];
                (0..m.guardrails.len())
                    .filter(|&g| {
                        m.guardrails[g].bounds.iter().any(|b| match b {
                            Grantee::Pattern(p, _) => glob(p, &set.name, true),
                            Grantee::Set(x) => x.index() == s,
                            Grantee::Account(a) => set.account.is_some_and(|sa| m.within(sa, *a)),
                            _ => false,
                        })
                    })
                    .collect()
            })
            .collect();
        // The outsider is any principal at all: what binds every set or an `anyone` set binds it.
        let outsider = (0..m.guardrails.len())
            .filter(|g| {
                let everyone = m.guardrails[*g]
                    .bounds
                    .iter()
                    .any(|b| matches!(b, Grantee::Pattern(p, _) if p == "*"));
                everyone || (0..n).any(|s| m.permission_sets[s].anyone && bounding[s].contains(g))
            })
            .collect();
        bounding.push(outsider);
        let mut b = Build {
            m,
            f: Formula::new(Batsat::new(stop), smt),
            positions,
            start,
            policy_accounts,
            bounding,
            requests: Default::default(),
            perms: Default::default(),
            running: Vec::new(),
            unlocking: Vec::new(),
            h: Vec::new(),
            g: Vec::new(),
            r: Vec::new(),
            o: Vec::new(),
            shareable: (0..m.components.len() as u32)
                .map(ComponentId)
                .filter(|&c| m.component(c).shareable)
                .collect(),
            sets: names_order(m.permission_sets.iter().map(|s| s.name.as_str())),
            comps: names_order(m.components.iter().map(|c| c.name.as_str())),
            stop: stop.clone(),
            fixpoint,
        };
        b.running = (0..n).map(|t| b.compute_running(t)).collect();
        b.unlocking = b
            .comps
            .iter()
            .map(|&c| ComponentId(c as u32))
            .filter(|&c| !m.component(c).unlocks.is_empty())
            .collect();
        b.rounds()?;
        Ok(b)
    }

    /// The holder index of the outsider, after every set.
    fn outsider(&self) -> usize {
        self.m.permission_sets.len()
    }

    fn holder_name(&self, s: usize) -> &str {
        match self.m.permission_sets.get(s) {
            Some(set) => &set.name,
            None => "a principal outside",
        }
    }

    /// The bit of `o` for `obj`, when it is a component with a policy to rewrite.
    fn slot(&self, obj: Object) -> Option<usize> {
        let Object::Component(c) = obj else {
            return None;
        };
        self.shareable.iter().position(|&x| x == c)
    }

    fn top(&self) -> usize {
        self.h.len() - 1
    }

    fn none_scope(&self) -> usize {
        self.m.accounts.len()
    }

    fn scope_index(&self, a: Option<AccountId>) -> usize {
        a.map_or(self.none_scope(), |a| a.index())
    }

    fn layer_of_set(&self, s: usize) -> usize {
        s
    }

    fn layer_of_policy(&self, p: usize) -> usize {
        self.m.permission_sets.len() + p
    }

    fn layer_of_guardrail(&self, g: usize) -> usize {
        self.m.permission_sets.len() + self.m.policies.len() + g
    }

    fn layer_object(&self, l: usize) -> Object {
        let n = self.m.permission_sets.len();
        let p = self.m.policies.len();
        if l < n {
            Object::Set(PermissionSetId(l as u32))
        } else if l < n + p {
            Object::Policy(PolicyId((l - n) as u32))
        } else {
            Object::Guardrail(GuardrailId((l - n - p) as u32))
        }
    }

    fn layers(&self) -> usize {
        self.m.permission_sets.len() + self.m.policies.len() + self.m.guardrails.len()
    }

    /// Where `obj` lives; an account lies in itself.
    fn account_of(&self, obj: Object) -> Option<AccountId> {
        match obj {
            Object::Component(c) => self.m.component(c).account,
            Object::Set(s) => self.m.permission_set(s).account,
            Object::Account(a) => Some(a),
            Object::Policy(p) => self.policy_accounts[p.index()],
            Object::Guardrail(g) => self.m.guardrail(g).account,
        }
    }

    /// A pattern of a holder whose scope is `scope` matches `obj` (docs/grant-scope.md, Scope):
    /// no `anyone` or created set and no guardrail without an account; otherwise the target has
    /// no account, the holder has none, or the target's lies within the holder's. A guardrail
    /// with `managedFrom` is matched when the holder has no scope or one of those accounts lies
    /// within it (docs/guardrail-import.md, Decision 4).
    fn in_scope(&self, scope: Option<AccountId>, obj: Object) -> bool {
        if let Object::Set(s) = obj {
            let set = self.m.permission_set(s);
            if set.anyone || !set.created_by.is_empty() {
                return false;
            }
        }
        if let Object::Guardrail(g) = obj {
            let from = &self.m.guardrail(g).managed_from;
            if !from.is_empty() {
                return scope.is_none_or(|a| from.iter().any(|&x| self.m.within(x, a)));
            }
        }
        let xa = self.account_of(obj);
        if matches!(obj, Object::Guardrail(_)) && xa.is_none() {
            return false;
        }
        match (xa, scope) {
            (None, _) | (_, None) => true,
            (Some(x), Some(a)) => self.m.within(x, a),
        }
    }

    /// The trust of `t` names `s`, or an account that holds `s`.
    fn trust_names(&self, s: usize, t: usize) -> bool {
        let target = &self.m.permission_sets[t];
        let Some(list) = &target.trusts else {
            return false;
        };
        if list.contains(&PermissionSetId(s as u32)) {
            return true;
        }
        let sa = self.m.permission_sets[s].account;
        sa.is_some_and(|sa| target.trust_accounts.iter().any(|&a| self.m.within(sa, a)))
    }

    /// The target admits the holder across scope: only a trust, only for an assume.
    fn admitted(&self, holder: Option<usize>, assume: bool, obj: Object) -> bool {
        match (holder, obj) {
            (Some(s), Object::Set(t)) if assume => self.trust_names(s, t.index()),
            _ => false,
        }
    }

    /// Whether a deed applies to the kind of `obj`: what `any` stands for there.
    fn applies(&self, a: Action, obj: Object) -> bool {
        match obj {
            Object::Component(c) => match a {
                Action::Read | Action::Write | Action::Delete => true,
                Action::Grant => self.m.component(c).shareable,
                _ => false,
            },
            Object::Set(_) => matches!(
                a,
                Action::Assume | Action::Pass | Action::Grant | Action::Revoke
            ),
            Object::Policy(_) | Object::Guardrail(_) => a == Action::Revoke,
            Object::Account(_) => a == Action::Grant,
        }
    }

    fn object_name(&self, obj: Object) -> &str {
        match obj {
            Object::Component(c) => &self.m.component(c).name,
            Object::Set(s) => &self.m.permission_set(s).name,
            Object::Account(a) => &self.m.account(a).name,
            Object::Policy(p) => &self.m.policy(p).name,
            Object::Guardrail(g) => &self.m.guardrail(g).name,
        }
    }

    /// Whether the statement names `obj`: by name, through a role, or by a pattern over the
    /// kinds its action is done to, in the holder's scope or admitted by the target.
    fn covers_object(
        &self,
        st: &Statement,
        obj: Object,
        holder: Option<usize>,
        scope: Option<AccountId>,
    ) -> bool {
        st.targets.iter().any(|t| match (t, obj) {
            (Grantee::Component(c), Object::Component(x)) => *c == x,
            (Grantee::Role(r), Object::Component(x)) => self.m.flat_members(*r).contains(&x),
            (Grantee::Set(s), Object::Set(x)) => *s == x,
            (Grantee::Account(a), Object::Account(x)) => *a == x,
            (Grantee::Policy(p), Object::Policy(x)) => *p == x,
            (Grantee::Guardrail(g), Object::Guardrail(x)) => *g == x,
            (Grantee::Pattern(p, _), _) => {
                let kind = match obj {
                    Object::Component(_) => st.action.on_components(),
                    Object::Set(_) => st.action.on_sets(),
                    Object::Policy(_) | Object::Guardrail(_) => st.action.on_layers(),
                    Object::Account(_) => st.action.on_accounts(),
                };
                kind && glob(p, self.object_name(obj), true)
                    && (self.in_scope(scope, obj)
                        || self.admitted(holder, st.action == Action::Assume, obj))
            }
            _ => false,
        })
    }

    fn covers(
        &self,
        st: &Statement,
        a: Action,
        obj: Object,
        holder: Option<usize>,
        scope: Option<AccountId>,
    ) -> bool {
        let deed = st.action == Action::Any || st.action == a;
        deed && self.applies(a, obj) && self.covers_object(st, obj, holder, scope)
    }

    fn position_name(&self, p: Position) -> &str {
        match p {
            Position::Network(n) => &self.m.network(n).name,
            Position::Elsewhere => "elsewhere",
        }
    }

    /// Whether guardrail `g` applies to targets like `obj` (`over`, Decision 12).
    fn over(&self, g: usize, obj: Object) -> bool {
        match &self.m.guardrails[g].over {
            None => true,
            Some(list) => self
                .account_of(obj)
                .is_some_and(|xa| list.iter().any(|&o| self.m.within(xa, o))),
        }
    }

    fn request(&mut self, s: usize, a: Action, obj: Object) -> Request {
        if let Some(r) = self.requests.get(&(s, a, obj)) {
            return r.clone();
        }
        let m = self.m;
        // The outsider holds no document: only an opened policy lets it in.
        let set = m.permission_sets.get(s);
        let scope = set.and_then(|x| x.account);
        let slot = self.slot(obj).filter(|_| {
            let xa = self.account_of(obj);
            set.is_none() || scope.is_none() || xa.is_none() || scope == xa
        });
        let none: &'m [Statement] = &[];
        // The entries of the target's own policy: whether each names the set, or its account.
        let entries: Option<(Picked, Picked)> = match (obj, set) {
            (Object::Component(c), Some(_)) if self.applies(a, obj) => {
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
        let pick = |b: &Self, list: &'m [Statement], holder: Option<usize>, scope| {
            list.iter()
                .filter(|st| b.covers(st, a, obj, holder, scope))
                .collect::<Vec<&'m Statement>>()
        };
        let own_allow = pick(self, set.map_or(none, |x| &x.allow), Some(s), scope);
        let own_deny = pick(self, set.map_or(none, |x| &x.deny), Some(s), scope);
        let policies: Vec<(usize, Picked, Picked)> = set
            .into_iter()
            .flat_map(|x| &x.policies)
            .map(|p| {
                let pa = self.policy_accounts[p.index()];
                let doc = m.policy(*p);
                (
                    p.index(),
                    pick(self, &doc.allow, Some(s), pa),
                    pick(self, &doc.deny, Some(s), pa),
                )
            })
            .collect();
        let guards: Vec<(usize, Picked, Option<Picked>)> = self.bounding[s]
            .clone()
            .into_iter()
            .filter(|&g| self.over(g, obj))
            .map(|g| {
                let gr = &m.guardrails[g];
                (
                    g,
                    pick(self, &gr.deny, None, gr.account),
                    gr.ceiling.as_ref().map(|c| pick(self, c, None, gr.account)),
                )
            })
            .collect();
        let granted: Vec<usize> = if set.is_some() && self.applies(a, obj) {
            let assume = self.admitted(Some(s), a == Action::Assume, obj);
            (0..=self.none_scope())
                .filter(|&x| {
                    let sc = (x < self.none_scope()).then_some(AccountId(x as u32));
                    assume || self.in_scope(sc, obj)
                })
                .collect()
        } else {
            Vec::new()
        };
        let all: Vec<&Statement> = own_allow
            .iter()
            .chain(&own_deny)
            .chain(policies.iter().flat_map(|(_, x, y)| x.iter().chain(y)))
            .chain(
                guards
                    .iter()
                    .flat_map(|(_, x, y)| x.iter().chain(y.iter().flatten())),
            )
            .chain(entries.iter().flat_map(|(x, y)| x.iter().chain(y)))
            .copied()
            .collect();
        let conditional = all.iter().any(|st| !st.conditions.is_empty());
        let context = conditional.then(|| {
            let lits: Vec<(Position, Lit)> = self
                .positions
                .clone()
                .into_iter()
                .map(|p| {
                    let note = format!(
                        "{} {} {} from {}",
                        self.holder_name(s),
                        a.word(),
                        self.object_name(obj),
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
        let mut own = vec![any(self, &own_allow)];
        let mut layers = Vec::new();
        if set.is_some() {
            layers.push((self.layer_of_set(s), any(self, &own_deny)));
        }
        for (p, allows, denies) in &policies {
            let allowed = any(self, allows);
            let denied = any(self, denies);
            own.push(self.f.and(vec![allowed, -denied]));
            layers.push((self.layer_of_policy(*p), denied));
        }
        for (g, denies, ceiling) in &guards {
            let denied = any(self, denies);
            let outside = match ceiling {
                Some(c) => {
                    let inside = any(self, c);
                    -inside
                }
                None => self.f.falsity(),
            };
            let blocks = self.f.or(vec![denied, outside]);
            layers.push((self.layer_of_guardrail(*g), blocks));
        }
        let falsity = self.f.falsity();
        layers.retain(|&(_, l)| l != falsity);
        // A block prints answers only, so it leaves out a way in that another term of the same
        // disjunction has already: a `cannot` keeps it, for the chain that names the set.
        let known = self.fixpoint == Fixpoint::Function
            && set.is_some()
            && self.slot(obj).is_some()
            && !self.by_one_identity(a, obj)
            && self.outsider_as_well(a, obj, &layers);
        let opened = slot.filter(|_| !known);
        let admission = entries.map(|(named, account)| {
            let same = scope.is_none() || self.account_of(obj).is_none_or(|x| Some(x) == scope);
            Admission {
                named: any(self, &named),
                account: any(self, &account),
                same,
                opened: self.slot(obj).filter(|_| !same && !known),
            }
        });
        let r = Request {
            own: self.f.or(own),
            granted,
            opened,
            admission,
            layers,
            context,
        };
        self.requests.insert((s, a, obj), r.clone());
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
        let outsider = self.request(self.outsider(), a, obj);
        outsider.layers.iter().all(|&(l, covered)| {
            layers
                .iter()
                .any(|&(x, by)| x == l && (by == truth || by == covered))
        })
    }

    /// Whether the request may be one of the two a reader needs together, the data and its key
    /// (Decision 7): then who makes it matters, and the outsider's own request does not stand for
    /// the set's.
    fn by_one_identity(&self, a: Action, obj: Object) -> bool {
        let Object::Component(c) = obj else {
            return false;
        };
        a == Action::Read
            && (self.m.component(c).caller_keys().next().is_some()
                || self
                    .m
                    .components
                    .iter()
                    .any(|x| x.caller_keys().any(|k| k == c)))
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
                self.f.and(vec![covered, -lifted])
            })
            .collect();
        self.f.or(lits)
    }

    /// `s` may do `a` to `obj` after `k` rounds: some document allows it and does not deny it,
    /// and no layer that still holds blocks it.
    fn perm(&mut self, k: usize, s: usize, a: Action, obj: Object) -> Lit {
        let r = self.request(s, a, obj);
        let read: Vec<Lit> = r
            .granted
            .iter()
            .map(|&x| self.g[k][s][x])
            .chain(r.opened.map(|i| self.o[k][i]))
            .chain(r.admission.and_then(|x| x.opened).map(|i| self.o[k][i]))
            .chain(r.layers.iter().map(|&(l, _)| self.r[k][l]))
            .collect();
        if let Some((last, l)) = self.perms.get(&(s, a, obj)) {
            if *last == read {
                return *l;
            }
        }
        let mut allowed = vec![r.own];
        allowed.extend(r.granted.iter().map(|&x| self.g[k][s][x]));
        let opened = r.opened.map(|i| self.o[k][i]);
        let allowed = match r.admission {
            None => {
                allowed.extend(opened);
                self.f.or(allowed)
            }
            Some(x) => {
                let own = self.f.or(allowed);
                if x.same {
                    let through = self.f.and(vec![own, x.account]);
                    let ways = [x.named, through].into_iter().chain(opened).collect();
                    self.f.or(ways)
                } else {
                    let policy = x.opened.map(|i| self.o[k][i]);
                    let gates = [x.named, x.account].into_iter().chain(policy).collect();
                    let admitted = self.f.or(gates);
                    self.f.and(vec![own, admitted])
                }
            }
        };
        let blocked = self.blocked(k, &r);
        let l = self.f.and(vec![allowed, -blocked]);
        self.perms.insert((s, a, obj), (read, l));
        l
    }

    /// `s` assumes `t` after `k` rounds (docs/grant-scope.md, Trust).
    fn assumes(&mut self, k: usize, s: usize, t: usize) -> Lit {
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
            // A same-account trust that names the caller is enough on its own (Decision 6).
            let r = self.request(s, Action::Assume, ts);
            let blocked = self.blocked(k, &r);
            return -blocked;
        }
        // Otherwise the caller's allow is needed, and a trust that is written must name the caller
        // or its account; across accounts a pattern reaches `t` only if the trust admits it.
        if trusts.is_none() || self.trust_names(s, t) {
            self.perm(k, s, Action::Assume, ts)
        } else {
            self.f.falsity()
        }
    }

    /// The compute components that run as `t`, in name order: a write takes them over. Read
    /// once per set into `running`.
    fn compute_running(&self, t: usize) -> Vec<ComponentId> {
        self.comps
            .iter()
            .map(|&c| ComponentId(c as u32))
            .filter(|&c| {
                let comp = self.m.component(c);
                comp.compromisable && comp.runs_as.contains(&PermissionSetId(t as u32))
            })
            .collect()
    }

    /// The escalation from `s` to `t` in round `k`.
    fn escalation(&mut self, k: usize, s: usize, t: usize) -> Lit {
        let ts = Object::Set(PermissionSetId(t as u32));
        let mut ways = vec![self.assumes(k, s, t)];
        ways.push(self.perm(k, s, Action::Pass, ts));
        for i in 0..self.running[t].len() {
            let c = self.running[t][i];
            ways.push(self.perm(k, s, Action::Write, Object::Component(c)));
        }
        self.f.or(ways)
    }

    /// The rounds from the start to the fixpoint, or [`Stopped`] before one of them.
    fn rounds(&mut self) -> Result<(), Stopped> {
        let n = self.m.permission_sets.len();
        let scopes = self.none_scope() + 1;
        let layers = self.layers();
        let (t, f) = (self.f.truth(), self.f.falsity());
        self.h
            .push(self.start.iter().map(|&b| if b { t } else { f }).collect());
        self.g.push(vec![vec![f; scopes]; n]);
        self.r.push(vec![f; layers]);
        let slots = self.shareable.len();
        self.o.push(vec![f; slots]);
        // Every bit is monotone, and a round that turns none on is the fixpoint.
        let bound = n + n * scopes + layers + slots;
        // Host work only: the formula is the one the rounds below would build without it. A set
        // `s` is clean in round `k` when it is held by the same literal, granted the same
        // literals, and every layer is lifted by the same literals as in round `k - 1`; then each
        // term `held ∧ ...` of `s` reads only literals of round `k - 1`'s term, and is that
        // literal, unless it asks for a component whose policy another literal opens now. A
        // disjunction of the same literals as in the round before is the gate it was.
        // Rebuilding either would only find gates that exist, so skipping it adds no variable, no
        // clause and no SMT-LIB line (docs/sat-performance.md, (H)).
        let mut escalates = vec![vec![f; n]; n];
        let mut grants_set = vec![vec![f; n]; n];
        let mut revokes = vec![vec![f; n]; layers];
        let mut opens = vec![vec![f; n]; slots];
        let mut held_by = vec![Last::default(); n];
        let mut granted_by = vec![Last::default(); n];
        let mut lifted_by = vec![Last::default(); layers];
        let mut opened_by = vec![Last::default(); slots];
        let mut reads = vec![vec![f; n]; self.unlocking.len()];
        let mut read_by = vec![Last::default(); self.unlocking.len()];
        for k in 0..bound {
            self.stop.check()?;
            let same_layers = k > 0 && self.r[k] == self.r[k - 1];
            let opened: Vec<bool> = (0..slots)
                .map(|i| k > 0 && self.o[k][i] != self.o[k - 1][i])
                .collect();
            let clean: Vec<bool> = (0..n)
                .map(|s| {
                    same_layers
                        && self.h[k][s] == self.h[k - 1][s]
                        && self.g[k][s] == self.g[k - 1][s]
                })
                .collect();
            // Who reads each component with `unlocks`: as for the escalations, but the policy of a
            // key is asked as well.
            let mut unlocked = vec![Vec::new(); n];
            for i in 0..self.unlocking.len() {
                let c = self.unlocking[i];
                let keys: Vec<ComponentId> = self.m.component(c).caller_keys().collect();
                let reopened = [c]
                    .iter()
                    .chain(&keys)
                    .any(|&x| self.slot(Object::Component(x)).is_some_and(|i| opened[i]));
                let mut ways = Vec::new();
                for s in 0..n {
                    let held = self.h[k][s];
                    if held == f {
                        continue;
                    }
                    if !clean[s] || reopened {
                        reads[i][s] = self.does(k, s, Action::Read, c, &keys);
                    }
                    ways.push(reads[i][s]);
                }
                ways.extend(self.outside_does(k, Action::Read, c, &keys));
                let read = read_by[i].or(&mut self.f, ways);
                for set in &self.m.component(c).unlocks {
                    unlocked[set.index()].push(read);
                }
            }
            let mut h = Vec::with_capacity(n);
            for (tt, unlocked) in unlocked.into_iter().enumerate() {
                let reopened = self.running[tt]
                    .iter()
                    .any(|&c| self.slot(Object::Component(c)).is_some_and(|i| opened[i]));
                let mut ways = vec![self.h[k][tt]];
                for s in 0..n {
                    let held = self.h[k][s];
                    if held == f {
                        continue;
                    }
                    if !clean[s] || reopened {
                        let esc = self.escalation(k, s, tt);
                        escalates[tt][s] = self.f.and(vec![held, esc]);
                    }
                    ways.push(escalates[tt][s]);
                }
                for i in 0..self.running[tt].len() {
                    ways.extend(self.outside(k, Action::Write, self.running[tt][i]));
                }
                ways.extend(unlocked);
                h.push(held_by[tt].or(&mut self.f, ways));
            }
            let mut g = self.g[k].clone();
            for (tt, row) in g.iter_mut().enumerate() {
                let ts = Object::Set(PermissionSetId(tt as u32));
                let x = self.scope_index(self.m.permission_sets[tt].account);
                let mut grants = vec![row[x]];
                for s in 0..n {
                    let held = self.h[k][s];
                    if held == f {
                        continue;
                    }
                    if !clean[s] {
                        let p = self.perm(k, s, Action::Grant, ts);
                        grants_set[tt][s] = self.f.and(vec![held, p]);
                    }
                    grants.push(grants_set[tt][s]);
                }
                row[x] = granted_by[tt].or(&mut self.f, grants);
                let held = self.h[k][tt];
                if held != f {
                    for (a, slot) in row.iter_mut().take(self.m.accounts.len()).enumerate() {
                        let p =
                            self.perm(k, tt, Action::Grant, Object::Account(AccountId(a as u32)));
                        let got = self.f.and(vec![held, p]);
                        *slot = self.f.or(vec![*slot, got]);
                    }
                }
            }
            let mut r = self.r[k].clone();
            for (l, slot) in r.iter_mut().enumerate() {
                let obj = self.layer_object(l);
                let mut lifts = vec![*slot];
                for s in 0..n {
                    let held = self.h[k][s];
                    if held == f {
                        continue;
                    }
                    if !clean[s] {
                        let p = self.perm(k, s, Action::Revoke, obj);
                        revokes[l][s] = self.f.and(vec![held, p]);
                    }
                    lifts.push(revokes[l][s]);
                }
                *slot = lifted_by[l].or(&mut self.f, lifts);
            }
            // The outsider's own `grant` needs the policy opened already, so it opens none.
            let mut o = self.o[k].clone();
            for (i, slot) in o.iter_mut().enumerate() {
                let obj = Object::Component(self.shareable[i]);
                let mut ways = vec![*slot];
                for s in 0..n {
                    let held = self.h[k][s];
                    if held == f {
                        continue;
                    }
                    if !clean[s] || opened[i] {
                        let p = self.perm(k, s, Action::Grant, obj);
                        opens[i][s] = self.f.and(vec![held, p]);
                    }
                    ways.push(opens[i][s]);
                }
                *slot = opened_by[i].or(&mut self.f, ways);
            }
            let fixed = h == self.h[k] && g == self.g[k] && r == self.r[k] && o == self.o[k];
            self.h.push(h);
            self.g.push(g);
            self.r.push(r);
            self.o.push(o);
            if fixed {
                // Each round is a function of the one before: nothing changes from here on.
                break;
            }
            if self.fixpoint == Fixpoint::Function && !self.turns_a_bit_on(k)? {
                // Round k + 1 equals round k for every choice of the inputs, so every later
                // round equals it too.
                break;
            }
        }
        Ok(())
    }

    /// Whether some bit of round `k + 1` can be on where round `k`'s is off, for some choice of
    /// the inputs (one solve; a constant needs none). Every bit is monotone, so when none can,
    /// the two rounds are equal as functions.
    fn turns_a_bit_on(&mut self, k: usize) -> Result<bool, Stopped> {
        let mut pairs: Vec<(Lit, Lit)> = self.h[k + 1]
            .iter()
            .copied()
            .zip(self.h[k].clone())
            .collect();
        for (new, old) in self.g[k + 1].iter().zip(&self.g[k]) {
            pairs.extend(new.iter().copied().zip(old.iter().copied()));
        }
        pairs.extend(self.r[k + 1].iter().copied().zip(self.r[k].iter().copied()));
        pairs.extend(self.o[k + 1].iter().copied().zip(self.o[k].iter().copied()));
        let mut on = Vec::new();
        for (new, old) in pairs {
            if new != old {
                on.push(self.f.and(vec![new, -old]));
            }
        }
        let any = self.f.or(on);
        let note = format!("round {} turns on a bit round {k} has off", k + 1);
        self.f.decide(any, &note)
    }

    /// The outsider does `a` to `c` after `k` rounds; none for a component without a policy to
    /// rewrite.
    fn outside(&mut self, k: usize, a: Action, c: ComponentId) -> Option<Lit> {
        let obj = Object::Component(c);
        self.slot(obj)?;
        Some(self.perm(k, self.outsider(), a, obj))
    }

    /// Some held set, or the outsider, does `a` to `c` at the end. A delete is also one of a key
    /// its data is lost with, and a read asks the reader for a key as well where every key is
    /// `caller(K)` (docs/data-policies.md, Decision 7).
    fn goal(&mut self, a: Action, c: ComponentId) -> Lit {
        let k = self.top();
        let n = self.m.permission_sets.len();
        let keys: Vec<ComponentId> = match a {
            Action::Read => self.m.component(c).caller_keys().collect(),
            _ => Vec::new(),
        };
        let mut any = Vec::new();
        for on in self.lost_with(a, c) {
            for s in 0..n {
                if self.h[k][s] == self.f.falsity() {
                    continue;
                }
                any.push(self.does(k, s, a, on, &keys));
            }
            any.extend(self.outside_does(k, a, on, &keys));
        }
        self.f.or(any)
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
        let mut all = vec![self.h[k][s], p];
        if !keys.is_empty() {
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
        Some(self.f.and(vec![p, uses]))
    }

    /// The components on which `a` is `a` on `c`: itself, and for a delete the keys its data is
    /// lost with, nearest first.
    fn lost_with(&self, a: Action, c: ComponentId) -> Vec<ComponentId> {
        let mut out = vec![c];
        if a == Action::Delete {
            out.extend(self.m.keys_of(c));
        }
        out
    }

    /// The verdict of `check`, with the chain read from the model of its one query.
    fn cannot(&mut self, check: &CannotCheck) -> Result<CannotVerdict, Stopped> {
        let k = self.top();
        let m = self.m;
        let goal = if check.deed == Deed::Hold {
            let targets = self.target_sets(check);
            let lits = targets.iter().map(|&t| self.h[k][t.index()]).collect();
            self.f.or(lits)
        } else {
            let targets = self.target_components(&check.target);
            let mut lits = Vec::new();
            for &a in check.deed.actions() {
                for &c in &targets {
                    lits.push(self.goal(a, c));
                }
            }
            self.f.or(lits)
        };
        let note = format!("cannot {} {}", check.deed.word(), check.target_text);
        if !self.f.query(goal, &note)? {
            return Ok(CannotVerdict::Met);
        }
        let mut chain = Chain::default();
        let mut last = Vec::new();
        if check.deed == Deed::Hold {
            // The target held in the earliest round (none for the subject itself), then by name.
            let targets = self.target_sets(check);
            let found = targets
                .iter()
                .filter_map(|&t| self.first(&self.h, t.index()).map(|k| (k, t.index())))
                .min_by_key(|&(k, _)| k);
            if let Some((_, t)) = found {
                self.explain_held(t, &mut chain);
            }
        } else {
            // The request done in the earliest round, then by deed, target and set name.
            let targets = self.target_components(&check.target);
            let mut found: Option<(usize, usize, Action, ComponentId, ComponentId)> = None;
            for &a in check.deed.actions() {
                for &c in &targets {
                    for on in self.lost_with(a, c) {
                        for s in self.sets.iter().copied().chain([self.outsider()]) {
                            let obj = Object::Component(on);
                            let at = (0..=k).find(|&j| {
                                self.held(j, s)
                                    && self.can(j, s, a, obj)
                                    && (!needs_key(m, a, c) || self.key_used(j, s, c).is_some())
                            });
                            if let Some(j) = at {
                                if found.is_none_or(|(best, ..)| j < best) {
                                    found = Some((j, s, a, c, on));
                                }
                            }
                        }
                    }
                }
            }
            if let Some((j, s, a, c, on)) = found {
                let key = self.key_used(j, s, c).filter(|_| needs_key(m, a, c));
                last.extend(self.explain_deed(j, s, a, on, key, &mut chain));
                last.extend(lost_through(m, c, on));
            }
        }
        let mut lines = Vec::new();
        if let Holder::Component(c) = check.subject {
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
        self.print_creates(&mut lines, &chain.held);
        Ok(CannotVerdict::Unmet { chain: lines })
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
            self.holder_name(s),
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

    /// Puts `S creates T` before the first step that names a created set `T`
    /// (docs/grant-scope.md, Output): `S` is the creator that step starts with, else a creator
    /// the attacker holds.
    fn print_creates(&self, lines: &mut Vec<String>, held: &std::collections::HashSet<usize>) {
        let m = self.m;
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

    /// The sets a `"hold"` asks about: a name, or the sets a pattern matches that the attacker
    /// does not hold from the start (Decision 14).
    fn target_sets(&self, check: &CannotCheck) -> Vec<PermissionSetId> {
        match &check.target {
            Grantee::Set(s) => vec![*s],
            Grantee::Pattern(p, _) => self
                .sets
                .iter()
                .filter(|&&s| !self.start[s])
                .map(|&s| PermissionSetId(s as u32))
                .filter(|&s| glob(p, &self.m.permission_set(s).name, true))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn target_components(&self, target: &Grantee) -> Vec<ComponentId> {
        let mut out: Vec<ComponentId> = match target {
            Grantee::Component(c) => vec![*c],
            Grantee::Role(r) => self.m.flat_members(*r),
            Grantee::Pattern(p, _) => (0..self.m.components.len() as u32)
                .map(ComponentId)
                .filter(|&c| glob(p, &self.m.component(c).name, true))
                .collect(),
            _ => Vec::new(),
        };
        out.sort_by(|a, b| self.m.component(*a).name.cmp(&self.m.component(*b).name));
        out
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

    /// Whether a layer that still holds in round `k` blocks the request, read from the model.
    fn is_blocked(&self, k: usize, r: &Request) -> bool {
        r.layers
            .iter()
            .any(|&(l, covered)| self.f.value(covered) && !self.f.value(self.r[k][l]))
    }

    /// Whether the attacker acts as `s` in round `k`, read from the model: always as the outsider.
    fn held(&self, k: usize, s: usize) -> bool {
        s == self.outsider() || self.f.value(self.h[k][s])
    }

    /// Whether `s` may do the request in round `k`, read from the model: no gate is built after
    /// the solve, so every literal read here was part of it.
    fn can(&self, k: usize, s: usize, a: Action, obj: Object) -> bool {
        let Some(r) = self.requests.get(&(s, a, obj)) else {
            return false;
        };
        let allowed =
            self.f.value(r.own) || r.granted.iter().any(|&x| self.f.value(self.g[k][s][x]));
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
        allowed && !self.is_blocked(k, r)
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
        let r = self.requests.get(&(s, a, obj))?;
        let x = r.admission.filter(|x| x.same && self.f.value(x.named))?;
        let own = self.f.value(r.own) || r.granted.iter().any(|&g| self.f.value(self.g[k][s][g]));
        (!own || !self.f.value(x.account))
            .then(|| format!("{} admits {}", self.object_name(obj), self.holder_name(s)))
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
                .requests
                .get(&(s, Action::Assume, ts))
                .is_some_and(|r| !self.is_blocked(k, r));
        }
        (trusts.is_none() || self.trust_names(s, t)) && self.can(k, s, Action::Assume, ts)
    }

    fn first(&self, rows: &[Vec<Lit>], s: usize) -> Option<usize> {
        (0..rows.len()).find(|&k| self.f.value(rows[k][s]))
    }

    /// Why `s` may do the request in round `k`: it is held, granted when only a grant allows
    /// it, let in by a rewritten policy when only that does, and every layer that would block it is revoked.
    fn explain_request(&mut self, k: usize, s: usize, a: Action, obj: Object, chain: &mut Chain) {
        if s != self.outsider() {
            self.explain_held(s, chain);
        }
        let Some(r) = self.requests.get(&(s, a, obj)).cloned() else {
            return;
        };
        let own = self.f.value(r.own);
        let granted = r
            .granted
            .iter()
            .copied()
            .find(|&x| self.f.value(self.g[k][s][x]));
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
        let Some(k0) = self.first(&self.h.clone(), t) else {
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
        let outsider = self.outsider();
        for s in self.sets.clone().into_iter().chain([outsider]) {
            if !self.held(k, s) {
                continue;
            }
            let sname = self.holder_name(s).to_string();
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
                for &c in &self.running[t] {
                    let obj = Object::Component(c);
                    if self.can(k, s, Action::Write, obj) {
                        let comp = m.component(c);
                        let names: BTreeSet<&str> = comp
                            .runs_as
                            .iter()
                            .map(|x| m.permission_set(*x).name.as_str())
                            .collect();
                        let names: Vec<&str> = names.into_iter().collect();
                        let mut lines: Vec<String> =
                            self.let_in(k, s, Action::Write, obj).into_iter().collect();
                        lines.extend([
                            format!(
                                "{sname} writes {}{}",
                                comp.name,
                                self.from(s, Action::Write, obj)
                            ),
                            format!("{} runs as {}", comp.name, names.join(", ")),
                        ]);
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
        for c in self.unlocking.clone() {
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
        let rows: Vec<Vec<Lit>> = self.g.iter().map(|row| row[t].clone()).collect();
        let Some(k1) = self.first(&rows, x) else {
            return;
        };
        if k1 == 0 {
            return;
        }
        let k = k1 - 1;
        if x < self.none_scope() {
            let obj = Object::Account(AccountId(x as u32));
            if self.f.value(self.h[k][t]) && self.can(k, t, Action::Grant, obj) {
                let line = format!(
                    "{} grants {}{}",
                    self.m.permission_sets[t].name,
                    self.object_name(obj),
                    self.from(t, Action::Grant, obj)
                );
                chain.steps.insert((k, vec![line]));
                self.explain_request(k, t, Action::Grant, obj, chain);
                return;
            }
        }
        let ts = Object::Set(PermissionSetId(t as u32));
        for &s in &self.sets.clone() {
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
        let Some(k1) = self.first(&self.o.clone(), i) else {
            return;
        };
        if k1 == 0 {
            return;
        }
        let k = k1 - 1;
        let obj = Object::Component(self.shareable[i]);
        for &s in &self.sets.clone() {
            if self.f.value(self.h[k][s]) && self.can(k, s, Action::Grant, obj) {
                let line = format!(
                    "{} grants {}{}",
                    self.m.permission_sets[s].name,
                    self.object_name(obj),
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
        let Some(k1) = self.first(&self.r.clone(), l) else {
            return;
        };
        if k1 == 0 {
            return;
        }
        let k = k1 - 1;
        let obj = self.layer_object(l);
        for &s in &self.sets.clone() {
            if self.f.value(self.h[k][s]) && self.can(k, s, Action::Revoke, obj) {
                let line = format!(
                    "{} revokes {}{}",
                    self.m.permission_sets[s].name,
                    self.object_name(obj),
                    self.from(s, Action::Revoke, obj)
                );
                chain.steps.insert((k, vec![line]));
                self.explain_request(k, s, Action::Revoke, obj, chain);
                return;
            }
        }
    }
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

/// The last disjunction built for one bit of the rounds: its inputs and its literal.
#[derive(Clone, Default)]
struct Last {
    inputs: Vec<Lit>,
    lit: Lit,
}

impl Last {
    /// `or(inputs)`, built only when the inputs differ from the last ones: the same inputs give
    /// the gate that exists.
    fn or(&mut self, f: &mut Formula<Batsat>, inputs: Vec<Lit>) -> Lit {
        if inputs != self.inputs || self.inputs.is_empty() {
            self.lit = f.or(inputs.clone());
            self.inputs = inputs;
        }
        self.lit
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
/// guardrail's `bounds`, or the target of a `cannot`, that matches no declaration of the kinds it
/// is matched against. A set marked `anyone` or `createdBy` and a guardrail with no account and no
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
    for st in model.statements() {
        for t in &st.targets {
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
    }
    for g in &model.guardrails {
        for b in &g.bounds {
            let Grantee::Pattern(p, span) = b else {
                continue;
            };
            if !model.permission_sets.iter().any(|s| glob(p, &s.name, true)) {
                warn(p, *span, "permission set");
            }
        }
    }
    for check in &model.cannot {
        let Grantee::Pattern(p, span) = &check.target else {
            continue;
        };
        let (hit, kinds) = if check.deed == Deed::Hold {
            (
                model.permission_sets.iter().any(|s| glob(p, &s.name, true)),
                "permission set",
            )
        } else {
            (any_component(p), "component")
        };
        if !hit {
            warn(p, *span, kinds);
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

/// The `cannot` checks whose verdict the subject decides before any statement is read (P46):
/// `VacuousSubject`, a component that runs as no set, so the check is met with nothing to
/// escalate from; `HeldFromStart`, a `"hold"` whose target names a set the attacker holds from
/// the start (the subject, a set of a component subject's `runsAs`, or an `anyone` set), so the
/// check is unmet. A pattern leaves out the sets held from the start (docs/grant-scope.md,
/// Decision 14), so only a name is warned about.
pub fn subjects(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let mut out = Vec::new();
    for check in &model.cannot {
        if let Holder::Component(c) = check.subject {
            if model.component(c).runs_as.is_empty() {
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
        if check.deed != Deed::Hold {
            continue;
        }
        let Grantee::Set(t) = &check.target else {
            continue;
        };
        if start_sets(model, check.subject).contains(t) {
            out.push(crate::diag::Diagnostic::new(
                crate::diag::Code::HeldFromStart,
                check.span,
                format!(
                    "set `{}` is held from the start; the check is unmet whatever the sets allow",
                    model.permission_set(*t).name
                ),
            ));
        }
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
        let free = Build::new(&model, s0, None, false, &Stop::never(), Fixpoint::Literal).unwrap();
        assert_eq!(
            free.top(),
            5,
            "four rounds turn a bit on, the fifth is the fixpoint"
        );
        let raised = Stop::new(None, Arc::new(AtomicBool::new(true)));
        // No solve is asked while the rounds are built: only the check before a round stops it.
        assert!(matches!(
            Build::new(&model, s0, None, false, &raised, Fixpoint::Literal),
            Err(Stopped)
        ));
    }
}
