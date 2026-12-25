//! What the documents of a model say of each request, read once per model and shared by the formulas
//! of all its subjects (docs/sat-performance.md, Implemented (P51)).
//!
//! A holder asks `sets × 4 + components × 3 + ...` requests, and nearly all of them are alike: no
//! document of its own names the target, so what decides is the target's account and the
//! guardrails that bound the holder. A request that no condition covers, on a target without a
//! policy of its own, is one of a few [`Request`]s without a variable in it. [`Requests`] names the
//! one each request of a holder is, so a formula builds each once per round and reads the rest.

use super::formula::{FxMap, Lit};
use super::{names_order, policy_account, Object, Position};
use crate::ids::*;
use crate::model::*;
use crate::terraform::iam::glob;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// The statements of one document that cover a request.
pub(super) type Picked<'m> = Vec<&'m Statement>;

/// One request's parts (docs/grant-scope.md, Adds and removes): what some document allows with no
/// deny of the same document (`own`), the scopes whose granted `any("*")` covers it, the layers
/// that block it unless revoked, and the position chosen for it when a condition covers it.
pub(super) struct Request {
    pub own: Lit,
    pub granted: Vec<usize>,
    /// The bit of `o` that allows it: the target's, when it is `shareable` and the holder is let
    /// in by a policy the attacker writes there.
    pub opened: Option<usize>,
    /// What the target's own policy says of the holder, for a component with `admits`.
    pub admission: Option<Admission>,
    /// `(layer, covered)`: the set's own deny, a `Policy`'s deny, a guardrail's deny or ceiling.
    pub layers: Vec<(usize, Lit)>,
    pub context: Option<Vec<(Position, Lit)>>,
}

/// Whom the `admits` of a component lets in (docs/data-policies.md, Decision 6). In one account an
/// entry that names the set is enough, and one that names the account lets the set's own allow
/// count. Across accounts the set's own allow is needed beside either.
#[derive(Clone, Copy)]
pub(super) struct Admission {
    /// An entry names the set.
    pub named: Lit,
    /// An entry names an account that holds the set.
    pub account: Lit,
    pub same: bool,
    /// Across accounts: the bit of `o` by which a policy the attacker wrote admits the set.
    pub opened: Option<usize>,
}

/// The statements that cover one request, by document.
pub(super) struct Parts<'m> {
    pub own_allow: Picked<'m>,
    pub own_deny: Picked<'m>,
    /// `(policy, allow, deny)`.
    pub policies: Vec<(usize, Picked<'m>, Picked<'m>)>,
    /// `(guardrail, deny, ceiling)`, those that bound the holder and apply to the target.
    pub guards: Vec<(usize, Picked<'m>, Option<Picked<'m>>)>,
    /// The scopes whose granted `any("*")` covers the request.
    pub granted: Vec<usize>,
}

impl Parts<'_> {
    /// Whether some statement has a condition: the request then chooses a position.
    pub fn conditional(&self) -> bool {
        self.own_allow
            .iter()
            .chain(&self.own_deny)
            .chain(self.policies.iter().flat_map(|(_, x, y)| x.iter().chain(y)))
            .chain(
                self.guards
                    .iter()
                    .flat_map(|(_, x, y)| x.iter().chain(y.iter().flatten())),
            )
            .any(|st| !st.conditions.is_empty())
    }
}

/// Whether a holder's `assume` of a set is asked at all (docs/grant-scope.md, Trust).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Assume {
    /// A same-account trust that names the caller is enough on its own (Decision 6): only the
    /// layers are asked.
    Trusted,
    /// The caller's allow is needed: no trust is written, or it names the caller or its account.
    Asked,
    Never,
}

/// A request that is not in [`Requests::plain`]: a condition covers it, or its target has a policy
/// of its own. Each formula builds it for itself.
const OWN: u32 = u32::MAX;

/// The kinds of bits a round asks every held set for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ask {
    /// To hold a set: assume it, be passed it, write compute that runs as it. A bit per set.
    Escalate,
    /// To grant a set. A bit per set.
    Grant,
    /// To revoke a layer. A bit per layer.
    Revoke,
}

/// The bits of one [`Ask`] whose term for a holder can be other than false.
#[derive(Default)]
pub(super) struct Bits {
    /// Per plain request, the bits it decides, in order. All of them give the literal the first one
    /// gives.
    pub by_plain: Vec<Vec<usize>>,
    /// The bits decided by a request that is not plain, or by a trust alone.
    pub always: Vec<usize>,
}

/// The requests of one holder.
pub(super) struct Requests {
    /// Per request ([`Table::place`]), its index in `plain`, or [`OWN`].
    which: Vec<u32>,
    /// The different requests without a variable.
    pub plain: Vec<Rc<Request>>,
    /// By the set assumed.
    pub assume: Vec<Assume>,
    /// Every layer that may block a request of the holder.
    pub layers: Vec<usize>,
    /// By [`Ask`].
    bits: [Bits; 3],
}

impl Requests {
    /// The plain request at `place`, if it is one.
    pub fn plain_at(&self, place: usize) -> Option<usize> {
        let i = self.which[place];
        (i != OWN).then_some(i as usize)
    }

    pub fn bits(&self, deed: Ask) -> &Bits {
        &self.bits[deed as usize]
    }
}

/// What makes two plain requests the same: `own`, `granted` and `layers`.
type Kind = (bool, Vec<usize>, Vec<usize>);

/// The requests of a holder whose documents name nothing: they depend on the guardrails that bound
/// it alone.
struct Base {
    which: Vec<u32>,
    plain: Vec<Rc<Request>>,
    kinds: HashMap<Kind, u32>,
}

/// A component whose write takes over one that runs as a set.
#[derive(Clone, Copy, Debug)]
pub(super) struct Takeover {
    /// What is written: `compute`, or a component whose code it runs (docs/compute-roles.md,
    /// Decision 7).
    pub write: ComponentId,
    pub compute: ComponentId,
}

/// What a formula reads of the model, whoever its subject is.
pub(super) struct Table<'m> {
    pub m: &'m Model,
    /// The literal every formula has for true.
    truth: Lit,
    /// The account of each `Policy` ([`policy_account`]).
    policy_accounts: Vec<Option<AccountId>>,
    /// The guardrails that bound each set, then those that bound the outsider.
    bounding: Vec<Vec<usize>>,
    /// The sets whose trust names each set, or an account that holds it.
    trusted_by: Vec<Vec<usize>>,
    /// What a write takes over to hold each set: the compromisable compute components that run as
    /// it, in name order, then those they take their code from.
    pub running: Vec<Vec<Takeover>>,
    /// The components with `unlocks`, in name order.
    pub unlocking: Vec<ComponentId>,
    /// The components with a policy to rewrite, and the place of each component among them.
    pub shareable: Vec<ComponentId>,
    slots: Vec<Option<usize>>,
    /// The sets and the components in name order.
    pub sets: Vec<usize>,
    pub comps: Vec<usize>,
    bases: RefCell<FxMap<Vec<usize>, Rc<Base>>>,
    requests: RefCell<Vec<Option<Rc<Requests>>>>,
}

const SET_ACTIONS: [Action; 4] = [Action::Assume, Action::Pass, Action::Grant, Action::Revoke];

impl<'m> Table<'m> {
    pub fn new(m: &'m Model, truth: Lit) -> Self {
        let n = m.permission_sets.len();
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
        let comps = names_order(m.components.iter().map(|c| c.name.as_str()));
        let mut running: Vec<Vec<Takeover>> = vec![Vec::new(); n];
        let mut taken: HashSet<(PermissionSetId, ComponentId)> = HashSet::new();
        let mut by_code: Vec<(PermissionSetId, Takeover)> = Vec::new();
        for &c in &comps {
            let comp = &m.components[c];
            if !comp.compromisable || comp.runs_as.is_empty() {
                continue;
            }
            let compute = ComponentId(c as u32);
            let sources = m.code_of(compute);
            for s in &comp.runs_as {
                if taken.insert((*s, compute)) {
                    let write = compute;
                    running[s.index()].push(Takeover { write, compute });
                }
                by_code.extend(
                    sources
                        .iter()
                        .map(|&write| (*s, Takeover { write, compute })),
                );
            }
        }
        for (s, x) in by_code {
            if taken.insert((s, x.write)) {
                running[s.index()].push(x);
            }
        }
        let shareable: Vec<ComponentId> = (0..m.components.len() as u32)
            .map(ComponentId)
            .filter(|&c| m.component(c).shareable)
            .collect();
        let mut slots = vec![None; m.components.len()];
        for (i, c) in shareable.iter().enumerate() {
            slots[c.index()] = Some(i);
        }
        let mut table = Table {
            m,
            truth,
            policy_accounts,
            bounding,
            trusted_by: Vec::new(),
            running,
            unlocking: comps
                .iter()
                .map(|&c| ComponentId(c as u32))
                .filter(|&c| !m.component(c).unlocks.is_empty())
                .collect(),
            shareable,
            slots,
            sets: names_order(m.permission_sets.iter().map(|s| s.name.as_str())),
            comps,
            bases: Default::default(),
            requests: RefCell::new(vec![None; n]),
        };
        let mut trusted_by = vec![Vec::new(); n];
        for (t, target) in m.permission_sets.iter().enumerate() {
            let list = target.trusts.as_deref().unwrap_or_default();
            if target.trust_accounts.is_empty() {
                let mut named: Vec<usize> = list.iter().map(|s| s.index()).collect();
                named.sort_unstable();
                named.dedup();
                for s in named {
                    trusted_by[s].push(t);
                }
            } else {
                for (s, by) in trusted_by.iter_mut().enumerate() {
                    if table.trust_names(s, t) {
                        by.push(t);
                    }
                }
            }
        }
        table.trusted_by = trusted_by;
        table
    }

    /// The holder index of the outsider, after every set.
    pub(super) fn outsider(&self) -> usize {
        self.m.permission_sets.len()
    }

    pub(super) fn holder_name(&self, s: usize) -> &str {
        match self.m.permission_sets.get(s) {
            Some(set) => &set.name,
            None => "a principal outside",
        }
    }

    /// The bit of `o` for `obj`, when it is a component with a policy to rewrite.
    pub(super) fn slot(&self, obj: Object) -> Option<usize> {
        let Object::Component(c) = obj else {
            return None;
        };
        self.slots[c.index()]
    }

    pub(super) fn none_scope(&self) -> usize {
        self.m.accounts.len()
    }

    pub(super) fn scope_index(&self, a: Option<AccountId>) -> usize {
        a.map_or(self.none_scope(), |a| a.index())
    }

    pub(super) fn layer_of_set(&self, s: usize) -> usize {
        s
    }

    pub(super) fn layer_of_policy(&self, p: usize) -> usize {
        self.m.permission_sets.len() + p
    }

    pub(super) fn layer_of_guardrail(&self, g: usize) -> usize {
        self.m.permission_sets.len() + self.m.policies.len() + g
    }

    pub(super) fn layer_object(&self, l: usize) -> Object {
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

    pub(super) fn layers(&self) -> usize {
        self.m.permission_sets.len() + self.m.policies.len() + self.m.guardrails.len()
    }

    /// Where `obj` lives; an account lies in itself.
    pub(super) fn account_of(&self, obj: Object) -> Option<AccountId> {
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
    pub(super) fn in_scope(&self, scope: Option<AccountId>, obj: Object) -> bool {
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
    pub(super) fn trust_names(&self, s: usize, t: usize) -> bool {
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
    pub(super) fn admitted(&self, holder: Option<usize>, assume: bool, obj: Object) -> bool {
        match (holder, obj) {
            (Some(s), Object::Set(t)) if assume => self.trust_names(s, t.index()),
            _ => false,
        }
    }

    /// Whether a deed applies to the kind of `obj`: what `any` stands for there.
    pub(super) fn applies(&self, a: Action, obj: Object) -> bool {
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

    pub(super) fn object_name(&self, obj: Object) -> &str {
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
    pub(super) fn covers_object(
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

    pub(super) fn covers(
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

    /// Whether guardrail `g` applies to targets like `obj` (`over`, Decision 12).
    pub(super) fn over(&self, g: usize, obj: Object) -> bool {
        match &self.m.guardrails[g].over {
            None => true,
            Some(list) => self
                .account_of(obj)
                .is_some_and(|xa| list.iter().any(|&o| self.m.within(xa, o))),
        }
    }

    /// Whether the request may be one of the two a reader needs together, the data and its key
    /// (Decision 7): then who makes it matters, and the outsider's own request does not stand for
    /// the set's.
    pub(super) fn by_one_identity(&self, a: Action, obj: Object) -> bool {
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

    /// The place of a request among those of a holder; none for a `grant` on a component, which
    /// asks the component's own policy.
    pub fn place(&self, a: Action, obj: Object) -> Option<usize> {
        let sets = 3 * self.m.components.len();
        let accounts = sets + 4 * self.m.permission_sets.len();
        let policies = accounts + self.m.accounts.len();
        let of_set = |i: usize| sets + 4 * i;
        Some(match (obj, a) {
            (Object::Component(c), Action::Read) => 3 * c.index(),
            (Object::Component(c), Action::Write) => 3 * c.index() + 1,
            (Object::Component(c), Action::Delete) => 3 * c.index() + 2,
            (Object::Set(s), Action::Assume) => of_set(s.index()),
            (Object::Set(s), Action::Pass) => of_set(s.index()) + 1,
            (Object::Set(s), Action::Grant) => of_set(s.index()) + 2,
            (Object::Set(s), Action::Revoke) => of_set(s.index()) + 3,
            (Object::Account(x), Action::Grant) => accounts + x.index(),
            (Object::Policy(p), Action::Revoke) => policies + p.index(),
            (Object::Guardrail(g), Action::Revoke) => policies + self.m.policies.len() + g.index(),
            _ => return None,
        })
    }

    /// Every request that has a [`Table::place`], in the order of the places.
    fn places(&self) -> impl Iterator<Item = (Action, Object)> + '_ {
        let m = self.m;
        let comps = (0..m.components.len() as u32).flat_map(|c| {
            Action::DATA
                .into_iter()
                .map(move |a| (a, Object::Component(ComponentId(c))))
        });
        let sets = (0..m.permission_sets.len() as u32).flat_map(|s| {
            SET_ACTIONS
                .into_iter()
                .map(move |a| (a, Object::Set(PermissionSetId(s))))
        });
        let accounts =
            (0..m.accounts.len() as u32).map(|x| (Action::Grant, Object::Account(AccountId(x))));
        let policies =
            (0..m.policies.len() as u32).map(|p| (Action::Revoke, Object::Policy(PolicyId(p))));
        let guardrails = (0..m.guardrails.len() as u32)
            .map(|g| (Action::Revoke, Object::Guardrail(GuardrailId(g))));
        comps
            .chain(sets)
            .chain(accounts)
            .chain(policies)
            .chain(guardrails)
    }

    /// The scopes whose granted `any("*")` covers `a` on `obj`; `holder` is a set.
    fn granted(&self, holder: Option<usize>, a: Action, obj: Object) -> Vec<usize> {
        if !self.applies(a, obj) {
            return Vec::new();
        }
        let assume = self.admitted(holder, a == Action::Assume, obj);
        (0..=self.none_scope())
            .filter(|&x| {
                let scope = (x < self.none_scope()).then_some(AccountId(x as u32));
                assume || self.in_scope(scope, obj)
            })
            .collect()
    }

    /// The guardrails of `bounds` that apply to `obj`, with the statements that cover `a` on it.
    fn guards(
        &self,
        bounds: &[usize],
        a: Action,
        obj: Object,
    ) -> Vec<(usize, Picked<'m>, Option<Picked<'m>>)> {
        let m = self.m;
        bounds
            .iter()
            .filter(|&&g| self.over(g, obj))
            .map(|&g| {
                let gr = &m.guardrails[g];
                (
                    g,
                    self.pick(&gr.deny, a, obj, None, gr.account),
                    gr.ceiling
                        .as_ref()
                        .map(|c| self.pick(c, a, obj, None, gr.account)),
                )
            })
            .collect()
    }

    fn pick(
        &self,
        list: &'m [Statement],
        a: Action,
        obj: Object,
        holder: Option<usize>,
        scope: Option<AccountId>,
    ) -> Picked<'m> {
        list.iter()
            .filter(|st| self.covers(st, a, obj, holder, scope))
            .collect()
    }

    /// The statements that cover `a` on `obj` by holder `s`. The outsider holds no document.
    pub fn parts(&self, s: usize, a: Action, obj: Object) -> Parts<'m> {
        let m = self.m;
        let guards = self.guards(&self.bounding[s], a, obj);
        let Some(set) = m.permission_sets.get(s) else {
            return Parts {
                own_allow: Vec::new(),
                own_deny: Vec::new(),
                policies: Vec::new(),
                guards,
                granted: Vec::new(),
            };
        };
        Parts {
            own_allow: self.pick(&set.allow, a, obj, Some(s), set.account),
            own_deny: self.pick(&set.deny, a, obj, Some(s), set.account),
            policies: set
                .policies
                .iter()
                .map(|p| {
                    let at = self.policy_accounts[p.index()];
                    let doc = m.policy(*p);
                    (
                        p.index(),
                        self.pick(&doc.allow, a, obj, Some(s), at),
                        self.pick(&doc.deny, a, obj, Some(s), at),
                    )
                })
                .collect(),
            guards,
            granted: self.granted(Some(s), a, obj),
        }
    }

    /// The target has a policy of its own that a request asks: `shareable` or `admits`.
    fn own_policy(&self, obj: Object) -> bool {
        matches!(obj, Object::Component(c)
            if self.m.component(c).shareable || self.m.component(c).admits.is_some())
    }

    /// The kind of a request without a condition: the values its statements give are constants.
    fn kind(&self, s: Option<usize>, parts: Parts) -> Kind {
        let own = !parts.own_allow.is_empty()
            || parts
                .policies
                .iter()
                .any(|(_, allow, deny)| !allow.is_empty() && deny.is_empty());
        let mut layers = Vec::new();
        if let Some(s) = s.filter(|_| !parts.own_deny.is_empty()) {
            layers.push(self.layer_of_set(s));
        }
        for (p, _, deny) in &parts.policies {
            if !deny.is_empty() {
                layers.push(self.layer_of_policy(*p));
            }
        }
        for (g, deny, ceiling) in &parts.guards {
            if !deny.is_empty() || ceiling.as_ref().is_some_and(|c| c.is_empty()) {
                layers.push(self.layer_of_guardrail(*g));
            }
        }
        (own, parts.granted, layers)
    }

    fn plain(&self, (own, granted, layers): Kind) -> Rc<Request> {
        Rc::new(Request {
            own: if own { self.truth } else { -self.truth },
            granted,
            opened: None,
            admission: None,
            layers: layers.into_iter().map(|l| (l, self.truth)).collect(),
            context: None,
        })
    }

    fn base(&self, bounds: &[usize]) -> Rc<Base> {
        if let Some(b) = self.bases.borrow().get(bounds) {
            return Rc::clone(b);
        }
        let mut base = Base {
            which: Vec::new(),
            plain: Vec::new(),
            kinds: HashMap::new(),
        };
        for (a, obj) in self.places() {
            let parts = Parts {
                own_allow: Vec::new(),
                own_deny: Vec::new(),
                policies: Vec::new(),
                guards: self.guards(bounds, a, obj),
                granted: self.granted(None, a, obj),
            };
            if self.own_policy(obj) || parts.conditional() {
                base.which.push(OWN);
                continue;
            }
            let kind = self.kind(None, parts);
            let next = base.plain.len() as u32;
            let i = *base.kinds.entry(kind.clone()).or_insert(next);
            if i == next {
                base.plain.push(self.plain(kind));
            }
            base.which.push(i);
        }
        let base = Rc::new(base);
        self.bases
            .borrow_mut()
            .insert(bounds.to_vec(), Rc::clone(&base));
        base
    }

    /// The objects a target of a statement may stand for, whatever its scope: every request
    /// [`Table::covers`] says yes to is on one of them.
    fn may_mean(&self, st: &Statement, out: &mut Vec<Object>) {
        for t in &st.targets {
            match t {
                Grantee::Component(c) => out.push(Object::Component(*c)),
                Grantee::Role(r) => {
                    out.extend(self.m.flat_members(*r).into_iter().map(Object::Component))
                }
                Grantee::Set(s) => out.push(Object::Set(*s)),
                Grantee::Account(x) => out.push(Object::Account(*x)),
                Grantee::Policy(p) => out.push(Object::Policy(*p)),
                Grantee::Guardrail(g) => out.push(Object::Guardrail(*g)),
                Grantee::Pattern(p, _) => {
                    let mut last = None;
                    for (_, obj) in self.places() {
                        if last != Some(obj) && glob(p, self.object_name(obj), true) {
                            out.push(obj);
                        }
                        last = Some(obj);
                    }
                }
            }
        }
    }

    /// The requests that decide `bit` of `deed`, without an `assume` that is not asked.
    pub fn deciding<'t>(
        &'t self,
        r: &Requests,
        deed: Ask,
        bit: usize,
    ) -> impl Iterator<Item = (Action, Object)> + 't {
        let set = Object::Set(PermissionSetId(bit as u32));
        let (assume, one, writes) = match deed {
            Ask::Escalate => (
                r.assume[bit] == Assume::Asked,
                (Action::Pass, set),
                self.running[bit].as_slice(),
            ),
            Ask::Grant => (false, (Action::Grant, set), [].as_slice()),
            Ask::Revoke => (
                false,
                (Action::Revoke, self.layer_object(bit)),
                [].as_slice(),
            ),
        };
        assume
            .then_some((Action::Assume, set))
            .into_iter()
            .chain([one])
            .chain(
                writes
                    .iter()
                    .map(|x| (Action::Write, Object::Component(x.write))),
            )
    }

    fn bits_of(&self, r: &Requests, deed: Ask, bits: usize) -> Bits {
        let mut out = Bits {
            by_plain: vec![Vec::new(); r.plain.len()],
            always: Vec::new(),
        };
        for bit in 0..bits {
            let mut always = deed == Ask::Escalate && r.assume[bit] == Assume::Trusted;
            for (a, obj) in self.deciding(r, deed, bit) {
                match self.place(a, obj).and_then(|i| r.plain_at(i)) {
                    Some(i) if out.by_plain[i].last() != Some(&bit) => out.by_plain[i].push(bit),
                    Some(_) => {}
                    None => always = true,
                }
            }
            if always {
                out.always.push(bit);
            }
        }
        out
    }

    /// The requests of set `s`.
    pub fn requests(&self, s: usize) -> Rc<Requests> {
        if let Some(r) = &self.requests.borrow()[s] {
            return Rc::clone(r);
        }
        let m = self.m;
        let set = &m.permission_sets[s];
        let base = self.base(&self.bounding[s]);
        let mut which = base.which.clone();
        let mut plain = base.plain.clone();
        let mut kinds: HashMap<Kind, u32> = HashMap::new();
        // The requests its own documents name, and the assumes a trust admits.
        let mut named: Vec<(usize, Action, Object)> = Vec::new();
        let documents = set.policies.iter().map(|&p| m.policy(p));
        let statements = set
            .allow
            .iter()
            .chain(&set.deny)
            .chain(documents.flat_map(|p| p.allow.iter().chain(&p.deny)));
        let mut objects = Vec::new();
        for st in statements {
            objects.clear();
            self.may_mean(st, &mut objects);
            for &obj in &objects {
                let deeds = match st.action {
                    Action::Any => Action::DATA.iter().chain(&SET_ACTIONS),
                    ref one => std::slice::from_ref(one).iter().chain(&[]),
                };
                for &a in deeds {
                    named.extend(self.place(a, obj).map(|i| (i, a, obj)));
                }
            }
        }
        for &t in &self.trusted_by[s] {
            let obj = Object::Set(PermissionSetId(t as u32));
            named.extend(
                self.place(Action::Assume, obj)
                    .map(|i| (i, Action::Assume, obj)),
            );
        }
        named.sort_unstable_by_key(|&(i, ..)| i);
        named.dedup_by_key(|&mut (i, ..)| i);
        for (i, a, obj) in named {
            if self.own_policy(obj) {
                continue;
            }
            let parts = self.parts(s, a, obj);
            if parts.conditional() {
                which[i] = OWN;
                continue;
            }
            let kind = self.kind(Some(s), parts);
            which[i] = match base.kinds.get(&kind).or_else(|| kinds.get(&kind)) {
                Some(&j) => j,
                None => {
                    let j = plain.len() as u32;
                    kinds.insert(kind.clone(), j);
                    plain.push(self.plain(kind));
                    j
                }
            };
        }
        let mut assume: Vec<Assume> = m
            .permission_sets
            .iter()
            .map(|t| match t.trusts {
                None => Assume::Asked,
                Some(_) => Assume::Never,
            })
            .collect();
        for &t in &self.trusted_by[s] {
            let target = &m.permission_sets[t];
            let same =
                set.account.is_none() || target.account.is_none() || set.account == target.account;
            let list = target.trusts.as_deref().unwrap_or_default();
            assume[t] = if same && list.contains(&PermissionSetId(s as u32)) {
                Assume::Trusted
            } else {
                Assume::Asked
            };
        }
        let layers = std::iter::once(self.layer_of_set(s))
            .chain(set.policies.iter().map(|p| self.layer_of_policy(p.index())))
            .chain(self.bounding[s].iter().map(|&g| self.layer_of_guardrail(g)))
            .collect();
        let mut r = Requests {
            which,
            plain,
            assume,
            layers,
            bits: Default::default(),
        };
        r.bits = [
            self.bits_of(&r, Ask::Escalate, m.permission_sets.len()),
            self.bits_of(&r, Ask::Grant, m.permission_sets.len()),
            self.bits_of(&r, Ask::Revoke, self.layers()),
        ];
        let r = Rc::new(r);
        self.requests.borrow_mut()[s] = Some(Rc::clone(&r));
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::formula::TRUTH;

    /// Accounts, guardrails (one with a ceiling, `over` and a condition), policies, patterns, trusts
    /// by name and by account, `anyone`, a created set, and targets with a policy of their own.
    const MIXED: &str = r#"
const Net: Network = { label: "n" }
const Org: Account = { label: "o" }
const Prod: Account = { label: "p", partOf: Org }
const Dev: Account = { label: "d", partOf: Org }
const Bucket: Component = { label: "b", type: "s3", account: Prod, shareable: true }
const Key: Component = { label: "k", type: "kms", account: Prod, admits: [read(Reader), write(Dev)] }
const Host: Component = { label: "h", type: "vm", account: Dev, runsAs: [Reader, Admin] }
const Data: Component = { label: "x", type: "s3", account: Prod }
const NoDelete: Policy = { label: "nd", allow: [read("*")], deny: [delete("*"), assume("A*")], account: Prod }
const Walls: Guardrail = { label: "w", deny: [write(Data), revoke("*").from(Net)], bounds: [Prod], account: Org }
const Top: Guardrail = {
  label: "t", deny: [], allow: [read("*"), write("*"), assume("*")], bounds: ["*"], over: [Prod], account: Org
}
const Reader: PermissionSet = {
  label: "r", allow: [read(Bucket, Data), write(Host).from(Net), pass("*")], policies: [NoDelete], account: Prod
}
const Admin: PermissionSet = {
  label: "a", allow: [any("*")], deny: [any(Data)], trusts: [Reader, Dev], account: Prod
}
const Deployer: PermissionSet = {
  label: "d", allow: [write(Host), grant(Made, Prod, Bucket), revoke(Walls, NoDelete, Admin)], trusts: [], account: Dev
}
const Made: PermissionSet = { label: "m", allow: [assume("*")], createdBy: [Deployer], account: Prod }
const Public: PermissionSet = { label: "u", allow: [read(Bucket)], anyone: true }
"#;

    #[test]
    fn a_plain_request_is_what_the_statements_say_of_it() {
        let (m, diags) = crate::load(vec![("mixed.infra".to_string(), MIXED.to_string())]);
        assert!(!crate::diag::has_errors(&diags), "{diags:?}");
        let table = Table::new(&m, TRUTH);
        let (mut plain, mut own) = (0, 0);
        for s in 0..m.permission_sets.len() {
            let requests = table.requests(s);
            for (a, obj) in table.places() {
                let what = format!("{} {a:?} {obj:?}", m.permission_sets[s].name);
                let parts = table.parts(s, a, obj);
                let place = table.place(a, obj).unwrap();
                let Some(i) = requests.plain_at(place) else {
                    assert!(parts.conditional() || table.own_policy(obj), "{what}");
                    own += 1;
                    continue;
                };
                assert!(!parts.conditional() && !table.own_policy(obj), "{what}");
                let want = table.plain(table.kind(Some(s), parts));
                let got = &requests.plain[i];
                assert_eq!(
                    (got.own, &got.granted, &got.layers),
                    (want.own, &want.granted, &want.layers),
                    "{what}"
                );
                assert!(
                    got.layers.iter().all(|(l, _)| requests.layers.contains(l)),
                    "{what}"
                );
                plain += 1;
            }
            for (t, target) in m.permission_sets.iter().enumerate() {
                let names = table.trust_names(s, t);
                let asked = target.trusts.is_none() || names;
                assert_eq!(requests.assume[t] != Assume::Never, asked, "{s} {t}");
            }
        }
        assert!(plain > 50 && own > 20, "plain {plain}, own {own}");
        // Trust by name in one account is enough; by account, the caller's own allow is needed.
        let index = |name: &str| {
            m.permission_sets
                .iter()
                .position(|s| s.name == name)
                .unwrap()
        };
        let assume = |s: &str, t: &str| table.requests(index(s)).assume[index(t)];
        assert!(assume("Reader", "Admin") == Assume::Trusted);
        assert!(assume("Deployer", "Admin") == Assume::Asked);
        assert!(assume("Reader", "Deployer") == Assume::Never);
    }
}
