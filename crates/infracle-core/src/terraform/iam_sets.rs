//! The permission sets of a state (docs/iam-import.md, P45; docs/grant-scope.md, P47): AWS IAM
//! roles and users ([`iam_aws`](super::iam_aws)), Google Cloud service accounts
//! ([`iam_gcp`](super::iam_gcp)), the principals outside the state their trusts and grants name,
//! the sets a principal may create, the `Policy` documents that hold a deny, and the `Account`
//! declarations every one of them lives in, with the `runsAs` and `account` of the components.
//! It runs last, once every other declaration is made, because a statement names them. The
//! accounts come first, then the sets: roles and users in state order, service accounts in state
//! order, the created sets, then the identities in name order; each set's documents just before
//! it.

use super::build::{camel, Ids, Pass};
use super::compute;
use super::iam_aws;
use super::iam_gcp;
use super::logins;
use super::messaging::Notes;
use super::skeleton::{
    Condition, DeclName, Deed, Field, Grantee, Hold, Identity, KeyNeed, Proof, Statement, Ty,
    UNREAD,
};
use super::state::Address;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// One deed on one target under conditions, before the statements are merged.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Item {
    pub deed: Deed,
    pub target: Grantee,
    pub conditions: Vec<Condition>,
    /// Whether the state proves it. A right it does not prove is written with a mark, and a deny it does
    /// not prove is one that may hold ([`Dropped`]).
    pub proof: Proof,
}

impl Item {
    pub(super) fn on(deed: Deed, target: Identity, proof: Proof) -> Item {
        Item {
            deed,
            target: Grantee::Decl(target),
            conditions: Vec::new(),
            proof,
        }
    }

    /// The same, as something the import only assumes.
    pub(super) fn but(self, proof: Proof) -> Item {
        Item {
            proof: self.proof.and(proof),
            ..self
        }
    }
}

/// Guardrails that no state shows, or that the import reads as less than they may be: what they may deny,
/// to whom (docs/permission-questions.md, Decision 2). It has no address, since nobody has seen it, and
/// nothing can be done to it.
pub(super) struct Unread {
    pub base: String,
    /// What it stands for. Its name goes by this, so it says nothing that changes from one import to
    /// the next.
    pub label: String,
    pub deny: Vec<Item>,
    pub bounds: Vec<Grantee>,
    pub over: Vec<Identity>,
    pub unseen: Unseen,
}

/// Whether what an [`Unread`] stands for lies wholly outside every state, so that an account may say that there is
/// none (docs/permission-questions.md, Decision 12).
pub(super) enum Unseen {
    /// It does, in these accounts.
    In(Vec<Identity>),
    /// It does, in an account that the state does not name.
    Nowhere,
    /// The state shows a part of it, or another state may add to it.
    No,
}

impl Unseen {
    fn join(&mut self, other: Unseen) {
        match (&mut *self, other) {
            (Unseen::In(all), Unseen::In(more)) => {
                all.extend(more);
                all.sort();
                all.dedup();
            }
            (Unseen::No, _) | (_, Unseen::No) => *self = Unseen::No,
            _ => *self = Unseen::Nowhere,
        }
    }
}

/// A document of a set that holds a deny: a `Policy` declaration (docs/grant-scope.md, Decision
/// 2). Its allows are its own, not the set's.
pub(super) struct Doc {
    pub identity: Identity,
    pub base: String,
    pub label: String,
    pub allow: Vec<Item>,
    pub deny: Vec<Item>,
}

/// A permission set being read.
pub(super) struct Draft {
    pub identity: Identity,
    pub base: String,
    pub label: String,
    pub allow: Vec<Item>,
    /// The set's own deny. The import writes none that holds, since those live in a [`Doc`]: these are
    /// the ones that may.
    pub deny: Vec<Item>,
    /// `trusts`: `None` when it is left out (an AWS trust that names anyone, a service account,
    /// which has none).
    pub trusts: Option<Vec<(Identity, Proof)>>,
    /// The `Account` it lives in.
    pub account: Option<Identity>,
    pub docs: Vec<Doc>,
    /// Every attacker holds it from the start (`"*"`, `allUsers`, `allAuthenticatedUsers`).
    pub anyone: bool,
    /// The sets that may create it; not empty only for a created set.
    pub created_by: Vec<Identity>,
}

impl Draft {
    pub(super) fn new(
        identity: Identity,
        base: String,
        label: String,
        trusts: Option<Vec<(Identity, Proof)>>,
    ) -> Draft {
        Draft {
            identity,
            base,
            label,
            allow: Vec::new(),
            deny: Vec::new(),
            trusts,
            account: None,
            docs: Vec::new(),
            anyone: false,
            created_by: Vec::new(),
        }
    }
}

/// A `Guardrail` declaration being made (docs/guardrail-import.md): an SCP's or an RCP's deny, an
/// SCP ceiling, a permissions boundary, a GCP deny rule.
pub(super) struct GuardDraft {
    pub identity: Identity,
    pub base: String,
    pub label: String,
    pub deny: Vec<Item>,
    /// The ceiling: `None` when it has none.
    pub allow: Option<Vec<Item>>,
    pub bounds: Vec<Grantee>,
    pub over: Vec<Identity>,
    pub account: Option<Identity>,
    pub managed_from: Vec<Identity>,
}

/// An `Account` declaration being made.
pub(super) struct AccountDraft {
    pub identity: Identity,
    pub base: String,
    pub label: String,
    pub part_of: Option<Identity>,
}

/// The `Account` declarations, in the order found.
#[derive(Default)]
pub(super) struct Accounts {
    pub list: Vec<AccountDraft>,
}

impl Accounts {
    /// The account of key `key` (`aws:111111111111`), made the first time with `base` and
    /// `label`.
    pub(super) fn get(
        &mut self,
        key: &str,
        base: impl FnOnce() -> String,
        label: &str,
    ) -> Identity {
        let identity = Identity::Scope(key.to_string());
        if !self.list.iter().any(|a| a.identity == identity) {
            self.list.push(AccountDraft {
                identity: identity.clone(),
                base: base(),
                label: label.to_string(),
                part_of: None,
            });
        }
        identity
    }

    /// Gives an account another label (the management account of an organization).
    pub(super) fn relabel(&mut self, identity: &Identity, label: &str) {
        if let Some(a) = self.list.iter_mut().find(|a| &a.identity == identity) {
            a.label = label.to_string();
        }
    }

    /// Puts `child` under `parent`, unless it has a parent already or that makes a cycle.
    /// Returns whether it did.
    pub(super) fn set_parent(&mut self, child: &Identity, parent: Identity) -> bool {
        if child == &parent || self.within(&parent, child) {
            return false;
        }
        match self.list.iter_mut().find(|a| &a.identity == child) {
            Some(a) if a.part_of.is_none() => {
                a.part_of = Some(parent);
                true
            }
            _ => false,
        }
    }

    /// The parent of an account.
    pub(super) fn parent(&self, child: &Identity) -> Option<&Identity> {
        self.list
            .iter()
            .find(|a| &a.identity == child)
            .and_then(|a| a.part_of.as_ref())
    }

    /// The last account above `x` that the state gives, `x` itself when it gives none.
    pub(super) fn top(&self, x: &Identity) -> Identity {
        let mut at = x;
        for _ in 0..=self.list.len() {
            match self.parent(at) {
                Some(up) => at = up,
                None => break,
            }
        }
        at.clone()
    }

    /// `x` is `a` or lies below it.
    pub(super) fn within(&self, x: &Identity, a: &Identity) -> bool {
        let mut at = Some(x);
        for _ in 0..=self.list.len() {
            match at {
                Some(i) if i == a => return true,
                Some(i) => at = self.parent(i),
                None => return false,
            }
        }
        false
    }
}

/// What lies outside the sets of the state: the identities outside it, by label, with their
/// name base, in the order found; the accounts; the account of each component; and the sets the
/// external components of S3b and S3c run as.
#[derive(Default)]
pub(super) struct Outside {
    pub drafts: Vec<Draft>,
    pub accounts: Accounts,
    /// `(component, account)`.
    pub placed: Vec<(Identity, Identity)>,
    /// `(external component, the set it runs as)` (docs/grant-scope.md, Outsiders).
    pub joins: Vec<(Identity, Identity)>,
    /// The components with a resource policy (docs/data-policies.md, Decision 5).
    pub shareable: Vec<Identity>,
    /// Whom the own policy of a component lets in (Decision 6).
    pub admits: Vec<(Identity, Vec<Item>)>,
    /// The keys the data of a component is under, and whether its reader needs the key (Decision
    /// 7).
    pub encrypted: Vec<(Identity, Vec<(Identity, KeyNeed)>)>,
    /// The sets whoever reads a component holds, and whether the state proves each (Decision 9).
    pub unlocks: Vec<(Identity, Vec<(Identity, bool)>)>,
    /// The logins and the sets that whoever is in a component has by what it is given (docs/compute-roles.md,
    /// Decision 6), and whether the state proves each.
    pub given: Vec<(Address, Vec<(Identity, bool)>)>,
    /// The sets of the secrets injected into a component, with those secrets and whether the state proves each.
    pub injected: Vec<(Identity, Vec<(Address, bool)>)>,
    /// The guardrails, in the order found.
    pub guards: Vec<GuardDraft>,
    /// Those nobody has seen.
    pub unread: Vec<Unread>,
    /// Resources of a read type that the import still does not model (an Organizations policy
    /// of a type other than an SCP or an RCP), listed as not modeled.
    pub unmodeled: Vec<Address>,
}

/// The labels of the sets every attacker holds (docs/grant-scope.md, Outsiders).
pub(super) const ANYONE: [&str; 3] = ["*", "allUsers", "allAuthenticatedUsers"];

impl Outside {
    /// The key of [`Self::derived_home`].
    pub(super) const DERIVED: &'static str = "derived";

    /// The account the derived sets live in, which is no account of a provider.
    pub(super) fn derived_home(&mut self) -> Identity {
        self.accounts.get(
            Self::DERIVED,
            || "Derived".to_string(),
            "what a secret, a restored copy or a grant gives",
        )
    }

    /// Writes what `by` may deny: beside what the same guardrails may deny already.
    pub(super) fn doubt(&mut self, by: Unread) {
        if by.deny.is_empty() || by.bounds.is_empty() {
            return;
        }
        match self.unread.iter_mut().find(|u| u.label == by.label) {
            Some(u) => {
                u.deny.extend(by.deny);
                u.bounds.extend(by.bounds);
                u.unseen.join(by.unseen);
            }
            None => self.unread.push(by),
        }
    }

    /// The identity labelled `label`, made with no statement and `trusts: []` the first time.
    /// The anonymous caller's set is marked `anyone`.
    pub(super) fn get(&mut self, label: &str, base: impl FnOnce() -> String) -> &mut Draft {
        let at = match self.drafts.iter().position(|d| d.label == label) {
            Some(at) => at,
            None => {
                let mut d = Draft::new(
                    Identity::Credential(label.to_string()),
                    base(),
                    label.to_string(),
                    Some(Vec::new()),
                );
                d.anyone = ANYONE.contains(&label);
                self.drafts.push(d);
                self.drafts.len() - 1
            }
        };
        &mut self.drafts[at]
    }
}

/// When a guardrail's `bounds` holds an `anyone` set and not everyone, each set it leaves out
/// gets that set's allow as its own request (docs/guardrail-import.md, Decision 7): `drafts` are
/// the sets of the state, `outside` the identities outside it.
pub(super) fn give_anyone(bounds: &[Grantee], drafts: &mut [Draft], outside: &mut [Draft]) {
    if bounds.iter().any(|b| matches!(b, Grantee::Pattern(_))) {
        return;
    }
    let bound = |i: &Identity| bounds.iter().any(|b| b == &Grantee::Decl(i.clone()));
    let given: Vec<Item> = outside
        .iter()
        .filter(|d| d.anyone && bound(&d.identity))
        .flat_map(|d| d.allow.clone())
        .collect();
    if given.is_empty() {
        return;
    }
    let left_out = drafts
        .iter_mut()
        .chain(outside.iter_mut().filter(|d| !d.anyone))
        .filter(|d| !bound(&d.identity));
    for d in left_out {
        d.allow.extend(given.iter().cloned());
    }
}

/// `Identity` and the words of a name: `token.actions.githubusercontent` is
/// `IdentityTokenActionsGithubusercontent`.
pub(super) fn identity_base(words: &str) -> String {
    format!("Identity{}", camel(words))
}

/// The secrets injected into a component are in it already, so nothing that stands between a caller and a
/// secret stands between the set of the component and its secrets (docs/compute-roles.md, Decision 6): the
/// policy of a secret and that of its key admit the set, the set reads the key, and no guardrail on everyone
/// binds it. Its account is none of a provider, so no organization policy does.
fn inject(outside: &mut Outside, drafts: &[Draft]) {
    let injected = std::mem::take(&mut outside.injected);
    if injected.is_empty() {
        return;
    }
    let mut all: BTreeSet<Identity> = BTreeSet::new();
    let sets: BTreeSet<Identity> = injected.iter().map(|(set, _)| set.clone()).collect();
    for (set, secrets) in injected {
        let mut reads: BTreeMap<Identity, Proof> = BTreeMap::new();
        for (secret, proven) in secrets {
            let secret = Identity::Resource(secret);
            for (_, keys) in outside.encrypted.iter().filter(|(c, _)| *c == secret) {
                let needed = keys.iter().filter(|(_, need)| *need == KeyNeed::Caller);
                // No key is in an environment.
                reads.extend(needed.map(|(k, _)| (k.clone(), Proof::Assumed)));
            }
            reads.insert(secret, Proof::when(proven));
        }
        for (_, admits) in outside
            .admits
            .iter_mut()
            .filter(|(c, _)| reads.contains_key(c))
        {
            admits.push(Item::on(Deed::Read, set.clone(), Proof::Proven));
        }
        all.extend(reads.keys().cloned());
        if let Some(d) = outside.drafts.iter_mut().find(|d| d.identity == set) {
            let reads = reads.into_iter();
            d.allow = reads.map(|(on, p)| Item::on(Deed::Read, on, p)).collect();
        }
    }
    let everyone = Grantee::Pattern("*".to_string());
    let covers = |i: &Item| {
        let on = match &i.target {
            Grantee::Decl(on) => all.contains(on),
            Grantee::Pattern(_) => true,
        };
        i.deed == Deed::Read && on
    };
    let binds = |g: &GuardDraft| {
        g.bounds.contains(&everyone) && (g.allow.is_some() || g.deny.iter().any(covers))
    };
    if !outside.guards.iter().any(binds) {
        return;
    }
    // Everyone but them: each other set, and with the anonymous caller whoever is none.
    outside.get("*", || "IdentityAnyone".to_string());
    let others: Vec<Grantee> = drafts
        .iter()
        .chain(&outside.drafts)
        .filter(|d| !sets.contains(&d.identity))
        .map(|d| Grantee::Decl(d.identity.clone()))
        .collect();
    for g in outside.guards.iter_mut().filter(|g| binds(g)) {
        g.bounds.retain(|b| *b != everyone);
        g.bounds.extend(others.iter().cloned());
    }
}

/// The widest world: each right is there, and no deny that only may hold.
fn forget(drafts: &mut [Draft], outside: &mut Outside) {
    let rights = |items: &mut Vec<Item>| items.iter_mut().for_each(|i| i.proof = Proof::Proven);
    let denies = |items: &mut Vec<Item>| items.retain(|i| i.proof.is_proven());
    for d in drafts.iter_mut().chain(&mut outside.drafts) {
        rights(&mut d.allow);
        denies(&mut d.deny);
        for doc in &mut d.docs {
            rights(&mut doc.allow);
            denies(&mut doc.deny);
        }
        let trusts = d.trusts.iter_mut().flatten();
        trusts.for_each(|(_, proof)| *proof = Proof::Proven);
    }
    for g in &mut outside.guards {
        denies(&mut g.deny);
        g.allow.iter_mut().for_each(rights);
    }
    outside.admits.iter_mut().for_each(|(_, i)| rights(i));
    for (_, need) in outside.encrypted.iter_mut().flat_map(|(_, keys)| keys) {
        if *need == KeyNeed::Maybe {
            *need = KeyNeed::No;
        }
    }
    outside.unread.clear();
}

/// Declares the accounts, the permission sets and their documents, and the `runsAs` and
/// `account` of the components. A provider with no IAM in the state still gets its accounts and
/// the `account` of its components, read from the same attributes (an ARN, a `project`); a
/// component whose account the state does not give has none. Nothing for a state that names no
/// account.
pub(super) fn run(p: &mut Pass<'_>) {
    let ids: &Ids<'_> = p.ids;
    // A policy of a component says who reaches it, with or without a role in the state.
    let aws = iam_aws::has_iam(ids) || iam_aws::resource::has_policied(ids);
    let gcp = iam_gcp::has_iam(ids);
    let mut notes = Notes::default();
    let mut outside = Outside::default();
    let mut drafts = Vec::new();
    let mut runs: Vec<(Address, Vec<(Identity, Hold)>)> = Vec::new();
    let mut reading = iam_aws::Reading::new(p, &mut notes, &mut outside);
    if aws {
        drafts.extend(reading.sets());
        runs.extend(reading.runs_as());
    } else {
        reading.place_only();
    }
    if gcp && !aws {
        let unlocks = p.unlocks().clone();
        logins::write(p, unlocks, &mut notes, &mut outside, &mut drafts);
    }
    let mut reading = iam_gcp::Reading::new(p, &mut notes, &mut outside);
    if gcp {
        drafts.extend(reading.sets());
        runs.extend(reading.runs_as());
        reading.join_principals();
    } else {
        reading.place_only();
    }
    let given = std::mem::take(&mut outside.given);
    for (address, sets) in given {
        let sets = sets.into_iter().map(|(set, sure)| (set, Hold::when(sure)));
        let sets: Vec<(Identity, Hold)> = sets.collect();
        match runs.iter_mut().find(|(a, _)| *a == address) {
            Some((_, own)) => own.extend(sets),
            None => runs.push((address, sets)),
        }
    }
    inject(&mut outside, &drafts);
    for address in &outside.unmodeled {
        if let Some(r) = ids.resources().iter().find(|r| &r.address == address) {
            p.not_modeled(r);
        }
    }
    p.compute.note(&mut notes);
    p.compute_gcp.note(&mut notes);
    let granted = aws || gcp || !outside.accounts.list.is_empty();
    let code: Vec<(Address, Vec<(Identity, bool)>)> = p
        .code()
        .iter()
        .map(|(of, code)| {
            // With no grant in the state, what it lacks concerns nobody, as for what compute is given.
            if granted || !code.from.is_empty() {
                code.notes.iter().for_each(|n| notes.beside(of, n));
            }
            let from = code.from.iter();
            let from = from.map(|(a, sure)| (Identity::Resource(a.clone()), *sure));
            (of.clone(), from.collect())
        })
        .collect();
    compute::note_roles(ids, p.compute, p.compute_gcp, &mut notes);
    // A set of a hand-written file may write a bucket of a state that has no role.
    let write_code = |p: &mut Pass<'_>, name_of: &dyn Fn(&Identity) -> String| {
        for (component, mut sources) in code {
            sources.sort_by_key(|(s, _)| name_of(s));
            if !sources.is_empty() {
                p.add_field(&Identity::Resource(component), Field::CodeFrom(sources));
            }
        }
    };
    if !granted {
        let resources = p.names_of_resources();
        write_code(p, &|i| resource_name(&resources, i));
        p.set_notes(notes.sorted(ids));
        return;
    }
    if ids.unmarked {
        forget(&mut drafts, &mut outside);
    }
    let Outside {
        drafts: identities,
        accounts,
        placed,
        joins,
        shareable,
        admits,
        encrypted,
        unlocks,
        guards,
        unread,
        ..
    } = outside;
    // Names: the accounts by name base, the sets of the state in their order, then the
    // identities in the order of their names.
    let mut names: BTreeMap<Identity, String> = BTreeMap::new();
    let mut account_list = accounts.list.iter().collect::<Vec<_>>();
    account_list.sort_by(|a, b| (&a.base, &a.label).cmp(&(&b.base, &b.label)));
    let mut account_decls = Vec::new();
    for a in account_list {
        let name = p.claim(a.base.clone(), &a.label);
        names.insert(a.identity.clone(), name.as_str().to_string());
        account_decls.push((name, a));
    }
    let mut claimed: Vec<(DeclName, Draft)> = Vec::new();
    for d in drafts {
        let name = p.claim_set(&d.identity, d.base.clone(), &d.label);
        names.insert(d.identity.clone(), name.as_str().to_string());
        claimed.push((name, d));
    }
    let mut identities = identities;
    identities.sort_by(|a, b| (&a.base, &a.label).cmp(&(&b.base, &b.label)));
    let mut named_identities = Vec::new();
    for d in identities {
        let name = p.claim_set(&d.identity, d.base.clone(), &d.label);
        names.insert(d.identity.clone(), name.as_str().to_string());
        named_identities.push((name, d));
    }
    named_identities.sort_by(|a, b| a.0.cmp(&b.0));
    claimed.extend(named_identities);
    let mut doc_names: Vec<Vec<DeclName>> = Vec::new();
    for (_, d) in &claimed {
        let mut list = Vec::new();
        for doc in &d.docs {
            let name = p.claim(doc.base.clone(), &doc.label);
            names.insert(doc.identity.clone(), name.as_str().to_string());
            list.push(name);
        }
        doc_names.push(list);
    }
    let mut guard_names: Vec<DeclName> = Vec::new();
    for g in &guards {
        let name = p.claim(g.base.clone(), &g.label);
        names.insert(g.identity.clone(), name.as_str().to_string());
        guard_names.push(name);
    }
    let resources = p.names_of_resources();
    let name_of = |identity: &Identity| -> String {
        if let Some(n) = names.get(identity) {
            return n.clone();
        }
        resource_name(&resources, identity)
    };
    // Where each declaration a statement may name lives, and the sets no pattern matches
    // (docs/grant-scope.md, Scope).
    let mut lives: BTreeMap<Identity, Option<Identity>> = BTreeMap::new();
    let mut unmatched: BTreeSet<Identity> = BTreeSet::new();
    for (c, a) in &placed {
        lives.insert(c.clone(), Some(a.clone()));
    }
    for (_, d) in &claimed {
        lives.insert(d.identity.clone(), d.account.clone());
        for doc in &d.docs {
            lives.insert(doc.identity.clone(), d.account.clone());
        }
        if d.anyone || !d.created_by.is_empty() {
            unmatched.insert(d.identity.clone());
        }
    }
    for (name, a) in account_decls {
        let mut fields = Vec::new();
        if let Some(parent) = &a.part_of {
            fields.push(Field::Within(parent.clone()));
        }
        p.push_iam(
            name,
            Ty::Account,
            a.identity.clone(),
            a.label.clone(),
            fields,
        );
    }
    for ((name, d), docs) in claimed.into_iter().zip(doc_names) {
        let holder = d.account.clone();
        // A pattern `"*"` of this set matches `target`.
        let covered = |target: &Identity| -> bool {
            if unmatched.contains(target) {
                return false;
            }
            match (lives.get(target).cloned().flatten(), &holder) {
                (None, _) | (_, None) => true,
                (Some(x), Some(h)) => accounts.within(&x, h),
            }
        };
        let mut doc_ids = Vec::new();
        for (doc, doc_name) in d.docs.into_iter().zip(docs) {
            let mut fields = vec![
                Field::Allow(statements(doc.allow, true, &name_of, &covered)),
                Field::Deny(statements(doc.deny, false, &name_of, &covered)),
            ];
            if let Some(a) = &holder {
                fields.push(Field::Account(a.clone()));
            }
            doc_ids.push(doc.identity.clone());
            p.push_iam(doc_name, Ty::Policy, doc.identity, doc.label, fields);
        }
        let mut fields = vec![
            Field::Allow(statements(d.allow, true, &name_of, &covered)),
            Field::Deny(statements(d.deny, false, &name_of, &covered)),
        ];
        if !doc_ids.is_empty() {
            fields.push(Field::Policies(doc_ids));
        }
        if let Some(mut trusts) = d.trusts {
            trusts.sort_by_key(|(t, proof)| (name_of(t), *proof));
            trusts.dedup_by(|a, b| a.0 == b.0);
            fields.push(Field::Trusts(trusts));
        }
        if let Some(a) = holder.clone() {
            fields.push(Field::Account(a));
        }
        if d.anyone {
            fields.push(Field::Anyone);
        }
        if !d.created_by.is_empty() {
            let mut by = d.created_by;
            by.sort_by_key(|t| name_of(t));
            by.dedup();
            fields.push(Field::CreatedBy(by));
        }
        p.push_set(name, d.identity, d.label, fields);
    }
    for (g, name) in guards.into_iter().zip(guard_names) {
        // A pattern of the guardrail is scoped by its `account`, as a set's is.
        let covered = |target: &Identity| -> bool {
            if unmatched.contains(target) {
                return false;
            }
            match (lives.get(target).cloned().flatten(), &g.account) {
                (None, _) | (_, None) => true,
                (Some(x), Some(h)) => accounts.within(&x, h),
            }
        };
        let mut fields = vec![Field::Deny(statements(g.deny, false, &name_of, &covered))];
        if let Some(allow) = g.allow {
            fields.push(Field::Allow(statements(allow, true, &name_of, &covered)));
        }
        let mut bounds = g.bounds;
        bounds.sort_by_key(|t| match t {
            Grantee::Pattern(p) => (0, p.clone()),
            Grantee::Decl(i) => (1, name_of(i)),
        });
        bounds.dedup();
        fields.push(Field::Bounds(bounds));
        if !g.over.is_empty() {
            fields.push(Field::Over(g.over));
        }
        if let Some(a) = g.account {
            fields.push(Field::Account(a));
        }
        if !g.managed_from.is_empty() {
            fields.push(Field::ManagedFrom(g.managed_from));
        }
        p.push_iam(name, Ty::Guardrail, g.identity, g.label, fields);
    }
    // An account that the state only names by its email has no declaration, unless something else needs one.
    let is_absent = |t: &Grantee| matches!(t, Grantee::Decl(i @ Identity::Credential(_)) if !names.contains_key(i));
    for mut u in unread {
        u.deny.retain(|i| !is_absent(&i.target));
        u.bounds.retain(|b| !is_absent(b));
        if u.deny.is_empty() || u.bounds.is_empty() {
            continue;
        }
        let name = p.claim(u.base, &u.label);
        let by_name = |t: &Grantee| match t {
            Grantee::Pattern(p) => (0, p.clone()),
            Grantee::Decl(i) => (1, name_of(i)),
        };
        let mut bounds = u.bounds;
        bounds.sort_by_key(by_name);
        bounds.dedup();
        let mut fields = vec![
            Field::Deny(statements(u.deny, false, &name_of, &|_| true)),
            Field::Bounds(bounds),
        ];
        if !u.over.is_empty() {
            fields.push(Field::Over(u.over));
        }
        if let Unseen::In(accounts) = u.unseen {
            fields.push(Field::UnseenIn(accounts));
        }
        let identity = Identity::Guardrail {
            key: format!("{UNREAD}{}", u.label),
            label: u.label.clone(),
            terraform: None,
        };
        p.push_iam(name, Ty::Guardrail, identity, u.label, fields);
    }
    for (address, mut sets) in runs {
        sets.sort_by_key(|(s, hold)| (name_of(s), *hold));
        sets.dedup_by(|a, b| a.0 == b.0);
        p.add_runs_as(&address, sets);
    }
    for (external, set) in joins {
        p.add_field(&external, Field::RunsAs(vec![(set, Hold::Proven)]));
    }
    for (component, account) in placed {
        p.add_field(&component, Field::Account(account));
    }
    for component in shareable {
        p.add_field(&component, Field::Shareable);
    }
    for (component, entries) in admits {
        // The entries that have no condition stand for the same ones that have, where the state proves them
        // as well.
        let free = entries.iter().filter(|i| i.conditions.is_empty());
        let free = strongest(free.cloned().collect());
        let entries = entries
            .into_iter()
            .filter(|i| {
                let same = (i.deed, Vec::new(), i.target.clone());
                i.conditions.is_empty() || free.get(&same).is_none_or(|p| *p > i.proof)
            })
            .collect();
        let entries = statements(entries, false, &name_of, &|_| false);
        p.add_field(&component, Field::Admits(entries));
    }
    for (component, mut keys) in encrypted {
        keys.sort_by_key(|(k, _)| name_of(k));
        p.add_field(&component, Field::EncryptedWith(keys));
    }
    for (component, mut sets) in unlocks {
        sets.sort_by_key(|(s, _)| name_of(s));
        p.add_field(&component, Field::Unlocks(sets));
    }
    write_code(p, &name_of);
    p.set_notes(notes.sorted(ids));
}

/// The name of the declaration of a resource.
fn resource_name(of: &HashMap<Address, DeclName>, identity: &Identity) -> String {
    match identity {
        Identity::Resource(a) => of.get(a).map_or_else(|| a.to_string(), |n| n.0.clone()),
        other => format!("{other:?}"),
    }
}

/// The items of a list, each once: an item the state proves stands for the same one it only assumes,
/// and a deny it proves for the same one that may hold.
fn strongest(items: Vec<Item>) -> BTreeMap<(Deed, Vec<Condition>, Grantee), Proof> {
    let mut out: BTreeMap<_, Proof> = BTreeMap::new();
    for i in items {
        let proof = out
            .entry((i.deed, i.conditions, i.target))
            .or_insert(i.proof);
        *proof = proof.or(i.proof);
    }
    out
}

/// The statements of a list, merged: a deed and conditions with several targets is one
/// statement, its targets in name order. In an `allow`, `d("*")` with no condition stands for
/// every other target of `d` that the pattern matches (`covered`: in the set's scope, not an
/// `anyone` or created set), and the seven of them for `any("*")`; a name the pattern does not
/// match stays. What is only assumed stands for nothing the state proves, so a proven `read(Db)` is
/// written beside an assumed `read("*")`. A marked deny goes where another covers it, but not where only
/// a marked `any("*")` does: that one stands for policies the state does not show, and an `override`
/// that says there are none must not say it of a Deny that the state shows.
fn statements(
    items: Vec<Item>,
    allow: bool,
    name_of: &dyn Fn(&Identity) -> String,
    covered: &dyn Fn(&Identity) -> bool,
) -> Vec<Statement> {
    let star = Grantee::Pattern("*".to_string());
    let matched = |g: &Grantee| match g {
        Grantee::Decl(i) => covered(i),
        Grantee::Pattern(_) => true,
    };
    let mut items = strongest(items);
    let every: BTreeSet<Vec<Condition>> = items.keys().map(|(_, c, _)| c.clone()).collect();
    // A pattern covers the names it matches of its deed under the same conditions, and an
    // unconditional one under any.
    let covers = |by: &BTreeMap<(Deed, Vec<Condition>, Grantee), Proof>,
                  deed: Deed,
                  conditions: &Vec<Condition>,
                  proof: Proof| {
        [Vec::new(), conditions.clone()].into_iter().any(|c| {
            by.get(&(deed, c, star.clone()))
                .is_some_and(|p| *p <= proof)
        })
    };
    if allow {
        let all = items.clone();
        items.retain(|(deed, conditions, target), proof| {
            *target == star || !matched(target) || !covers(&all, *deed, conditions, *proof)
        });
        let all = items.clone();
        items.retain(|(deed, conditions, target), proof| {
            *target != star || conditions.is_empty() || !covers(&all, *deed, &Vec::new(), *proof)
        });
        for conditions in every {
            let seven = Deed::SEVEN.map(|d| items.get(&(d, conditions.clone(), star.clone())));
            if seven.iter().any(|p| p.is_none()) {
                continue;
            }
            let folded = seven
                .into_iter()
                .flatten()
                .fold(Proof::Proven, |a, b| a.and(*b));
            let whole = items.get(&(Deed::Any, conditions.clone(), star.clone()));
            let any = whole.map_or(folded, |p| p.or(folded));
            items.retain(|(_, c, target), proof| {
                any > *proof || !((*c == conditions || conditions.is_empty()) && matched(target))
            });
            items.insert((Deed::Any, conditions, star.clone()), any);
        }
    } else {
        let all = items.clone();
        items.retain(|(deed, conditions, target), proof| {
            let over = |((d, c, on), p): (&(Deed, Vec<Condition>, Grantee), &Proof)| {
                (d == deed || (*d == Deed::Any && p.is_proven()))
                    && (c.is_empty() || c == conditions)
                    && (on == target || (*on == star && matched(target)))
                    && (d, c, on) != (deed, conditions, target)
            };
            proof.is_proven() || !all.iter().any(over)
        });
    }
    let mut merged: BTreeMap<(Deed, Vec<Condition>, Proof), Vec<Grantee>> = BTreeMap::new();
    for ((deed, conditions, target), proof) in items {
        merged
            .entry((deed, conditions, proof))
            .or_default()
            .push(target);
    }
    merged
        .into_iter()
        .map(|((deed, conditions, proof), mut targets)| {
            targets.sort_by_key(|t| match t {
                Grantee::Pattern(p) => (0, p.clone()),
                Grantee::Decl(i) => (1, name_of(i)),
            });
            Statement {
                deed,
                targets,
                conditions,
                proof,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEEDS: [Deed; 8] = [
        Deed::Read,
        Deed::Write,
        Deed::Delete,
        Deed::Assume,
        Deed::Pass,
        Deed::Grant,
        Deed::Revoke,
        Deed::Any,
    ];

    fn named(name: &str) -> Grantee {
        Grantee::Decl(Identity::Credential(name.to_string()))
    }

    /// Whether a right on `deed` of `on`, under `context`, is among `all` with a proof that `counts`. A pattern
    /// covers `near` and not `far`.
    fn holds<'a>(
        all: impl IntoIterator<Item = (Deed, &'a Grantee, &'a [Condition], Proof)>,
        counts: impl Fn(Proof) -> bool,
        (deed, on, context): (Deed, &Grantee, &[Condition]),
    ) -> bool {
        all.into_iter().any(|(d, target, conditions, proof)| {
            counts(proof)
                && (d == deed || d == Deed::Any)
                && (target == on || (matches!(target, Grantee::Pattern(_)) && *on == named("near")))
                && conditions.iter().all(|c| context.contains(c))
        })
    }

    /// Whatever the order and the overlap of the items, the statements say of each deed whether it is there and
    /// whether that is proven just as the items do.
    #[test]
    fn merging_keeps_what_is_there_and_what_is_proven() {
        let desk = Condition {
            negated: false,
            networks: vec![Identity::Credential("desk".to_string())],
        };
        let targets = [
            Grantee::Pattern("*".to_string()),
            named("near"),
            named("far"),
        ];
        let mut seed: u64 = 7;
        let mut draw = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let mut folded = 0;
        for round in 0..20_000 {
            let item = |deed: Deed, draw: &mut dyn FnMut(usize) -> usize| Item {
                deed,
                target: targets[draw(3)].clone(),
                conditions: [vec![], vec![desk.clone()]][draw(4) / 3].clone(),
                proof: Proof::when(draw(2) == 0),
            };
            let mut items: Vec<Item> = Vec::new();
            for _ in 0..draw(7) {
                let deed = DEEDS[draw(8)];
                items.push(item(deed, &mut draw));
            }
            if round % 3 == 0 {
                // Every deed on the pattern, some of them assumed.
                let odds = [1, 2, 9][draw(3)];
                items.extend(Deed::SEVEN.map(|deed| Item {
                    deed,
                    target: targets[0].clone(),
                    conditions: Vec::new(),
                    proof: Proof::when(draw(odds) != 1),
                }));
            }
            let name = |i: &Identity| format!("{i:?}");
            let near = |i: &Identity| named("near") == Grantee::Decl(i.clone());
            for allow in [true, false] {
                let made = statements(items.clone(), allow, &name, &near);
                folded += made.iter().filter(|s| allow && s.deed == Deed::Any).count();
                let of_items = || {
                    let all = items.iter();
                    all.map(|i| (i.deed, &i.target, i.conditions.as_slice(), i.proof))
                };
                let written = || {
                    made.iter().flat_map(|s| {
                        let on = s.targets.iter();
                        on.map(|t| (s.deed, t, s.conditions.as_slice(), s.proof))
                    })
                };
                for deed in Deed::SEVEN {
                    for on in &targets[1..] {
                        for context in [&[][..], std::slice::from_ref(&desk)] {
                            let at = (deed, on, context);
                            for counts in [Proof::is_proven, |_| true] {
                                assert_eq!(
                                    holds(of_items(), counts, at),
                                    holds(written(), counts, at),
                                    "{at:?} of {items:#?}\nas {made:#?}"
                                );
                            }
                        }
                    }
                }
                // A marked `any("*")` stands for what no state shows: beside it, a deny that the state shows and
                // the import does not read stays, so an `override` that leaves the first out keeps the second.
                let unread = |i: &&Item| !allow && i.deed != Deed::Any && !i.proof.is_proven();
                for i in items.iter().filter(unread) {
                    let but = written().filter(|w| w.0 != Deed::Any || w.3.is_proven());
                    let on = if i.target == targets[2] { 2 } else { 1 };
                    let at = (i.deed, &targets[on], i.conditions.as_slice());
                    assert!(holds(but, |_| true, at), "{i:?} is gone: {made:#?}");
                }
            }
        }
        assert!(folded > 100, "any(\"*\") was made {folded} times");
    }
}
