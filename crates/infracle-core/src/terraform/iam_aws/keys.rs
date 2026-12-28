//! Whom a KMS key's own policy lets in, as the `admits` of its component (docs/data-policies.md,
//! Decision 6), and the keys the data of each AWS component is under, as `encryptedWith`
//! (Decision 7).
//!
//! `admits` takes reach away, so everything here errs one way: whoever the state does not prove to
//! be left out is let in, with a note. A policy the import cannot read whole leaves the field out.

use super::super::channels::{admits, for_services, Admits};
use super::super::iam_actions::{Target, ROWS};
use super::super::stores;
use super::resource::{principals_of, Named};
use super::*;
use serde_json::Value;

/// Whom one statement of a key policy lets in.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Whom {
    /// A role or a user of the state.
    Set(Address),
    /// An account: its sets whose own policies allow it.
    Account(String),
    /// Every identity in every account.
    Everyone,
}

/// What an entry lets them do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    /// A deed on the key itself, which its `admits` holds.
    Deed(Deed),
    /// An action that gives a grantee of the key ([`Derived`](super::resource::Derived)).
    Grantee(&'static str),
}

/// A statement of a key policy, and what it says to whom.
pub(super) struct Entry {
    whom: Whom,
    what: What,
    conditions: Vec<Condition>,
    /// Whether the policy surely lets each of them.
    proof: Proof,
}

/// The statements of a key policy, or `None` when some part of it is of no form this import knows:
/// a statement or a principal it dropped could be the one that lets someone in.
pub(super) fn key_statements(text: &str) -> Option<Vec<Statement>> {
    let doc: Value = serde_json::from_str(text).ok()?;
    let raw: Vec<&Value> = match doc.get("Statement")? {
        Value::Array(list) => list.iter().collect(),
        one => vec![one],
    };
    let strings = |v: &Value| match v {
        Value::String(_) => true,
        Value::Array(list) => !list.is_empty() && list.iter().all(Value::is_string),
        _ => false,
    };
    let whole = |st: &Value| {
        let principal = match (st.get("Principal"), st.get("NotPrincipal")) {
            (Some(Value::String(s)), None) => s == "*",
            (Some(Value::Object(o)), None) => {
                !o.is_empty()
                    && o.iter().all(|(k, v)| {
                        matches!(k.as_str(), "AWS" | "Service" | "Federated") && strings(v)
                    })
            }
            (None, Some(_)) => true,
            _ => false,
        };
        principal
            && ["Action", "NotAction", "Resource", "NotResource"]
                .iter()
                .all(|k| st.get(k).is_none_or(strings))
    };
    // "A key policy document must have at least one statement."
    if raw.is_empty() || !raw.iter().all(|st| whole(st)) {
        return None;
    }
    let read = iam::statements(text).ok()?;
    if read.len() != raw.len() {
        return None;
    }
    // "A key policy statement without an Action element has no effect", nor one without a Resource:
    // a Deny of that kind denies nothing. An Allow is kept, which errs toward reachable.
    Some(
        read.into_iter()
            .zip(raw)
            .filter(|(st, raw)| {
                let has = |a: &str, b: &str| raw.get(a).is_some() || raw.get(b).is_some();
                st.effect == Effect::Allow
                    || (has("Action", "NotAction") && has("Resource", "NotResource"))
            })
            .map(|(st, _)| st)
            .collect(),
    )
}

impl<'a> Reading<'_, 'a> {
    /// Whom the statement lets use the key at `key`. Whoever it names in a form the import does not
    /// know is read as the account that holds them, whose sets' own policies then count.
    fn whom(&mut self, st: &Statement, owner: &str, key: &'a Address) -> Vec<(Whom, Proof)> {
        let home = Self::arn_account(self.declared_at(key).arn).unwrap_or_default();
        let mut out = Vec::new();
        let mut unsure: Vec<(String, String)> = Vec::new();
        for p in principals_of(st) {
            match self.named(&p) {
                Named::Anyone if for_services(st) => {}
                Named::Anyone => {
                    out.push((Whom::Everyone, Proof::when(!st.not_principal)));
                }
                Named::Account(account) => out.push((Whom::Account(account), Proof::Proven)),
                Named::Principal { of, session } => {
                    let sure = Proof::when(!session);
                    out.push((Whom::Set(of.address.clone()), sure));
                }
                Named::Outside { account, whole } => {
                    out.push((Whom::Account(account), Proof::when(whole)));
                }
                Named::Service(_) => {}
                Named::Unknown(p) => {
                    let by_id = self
                        .principals
                        .iter()
                        .find(|r| r.attrs.text("unique_id") == Some(p.as_str()));
                    if let Some(r) = by_id {
                        out.push((Whom::Set(r.address.clone()), Proof::Proven));
                        continue;
                    }
                    let named = account_of(&p);
                    let known = named.len() == 12 && named.chars().all(|c| c.is_ascii_digit());
                    let account = if known { named } else { home }.to_string();
                    // `GetFederationToken` makes this principal from any user of the account.
                    if p.contains(":federated-user/") {
                        out.extend(
                            self.principals
                                .iter()
                                .filter(|r| r.tf_type == "aws_iam_user")
                                .filter(|r| r.arn().and_then(Self::arn_account) == Some(&account))
                                .map(|r| (Whom::Set(r.address.clone()), Proof::Assumed)),
                        );
                    }
                    unsure.push((p, account));
                }
            }
        }
        if let Principal::Object { federated, .. } = &st.principal {
            unsure.extend(federated.iter().map(|f| (f.clone(), home.to_string())));
        }
        for (p, account) in unsure {
            let proof = self.notes.gives(
                owner,
                format!(
                    "the key policy names {p}, which is not in the state; it is read as naming \
                     account {account}, whose sets then reach {key} through their own policies"
                ),
            );
            out.push((Whom::Account(account), proof));
        }
        out
    }

    /// Reads whom each key lets in, before any statement of a set: a set's own `kms:CreateGrant`
    /// counts only where the key's policy lets it ([`Reading::creates_grants`]).
    pub(super) fn find_admissions(&mut self) {
        let keys: Vec<&'a Address> = self
            .declared
            .iter()
            .filter(|d| d.target == Target::Key)
            .map(|d| d.address)
            .collect();
        for key in keys {
            if self.resource(key).attrs.flag("multi_region") == Some(true) {
                self.unknown_policy.insert(key);
                let dropped = self.notes.denies(
                    key,
                    "it is a multi-Region key, and each replica has a key policy of its own; who \
                     they let in is not proved, so every set whose own policies allow the key is \
                     read as reaching it",
                );
                self.doubt_policy(dropped, key, false);
                continue;
            }
            if self.unknown_policy.contains(key) {
                let dropped = self.notes.denies(
                    key,
                    "its key policy is not in the state in a form this import reads, so every set \
                     whose own policies allow the key is read as reaching it, whether or not the \
                     key policy lets the account's policies count",
                );
                dropped.is_read_in("read_policies");
                continue;
            }
            let mut entries = Vec::new();
            for (owner, st) in self.policy_statements(key) {
                if st.effect != Effect::Allow {
                    continue;
                }
                let conditions = self.conditions(&st).0;
                let arn = self.declared_at(key).arn;
                let what: Vec<(What, Proof)> = self
                    .given(&st, &owner, key)
                    .iter()
                    .filter(|i| i.deed != Deed::Assume)
                    .map(|i| (What::Deed(i.deed), i.proof))
                    .chain(
                        self.derived
                            .iter()
                            .filter(|d| d.key() == Some(key))
                            .map(|d| d.action())
                            .filter(|a| st.applies(a, arn))
                            .map(|a| (What::Grantee(a), Proof::Assumed)),
                    )
                    .collect();
                if what.is_empty() {
                    continue;
                }
                // The constraints of a grant are not read, and the state may not give what it holds.
                let kept = Proof::when(!self.is_grant(&owner));
                for (whom, sure) in self.whom(&st, &owner, key) {
                    entries.extend(what.iter().map(|&(what, proof)| Entry {
                        whom: whom.clone(),
                        what,
                        proof: proof.and(sure).and(kept),
                        conditions: conditions.clone(),
                    }));
                }
            }
            self.admissions.insert(key, entries);
        }
    }

    /// The conditions under which the policy of `key` lets `who` take `action`, which gives its
    /// grantee, by an entry that names it or its account; no condition, and
    /// always, when the policy is unknown or `who` lives in no known account.
    pub(super) fn creates_grants(
        &self,
        key: &Address,
        action: &'static str,
        who: Who<'a>,
    ) -> Vec<Vec<Condition>> {
        let Some(entries) = self.admissions.get(key) else {
            return vec![Vec::new()];
        };
        // What a guardrail allows an account is no request of one set.
        let (Some(set), Some(account)) = (who.set(), self.account_of(who)) else {
            return vec![Vec::new()];
        };
        let mut out: Vec<Vec<Condition>> = entries
            .iter()
            .filter(|e| e.what == What::Grantee(action))
            .filter(|e| match &e.whom {
                Whom::Set(s) => s == set,
                Whom::Account(a) => a == account,
                Whom::Everyone => true,
            })
            .map(|e| e.conditions.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether a set that is granted `any` in the key's account reaches by `action` what it does not
    /// reach itself, so that its pattern has to reach the grantee: the key's policy leaves the action
    /// to the account's policies, and either not the use of the key, or some store asks its reader
    /// for the key and the grantee may be who holds that store.
    fn grantee_reaches_more(&self, key: &Address, action: &'static str) -> bool {
        let Some(entries) = self.admissions.get(key) else {
            return self.seals(key);
        };
        let home = Self::arn_account(self.declared_at(key).arn);
        let lets = |what: What, free: bool| {
            entries.iter().any(|e| {
                e.what == what
                    && match &e.whom {
                        Whom::Account(a) => Some(a.as_str()) == home,
                        Whom::Everyone => true,
                        Whom::Set(_) => false,
                    }
                    && !(free && !e.conditions.is_empty())
            })
        };
        lets(What::Grantee(action), false)
            && (self.seals(key) || !lets(What::Deed(Deed::Read), true))
    }

    /// The sets some other set may be granted, a role or a user of the state or one that is created,
    /// that the grantee which `action` gives has to trust: one of the key's account where the grantee
    /// [reaches more](Self::grantee_reaches_more) than it does, and one of another account the key's
    /// policy lets take the action. KMS lets no other account write a key policy.
    fn granted_callers(
        &self,
        key: &Address,
        action: &'static str,
        granted: &[(Identity, Option<String>)],
    ) -> Vec<Identity> {
        let home = Self::arn_account(self.declared_at(key).arn);
        let more = self.grantee_reaches_more(key, action);
        let lets = |set: &Identity, account: &str| {
            let Some(entries) = self.admissions.get(key) else {
                return true;
            };
            entries.iter().any(|e| {
                e.what == What::Grantee(action)
                    && match &e.whom {
                        Whom::Set(s) => *set == Identity::Resource(s.clone()),
                        Whom::Account(a) => a == account,
                        Whom::Everyone => true,
                    }
            })
        };
        granted
            .iter()
            .filter(|(set, account)| match account.as_deref() {
                None => more,
                account if account == home => more,
                Some(account) => action == "kms:CreateGrant" && lets(set, account),
            })
            .map(|(set, _)| set.clone())
            .collect()
    }

    /// Gives each set some other set may be granted what the granted `any("*")` does not reach, since
    /// it stays in the set's account: what the policy of a component of another account gives the set
    /// or its account. Such a set can write itself the policy that a request to another account asks
    /// for.
    ///
    /// A key, and a store whose reader needs one, are given it whatever their policy says. A key's
    /// `admits` still asks for the entry. Such a store's policy may be rewritten to name the set, and
    /// the principal outside that stands for it elsewhere does not hold the key.
    pub(super) fn give_granted(&mut self, drafts: &mut [Draft], grantable: &BTreeSet<Address>) {
        // Whoever is granted `any` in an account grants every other set of it in turn.
        let accounts: BTreeSet<&str> = grantable
            .iter()
            .filter_map(|a| self.account_of_set(a))
            .collect();
        let mut granted: Vec<(Identity, Option<String>)> = self
            .principals
            .iter()
            .filter(|r| {
                grantable.contains(&r.address)
                    || self
                        .account_of_set(&r.address)
                        .is_some_and(|a| accounts.contains(a))
            })
            .map(|r| {
                let account = self.account_of_set(&r.address).map(str::to_string);
                (Identity::Resource(r.address.clone()), account)
            })
            .collect();
        granted.extend(
            self.created
                .iter()
                .map(|c| (c.identity.clone(), Some(c.account.clone()))),
        );
        self.copies_of_granted(&granted);
        for i in 0..self.derived.len() {
            if let Some(key) = self.derived[i].key() {
                let callers = self.granted_callers(key, self.derived[i].action(), &granted);
                self.derived[i].trusted(callers);
            }
        }
        let found: Vec<(&'a Address, Target)> = self
            .declared
            .iter()
            .filter(|d| d.target.has_policy() || d.target == Target::Function)
            .map(|d| (d.address, d.target))
            .collect();
        for (set, account) in &granted {
            let (Some(account), Some(d)) =
                (account, drafts.iter_mut().find(|d| d.identity == *set))
            else {
                continue;
            };
            for &(address, target) in &found {
                let here = Self::arn_account(self.declared_at(address).arn);
                if here.is_none_or(|h| h == account) {
                    continue;
                }
                // Nobody has given it the policy.
                let on = |deed: Deed| {
                    let target = Identity::Resource(address.clone());
                    Item::on(deed, target, Proof::Assumed)
                };
                let mut items = Vec::new();
                if target == Target::Key || self.sealed.contains_key(address) {
                    items.push(on(Deed::Read));
                }
                if target != Target::Key && self.unknown_policy.contains(address) {
                    let deeds = [Deed::Read, Deed::Write, Deed::Delete, Deed::Grant];
                    let some = |d: &Deed| ROWS.iter().any(|r| r.target == target && r.deed == *d);
                    items.extend(deeds.into_iter().filter(some).map(on));
                } else if target != Target::Key {
                    for (owner, st) in self.policy_statements(address) {
                        if st.effect == Effect::Allow && self.names_granted(&st, set, account) {
                            let given = self.given(&st, &owner, address);
                            items.extend(given.into_iter().map(|i| i.but(Proof::Assumed)));
                        }
                    }
                }
                let is = |a: &Item, b: &Item| {
                    (a.deed, &a.target, &a.conditions) == (b.deed, &b.target, &b.conditions)
                };
                items.retain(|i| !d.allow.iter().any(|x| is(x, i)));
                if items.is_empty() {
                    continue;
                }
                d.allow.extend(items);
                // Each is marked above.
                self.notes.gave(
                    address,
                    format!(
                        "{} may be given a policy that allows it to use this, which is of another \
                         account, so it is read as having one",
                        d.label
                    ),
                );
            }
        }
    }

    /// Whether an `Allow` of a policy of another account names the set `set` of `account`, or the
    /// account. What it gives everyone, the anonymous caller has.
    fn names_granted(&self, st: &Statement, set: &Identity, account: &str) -> bool {
        // One that is created has no ARN yet.
        let made = format!("arn:aws:iam::{account}:role/");
        let Identity::Resource(address) = set else {
            return admits(st, &made) == Some(Admits::Named);
        };
        let arn = self.resource(address).arn().unwrap_or(&made);
        admits(st, arn) == Some(Admits::Named)
    }

    /// Writes the `admits` of each key whose policy the import reads, once every set is made: an
    /// entry for each deed the action table gives on a key. An entry for `"*"` names every set of
    /// the key's account, "every identity in every AWS account", and the other accounts, whose sets
    /// also need their own policies.
    pub(super) fn write_admissions(&mut self, drafts: &[Draft]) {
        for (key, entries) in std::mem::take(&mut self.admissions) {
            let home = Self::arn_account(self.declared_at(key).arn)
                .map(|a| Identity::Scope(format!("aws:{a}")));
            let mut out: Vec<Item> = Vec::new();
            // A set with no account is in none, so no account entry lets it in: it is named.
            let homeless: Vec<Identity> = drafts
                .iter()
                .filter(|d| d.account.is_none())
                .map(|d| d.identity.clone())
                .collect();
            for set in &homeless {
                if entries.iter().any(|e| matches!(e.whom, Whom::Account(_))) {
                    if let Identity::Resource(a) = set {
                        // A set in no account of the model has no `can` ([Decision 2]).
                        self.notes.gave(
                            a,
                            format!(
                                "the state does not give its account; an entry of the key policy of \
                                 {key} for an account is read as naming it"
                            ),
                        );
                    }
                }
            }
            for e in entries {
                let What::Deed(deed) = e.what else {
                    continue;
                };
                let mut targets: Vec<Identity> = Vec::new();
                let mut unplaced: Vec<Identity> = Vec::new();
                match &e.whom {
                    Whom::Set(s) => targets.push(Identity::Resource(s.clone())),
                    Whom::Account(a) => {
                        targets.push(self.account(a));
                        unplaced.extend(homeless.iter().cloned());
                    }
                    Whom::Everyone => {
                        targets.extend(
                            drafts
                                .iter()
                                .filter(|d| d.account.is_none() || d.account == home)
                                .map(|d| d.identity.clone()),
                        );
                        let mut others: BTreeSet<Identity> = drafts
                            .iter()
                            .chain(self.outside.drafts.iter().filter(|d| is_account_set(d)))
                            .filter_map(|d| d.account.clone())
                            .collect();
                        if let Some(h) = &home {
                            others.remove(h);
                        }
                        targets.extend(others);
                        let anyone = self
                            .outside
                            .get("*", || "IdentityAnyone".to_string())
                            .identity
                            .clone();
                        targets.push(anyone);
                    }
                }
                let targets = targets.into_iter().map(|t| (t, e.proof));
                let unplaced = unplaced.into_iter().map(|t| (t, Proof::Assumed));
                out.extend(targets.chain(unplaced).map(|(t, proof)| Item {
                    deed,
                    target: Grantee::Decl(t),
                    conditions: e.conditions.clone(),
                    proof,
                }));
            }
            // Who holds a grant uses the key by the grant alone.
            for d in self.derived.iter().filter(|d| d.key() == Some(key)) {
                let grantee = d.identity().clone();
                out.push(Item::on(Deed::Read, grantee, Proof::Assumed));
            }
            self.outside
                .admits
                .push((Identity::Resource(key.clone()), out));
        }
    }

    /// Gives what a policy gives `"*"` to each identity on its own, on a key and on a store whose
    /// reader needs one ([`KeyNeed::Caller`]): one identity must hold both the data and the key,
    /// and the anonymous caller's set is not the one that holds the other.
    pub(super) fn give_everyone(&mut self, address: &'a Address, items: &[Item]) {
        let key = self.declared_at(address).target == Target::Key;
        if !key && !self.sealed.contains_key(address) {
            return;
        }
        let home = Self::arn_account(self.declared_at(address).arn);
        // A key's `admits` names them; another component's set of the account is given the deeds.
        if !key {
            self.kept_in_account
                .entry(address)
                .or_default()
                .extend(items.iter().cloned());
        }
        for r in self.principals.clone() {
            let theirs = r.arn().and_then(Self::arn_account);
            // AWS says that a role passes its boundary where a `"*"` is narrowed by `aws:PrincipalArn`,
            // and nothing of a bare one: read as passing it.
            if home.is_none() || theirs == home {
                self.past_boundary
                    .entry(&r.address)
                    .or_default()
                    .extend(items.iter().cloned());
            }
        }
        self.for_everyone.extend(items.iter().cloned());
    }

    /// What [`Self::give_everyone`] found, for the sets of the accounts outside the state, once all
    /// of them are made.
    pub(super) fn give_other_accounts(&mut self) {
        let items = std::mem::take(&mut self.for_everyone);
        if items.is_empty() {
            return;
        }
        let sets = self.outside.drafts.iter().filter(|d| is_account_set(d));
        let sets: Vec<Identity> = sets.map(|d| d.identity.clone()).collect();
        for identity in sets {
            self.give_outside(&identity, &items);
        }
    }

    /// The keys of every AWS component (Decision 7), each with the note that says what is not read
    /// of it; and the stores whose reader needs a key, by key.
    pub(super) fn find_encryption(&mut self) {
        for (identity, address) in self.p.component_sources() {
            let resources = self.ids.resources();
            let Some(r) = resources.iter().find(|r| r.address == address) else {
                continue;
            };
            if !r.tf_type.starts_with("aws_") {
                continue;
            }
            let keys = stores::keys_of(r, self.ids, self.notes);
            if let Some(lacking) = keys.lacking {
                self.doubt_key(lacking, &r.address);
            }
            let keys = keys.declared;
            for (key, by) in &keys {
                if *by == KeyNeed::Caller {
                    self.sealed
                        .entry(&r.address)
                        .or_default()
                        .push(&key.address);
                }
            }
            if !keys.is_empty() {
                let list = keys
                    .into_iter()
                    .map(|(k, by)| (Identity::Resource(k.address.clone()), by))
                    .collect();
                self.outside.encrypted.push((identity, list));
            }
        }
    }

    /// Whether the reader of some store needs `key`.
    pub(super) fn seals(&self, key: &Address) -> bool {
        self.sealed.values().flatten().any(|k| *k == key)
    }

    /// Whether who the policies of `key` let in is not proved: its own policy is not known, or it may
    /// have replicas, each with a policy of its own.
    pub(super) fn open_ended(&self, key: &Address) -> bool {
        self.unknown_policy.contains(key)
            || self.resource(key).attrs.flag("multi_region") == Some(true)
    }

    /// What the grantee of `key` reads beside it: the stores whose reader needs the key. Whoever
    /// may create a grant gives it to a principal that reads one of them, itself say, and that
    /// principal is no set of the model.
    pub(super) fn grantee_reads(&mut self, key: &Address) -> Vec<Item> {
        let stores: Vec<&'a Address> = self
            .sealed
            .iter()
            .filter(|(_, keys)| keys.contains(&key))
            .map(|(store, _)| *store)
            .collect();
        let mut out = Vec::new();
        for store in stores {
            let proof = self.notes.gives(
                key,
                format!(
                    "whoever may create a grant on it is read as reading {store}: a grant to a \
                     principal that reads {store} opens it"
                ),
            );
            let store = Identity::Resource(store.clone());
            out.push(Item::on(Deed::Read, store, proof));
        }
        out
    }
}

/// Whether the set stands for an AWS account outside the state.
fn is_account_set(d: &Draft) -> bool {
    d.label.starts_with("arn:aws:iam::") && d.label.ends_with(":root")
}
