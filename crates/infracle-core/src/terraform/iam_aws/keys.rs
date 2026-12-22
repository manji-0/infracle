//! Whom a KMS key's own policy lets in, as the `admits` of its component (docs/data-policies.md,
//! Decision 6), and the keys the data of each AWS component is under, as `encryptedWith`
//! (Decision 7).
//!
//! `admits` takes reach away, so everything here errs one way: whoever the state does not prove to
//! be left out is let in, with a note. A policy the import cannot read whole leaves the field out.

use super::super::channels::for_services;
use super::super::iam_actions::Target;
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
    fn whom(&mut self, st: &Statement, owner: &str, key: &'a Address) -> Vec<Whom> {
        let home = Self::arn_account(self.declared_at(key).arn).unwrap_or_default();
        let mut out = Vec::new();
        let mut unsure: Vec<(String, String)> = Vec::new();
        for p in principals_of(st) {
            match self.named(&p) {
                Named::Anyone if for_services(st) => {}
                Named::Anyone => out.push(Whom::Everyone),
                Named::Account(account) => out.push(Whom::Account(account)),
                Named::Principal { of, .. } => out.push(Whom::Set(of.address.clone())),
                Named::Outside { account, .. } => out.push(Whom::Account(account)),
                Named::Service(_) => {}
                Named::Unknown(p) => {
                    let by_id = self
                        .principals
                        .iter()
                        .find(|r| r.attrs.text("unique_id") == Some(p.as_str()));
                    if let Some(r) = by_id {
                        out.push(Whom::Set(r.address.clone()));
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
                                .map(|r| Whom::Set(r.address.clone())),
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
            self.notes.add(
                owner,
                format!(
                    "the key policy names {p}, which is not in the state; it is read as naming \
                     account {account}, whose sets then reach {key} through their own policies"
                ),
            );
            out.push(Whom::Account(account));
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
                self.notes.add(
                    key,
                    "it is a multi-Region key, and each replica has a key policy of its own; who \
                     they let in is not proved, so every set whose own policies allow the key is \
                     read as reaching it",
                );
                continue;
            }
            if self.unknown_policy.contains(key) {
                self.notes.add(
                    key,
                    "its key policy is not in the state in a form this import reads, so every set \
                     whose own policies allow the key is read as reaching it, whether or not the \
                     key policy lets the account's policies count",
                );
                continue;
            }
            let mut entries = Vec::new();
            for (owner, st) in self.policy_statements(key) {
                if st.effect != Effect::Allow {
                    continue;
                }
                let conditions = self.conditions(&st).0;
                let arn = self.declared_at(key).arn;
                let what: Vec<What> = self
                    .given(&st, &owner, key)
                    .iter()
                    .filter(|i| i.deed != Deed::Assume)
                    .map(|i| What::Deed(i.deed))
                    .chain(
                        self.derived
                            .iter()
                            .filter(|d| d.key() == Some(key))
                            .map(|d| d.action())
                            .filter(|a| st.applies(a, arn))
                            .map(What::Grantee),
                    )
                    .collect();
                if what.is_empty() {
                    continue;
                }
                for whom in self.whom(&st, &owner, key) {
                    entries.extend(what.iter().map(|&what| Entry {
                        whom: whom.clone(),
                        what,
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

    /// Whether a set that is granted `any` in the key's account may create a grant on the key and
    /// not use the key itself: the key's policy leaves one to the account's policies and not the
    /// other. Its pattern then has to reach the grantee.
    fn only_grants(&self, key: &Address) -> bool {
        let home = Self::arn_account(self.declared_at(key).arn);
        let lets = |what: What, free: bool| {
            self.admissions.get(key).is_some_and(|entries| {
                entries.iter().any(|e| {
                    e.what == what
                        && matches!(&e.whom, Whom::Account(a) if Some(a.as_str()) == home)
                        && !(free && !e.conditions.is_empty())
                })
            })
        };
        lets(What::Grantee("kms:CreateGrant"), false) && !lets(What::Deed(Deed::Read), true)
    }

    /// The sets of the key's account some other set may be granted: a role or a user, or one that
    /// is created. They are trusted by the grantee of a key only [`Self::only_grants`] is true of.
    pub(super) fn granted_callers(
        &self,
        key: &Address,
        grantable: &BTreeSet<Address>,
    ) -> Vec<Identity> {
        if !self.only_grants(key) {
            return Vec::new();
        }
        let home = Self::arn_account(self.declared_at(key).arn);
        let roles = grantable
            .iter()
            .filter(|a| self.account_of_set(a) == home)
            .map(|a| Identity::Resource(a.clone()));
        let created = self
            .created
            .iter()
            .filter(|c| Some(c.account.as_str()) == home)
            .map(|c| c.identity.clone());
        roles.chain(created).collect()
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
                        self.notes.add(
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
                match &e.whom {
                    Whom::Set(s) => targets.push(Identity::Resource(s.clone())),
                    Whom::Account(a) => {
                        targets.push(self.account(a));
                        targets.extend(homeless.iter().cloned());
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
                out.extend(targets.into_iter().map(|t| Item {
                    deed,
                    target: Grantee::Decl(t),
                    conditions: e.conditions.clone(),
                }));
            }
            // Who holds a grant uses the key by the grant alone.
            for d in self.derived.iter().filter(|d| d.key() == Some(key)) {
                out.push(Item::on(Deed::Read, d.identity().clone()));
            }
            self.outside
                .admits
                .push((Identity::Resource(key.clone()), out));
        }
    }

    /// Gives what a policy gives `"*"` to each identity on its own, on a key and on a store whose
    /// reader needs one ([`stores::Use::Caller`]): one identity must hold both the data and the key,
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
            if r.tf_type == "aws_iam_user" && (home.is_none() || theirs == home) {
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
            for (key, by) in &keys {
                if *by == stores::Use::Caller {
                    self.sealed
                        .entry(&r.address)
                        .or_default()
                        .push(&key.address);
                }
            }
            if !keys.is_empty() {
                let list = keys
                    .into_iter()
                    .map(|(k, by)| {
                        let caller = by == stores::Use::Caller;
                        (Identity::Resource(k.address.clone()), caller)
                    })
                    .collect();
                self.outside.encrypted.push((identity, list));
            }
        }
    }

    /// Whether the reader of some store needs `key`.
    pub(super) fn seals(&self, key: &Address) -> bool {
        self.sealed.values().flatten().any(|k| *k == key)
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
            self.notes.add(
                key,
                format!(
                    "whoever may create a grant on it is read as reading {store}: a grant to a \
                     principal that reads {store} opens it"
                ),
            );
            out.push(Item::on(Deed::Read, Identity::Resource(store.clone())));
        }
        out
    }
}

/// Whether the set stands for an AWS account outside the state.
fn is_account_set(d: &Draft) -> bool {
    d.label.starts_with("arn:aws:iam::") && d.label.ends_with(":root")
}
