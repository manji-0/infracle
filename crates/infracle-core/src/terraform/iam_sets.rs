//! The permission sets of a state (docs/iam-import.md, P45): AWS IAM roles and users
//! ([`iam_aws`](super::iam_aws)), Google Cloud service accounts ([`iam_gcp`](super::iam_gcp)),
//! and the principals outside the state their trusts and grants name, with the `runsAs` of the
//! components that run as them. It runs last, once every other declaration is made, because a
//! statement names them. The sets are written after every other declaration: roles and users in
//! state order, service accounts in state order, then the identities in name order.

use super::build::{camel, Ids, Pass};
use super::iam_aws;
use super::iam_gcp;
use super::messaging::Notes;
use super::skeleton::{Condition, DeclName, Deed, Field, Grantee, Identity, Statement};
use super::state::Address;
use std::collections::{BTreeMap, BTreeSet};

/// One deed on one target under conditions, before the statements are merged.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Item {
    pub deed: Deed,
    pub target: Grantee,
    pub conditions: Vec<Condition>,
}

impl Item {
    pub(super) fn on(deed: Deed, target: Identity) -> Item {
        Item {
            deed,
            target: Grantee::Decl(target),
            conditions: Vec::new(),
        }
    }
}

/// A permission set being read.
pub(super) struct Draft {
    pub identity: Identity,
    pub base: String,
    pub label: String,
    pub allow: Vec<Item>,
    pub deny: Vec<Item>,
    /// `trusts`: `None` when it is left out (an AWS trust that names the account or anyone, a
    /// service account, which has none).
    pub trusts: Option<Vec<Identity>>,
}

/// The identities outside the state, by label, with their name base, in the order found.
#[derive(Default)]
pub(super) struct Outside {
    pub drafts: Vec<Draft>,
}

impl Outside {
    /// The identity labelled `label`, made with no statement and `trusts: []` the first time.
    pub(super) fn get(&mut self, label: &str, base: impl FnOnce() -> String) -> &mut Draft {
        let at = match self.drafts.iter().position(|d| d.label == label) {
            Some(at) => at,
            None => {
                self.drafts.push(Draft {
                    identity: Identity::Credential(label.to_string()),
                    base: base(),
                    label: label.to_string(),
                    allow: Vec::new(),
                    deny: Vec::new(),
                    trusts: Some(Vec::new()),
                });
                self.drafts.len() - 1
            }
        };
        &mut self.drafts[at]
    }
}

/// `Identity` and the words of a name: `token.actions.githubusercontent` is
/// `IdentityTokenActionsGithubusercontent`.
pub(super) fn identity_base(words: &str) -> String {
    format!("Identity{}", camel(words))
}

/// Declares the permission sets of the state and the `runsAs` of its components. Nothing for a
/// state with no IAM.
pub(super) fn run(p: &mut Pass<'_>) {
    let ids: &Ids<'_> = p.ids;
    let aws = iam_aws::has_iam(ids);
    let gcp = iam_gcp::has_iam(ids);
    if !aws && !gcp {
        return;
    }
    let mut notes = Notes::default();
    let mut outside = Outside::default();
    let mut drafts = Vec::new();
    let mut runs: Vec<(Address, Vec<Identity>)> = Vec::new();
    if aws {
        let mut reading = iam_aws::Reading::new(p, &mut notes, &mut outside);
        drafts.extend(reading.sets());
        runs.extend(reading.runs_as());
    }
    if gcp {
        let mut reading = iam_gcp::Reading::new(p, &mut notes, &mut outside);
        drafts.extend(reading.sets());
        runs.extend(reading.runs_as());
    }
    // Names: the sets of the state in their order, then the identities in the order of their
    // names.
    let mut names: BTreeMap<Identity, String> = BTreeMap::new();
    let mut claimed: Vec<(DeclName, Draft)> = Vec::new();
    for d in drafts {
        let name = p.claim_set(&d.identity, d.base.clone(), &d.label);
        names.insert(d.identity.clone(), name.as_str().to_string());
        claimed.push((name, d));
    }
    let mut identities = outside.drafts;
    identities.sort_by(|a, b| (&a.base, &a.label).cmp(&(&b.base, &b.label)));
    let mut named_identities = Vec::new();
    for d in identities {
        let name = p.claim_set(&d.identity, d.base.clone(), &d.label);
        names.insert(d.identity.clone(), name.as_str().to_string());
        named_identities.push((name, d));
    }
    named_identities.sort_by(|a, b| a.0.cmp(&b.0));
    claimed.extend(named_identities);
    let resources = p.names_of_resources();
    let name_of = |identity: &Identity| -> String {
        if let Some(n) = names.get(identity) {
            return n.clone();
        }
        match identity {
            Identity::Resource(a) => resources
                .get(a)
                .map_or_else(|| a.to_string(), |n| n.0.clone()),
            other => format!("{other:?}"),
        }
    };
    let mut decls = Vec::new();
    for (name, d) in claimed {
        let mut fields = vec![
            Field::Allow(statements(d.allow, true, &name_of)),
            Field::Deny(statements(d.deny, false, &name_of)),
        ];
        if let Some(mut trusts) = d.trusts {
            trusts.sort_by_key(|t| name_of(t));
            trusts.dedup();
            fields.push(Field::Trusts(trusts));
        }
        decls.push((name, d.identity, d.label, fields));
    }
    for (name, identity, label, fields) in decls {
        p.push_set(name, identity, label, fields);
    }
    for (address, mut sets) in runs {
        sets.sort_by_key(|s| name_of(s));
        sets.dedup();
        p.add_runs_as(&address, sets);
    }
    p.set_notes(notes.sorted(ids));
}

/// The statements of a list, merged: a deed and conditions with several targets is one
/// statement, its targets in name order. In an `allow`, `d("*")` with no condition stands for
/// every other target of `d`, and the six of them for `any("*")`.
fn statements(
    items: Vec<Item>,
    allow: bool,
    name_of: &dyn Fn(&Identity) -> String,
) -> Vec<Statement> {
    let star = Grantee::Pattern("*".to_string());
    let mut items: BTreeSet<Item> = items.into_iter().collect();
    if allow {
        // By conditions: a pattern covers the names of its deed under the same conditions, and
        // an unconditional one under any.
        let groups: BTreeSet<Vec<Condition>> = items.iter().map(|i| i.conditions.clone()).collect();
        let open = |deed: Deed, conditions: &Vec<Condition>, items: &BTreeSet<Item>| {
            items.iter().any(|i| {
                i.deed == deed
                    && i.target == star
                    && (i.conditions.is_empty() || &i.conditions == conditions)
            })
        };
        let snapshot = items.clone();
        items.retain(|i| i.target == star || !open(i.deed, &i.conditions, &snapshot));
        let snapshot = items.clone();
        items.retain(|i| {
            i.target != star || i.conditions.is_empty() || !open(i.deed, &Vec::new(), &snapshot)
        });
        for conditions in groups {
            if Deed::SIX.iter().all(|d| {
                items.contains(&Item {
                    deed: *d,
                    target: star.clone(),
                    conditions: conditions.clone(),
                })
            }) {
                items.retain(|i| !(i.conditions == conditions || conditions.is_empty()));
                items.insert(Item {
                    deed: Deed::Any,
                    target: star.clone(),
                    conditions,
                });
            }
        }
    }
    let mut merged: BTreeMap<(Deed, Vec<Condition>), Vec<Grantee>> = BTreeMap::new();
    for i in items {
        merged
            .entry((i.deed, i.conditions))
            .or_default()
            .push(i.target);
    }
    merged
        .into_iter()
        .map(|((deed, conditions), mut targets)| {
            targets.sort_by_key(|t| match t {
                Grantee::Pattern(p) => (0, p.clone()),
                Grantee::Decl(i) => (1, name_of(i)),
            });
            targets.dedup();
            Statement {
                deed,
                targets,
                conditions,
            }
        })
        .collect()
}
