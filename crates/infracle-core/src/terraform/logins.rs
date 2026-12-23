//! Writes what the secrets of the state unlock (docs/data-policies.md, Decision 9), as
//! [`secrets`](super::secrets) found it: the `unlocks` of each secret, and the login of each database
//! some secret opens. A secret of one cloud may open a database of the other, so this is done once.

use super::build::{base_name, Pass};
use super::iam_sets::{Draft, Item, Outside};
use super::messaging::Notes;
use super::secrets::{login_label, signing_label, Login, Unlocks, DATABASES};
use super::skeleton::{Deed, Identity};
use super::state::Address;
use super::{gcp_names::SECRETS, iam_aws, iam_gcp};
use std::collections::BTreeSet;

/// Writes what each secret of the clouds whose IAM the state has unlocks, and the login of each database
/// some secret does. A login lives in an account of its own, so that no pattern of an administrator
/// matches it.
pub(super) fn write(
    p: &Pass<'_>,
    mut unlocks: Unlocks,
    notes: &mut Notes,
    outside: &mut Outside,
    drafts: &mut Vec<Draft>,
) {
    let names = p.names_of_resources();
    let google_iam = iam_gcp::has_iam(p.ids);
    let aws_iam = iam_aws::has_iam(p.ids) || iam_aws::resource::has_policied(p.ids);
    let of_google: BTreeSet<Address> = p
        .ids
        .of_types(&SECRETS)
        .iter()
        .map(|r| r.address.clone())
        .collect();
    unlocks.secrets.retain(|a, _| match of_google.contains(a) {
        true => google_iam,
        false => aws_iam,
    });
    for (address, text) in &unlocks.notes {
        notes.add(address, text.clone());
    }
    let identity = |l: &Login| match l {
        Login::Database(a) => Identity::Credential(login_label(a)),
        Login::User(a) => Identity::Resource(a.clone()),
        Login::Member(m) => Identity::Credential(m.clone()),
        Login::Signing(a) => Identity::Credential(signing_label(a)),
    };
    // A signing key acts on buckets.
    let stores = !p.ids.of_type("google_storage_bucket").is_empty();
    let declared = |l: &&Login| match l {
        Login::Database(a) => names.contains_key(a),
        Login::User(_) => true,
        Login::Member(_) => google_iam,
        Login::Signing(_) => google_iam && stores,
    };
    let mut some = false;
    for (secret, held) in &unlocks.secrets {
        let Some(name) = names.get(secret) else {
            continue;
        };
        some = true;
        if let Some(text) = held.unseen {
            notes.add(secret, text);
        }
        let proven = held
            .proven
            .iter()
            .filter(declared)
            .map(|l| (identity(l), true));
        let assumed: Vec<&Login> = held.assumed.iter().filter(declared).collect();
        if !assumed.is_empty() {
            let who: Vec<String> = assumed.iter().map(|l| l.label()).collect();
            let why: Vec<&str> = held.why.iter().map(String::as_str).collect();
            notes.add(
                secret,
                format!(
                    "what it unlocks is not proved ({}), so whoever reads it is read as holding {}; if it \
                     holds none of them, write `override {} {{ unlocks: [] }}`",
                    why.join("; "),
                    who.join(", "),
                    name.as_str()
                ),
            );
        }
        for l in held.proven.iter().chain(&held.assumed) {
            if let (Login::Member(m), true) = (l, google_iam) {
                outside.get(m, || iam_gcp::member_base(m));
            }
        }
        let sets: Vec<(Identity, bool)> = proven
            .chain(assumed.into_iter().map(|l| (identity(l), false)))
            .collect();
        if !sets.is_empty() {
            outside
                .unlocks
                .push((Identity::Resource(secret.clone()), sets));
        }
    }
    let resources = p.ids.resources();
    for db in unlocks.databases() {
        let Some(r) = resources.iter().find(|r| &r.address == db) else {
            continue;
        };
        if !names.contains_key(db) {
            continue;
        }
        let mut d = Draft::new(
            Identity::Credential(login_label(db)),
            format!("{}Login", base_name(r)),
            login_label(db),
            Some(Vec::new()),
        );
        let on = Identity::Resource(db.clone());
        d.allow = vec![Item::on(Deed::Read, on.clone()), Item::on(Deed::Write, on)];
        d.account = Some(outside.derived_home());
        drafts.push(d);
    }
    if some {
        for r in p.ids.of_types(&DATABASES) {
            if r.arn().is_some() && names.contains_key(&r.address) {
                notes.add(
                    &r.address,
                    "a user made in it with SQL is in no state, so a secret that holds only such a user's \
                     password is read as unlocking nothing here",
                );
            }
        }
        for r in p.ids.of_type("google_sql_database_instance") {
            if names.contains_key(&r.address) {
                notes.add(
                    &r.address,
                    "a user made in it outside Terraform is in no state, so a secret that holds only such a \
                     user's password is read as unlocking nothing here",
                );
            }
        }
    }
}
