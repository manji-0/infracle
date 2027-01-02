//! Writes what the secrets of the state unlock (docs/data-policies.md, Decision 9), as
//! [`secrets`](super::secrets) found it: the `unlocks` of each secret, and the login of each database
//! some secret opens. A secret of one cloud may open a database of the other, so this is done once.

use super::alloydb;
use super::build::{base_name, Pass};
use super::iam_sets::{Draft, Item, Outside};
use super::messaging::Notes;
use super::secrets::{login_label, signing_label, Held, Login, Unlocks, DATABASES};
use super::skeleton::{Deed, Identity, Proof};
use super::state::Address;
use super::{gcp_names::SECRETS, iam_aws, iam_gcp};
use std::collections::{BTreeMap, BTreeSet};

/// The label of the set of what the machines or the containers of a component are given.
pub(super) fn environment_label(of: &Address) -> String {
    let what = match is_machine(of.tf_type()) {
        true => "machines",
        false => "containers",
    };
    format!("what the {what} of {of} are given")
}

/// Whether what a component is given is on its machines, and in no container.
fn is_machine(tf_type: &str) -> bool {
    ["aws_instance", "aws_autoscaling_group", "google_compute_"]
        .iter()
        .any(|t| tf_type.starts_with(t))
}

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
        notes.gave(address, text.clone());
    }
    for r in p.ids.of_type(alloydb::INSTANCE) {
        if google_iam {
            notes.less(
                &r.address,
                "what a role of AlloyDB or a basic role lets an account do to it is not read, nor its logins, so a check \
                 that an account cannot read, write or delete it may be `met` where one can",
            );
        }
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
            notes.less(secret, text);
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
            notes.gave(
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
    let is_google = |a: &Address| a.tf_type().starts_with("google_");
    unlocks.given.retain(|g| match is_google(&g.of) {
        true => google_iam,
        false => aws_iam,
    });
    let sets_of = |held: &Held| -> Vec<(Identity, bool)> {
        let proven = held.proven.iter().filter(declared);
        let assumed = held.assumed.iter().filter(declared);
        let proven = proven.map(|l| (identity(l), true));
        proven
            .chain(assumed.map(|l| (identity(l), false)))
            .collect()
    };
    // By component: what whoever is in it has, by what it is given itself.
    let mut inside: BTreeMap<Address, Vec<(Identity, bool)>> = BTreeMap::new();
    for g in &unlocks.given {
        let Some(name) = names.get(&g.of) else {
            continue;
        };
        for text in &g.notes {
            notes.gave(&g.of, text.clone());
        }
        for held in [&g.shown, &g.inside] {
            for l in held.proven.iter().chain(&held.assumed) {
                if let (Login::Member(m), true) = (l, google_iam) {
                    outside.get(m, || iam_gcp::member_base(m));
                }
            }
        }
        let mut sets = sets_of(&g.inside);
        let assumed: Vec<String> = g
            .inside
            .assumed
            .iter()
            .filter(declared)
            .map(Login::label)
            .collect();
        if !assumed.is_empty() {
            let why: Vec<&str> = g.inside.why.iter().map(String::as_str).collect();
            notes.gave(
                &g.of,
                format!(
                    "what it is given is not proved ({}), so whoever gets into it is read as holding {}, and \
                     so is whoever may read its settings where it may be there; an `override {}` of its \
                     runsAs and its unlocks narrows it",
                    why.join("; "),
                    assumed.join(", "),
                    name.as_str()
                ),
            );
        }
        let shown = sets_of(&g.shown);
        if !shown.is_empty() {
            outside
                .unlocks
                .push((Identity::Resource(g.of.clone()), shown));
        }
        let secrets: Vec<(Address, bool)> = g
            .secrets
            .iter()
            .filter(|(s, _)| names.contains_key(s))
            .cloned()
            .collect();
        if !secrets.is_empty() {
            let r = p.ids.resources().iter().find(|r| r.address == g.of);
            let base = r.map(base_name).unwrap_or_default();
            let label = environment_label(&g.of);
            let home = outside.derived_home();
            let d = outside.get(&label, || format!("{base}Environment"));
            d.account = Some(home);
            let set = d.identity.clone();
            sets.push((set.clone(), true));
            outside.injected.push((set, secrets));
        }
        inside.insert(g.of.clone(), sets);
    }
    for g in &unlocks.given {
        if !names.contains_key(&g.of) {
            continue;
        }
        let mut sets: Vec<(Identity, bool)> = Vec::new();
        // That a container gets at what the ones beside it are given is read toward reachable.
        let own = std::iter::once((&g.of, true));
        for (a, of_it) in own.chain(g.beside.iter().map(|a| (a, false))) {
            for (set, sure) in inside.get(a).into_iter().flatten() {
                let sure = *sure && of_it;
                match sets.iter_mut().find(|(s, _)| s == set) {
                    Some((_, is)) => *is |= sure,
                    None => sets.push((set.clone(), sure)),
                }
            }
        }
        if !sets.is_empty() {
            outside.given.push((g.of.clone(), sets));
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
        // Whoever has a login of it reads and writes what is in it. Which secret holds one says `unlocks`.
        d.allow = [Deed::Read, Deed::Write]
            .map(|d| Item::on(d, on.clone(), Proof::Proven))
            .into();
        d.account = Some(outside.derived_home());
        drafts.push(d);
    }
    if some {
        for r in p.ids.of_types(&DATABASES) {
            if r.arn().is_some() && names.contains_key(&r.address) {
                notes.less(
                    &r.address,
                    "a user made in it with SQL is in no state, so a secret that holds only such a user's \
                     password is read as unlocking nothing here",
                );
            }
        }
        for r in p.ids.of_type("google_sql_database_instance") {
            if names.contains_key(&r.address) {
                notes.less(
                    &r.address,
                    "a user made in it outside Terraform is in no state, so a secret that holds only such a \
                     user's password is read as unlocking nothing here",
                );
            }
        }
    }
}
