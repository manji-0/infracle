//! What a secret unlocks (docs/data-policies.md, Decision 9): the logins of the databases of the state,
//! and the IAM users and service accounts whose keys it may hold. This file reads the secrets of AWS
//! and compares the values of both clouds; [`google`] reads those of Google Cloud.
//!
//! The values of the secrets are compared here, in memory. None of them leaves this file: what it
//! returns, and every note made from it, names resources and reasons only, never a value, a part of
//! one, its length or a hash.
//!
//! What [`given`](super::given) finds in the settings of compute is compared here too, by the same rules, but for
//! what a text that matches nothing says: see [`compare_given`].
//!
//! A secret the state does not prove to hold nothing is read as holding what it may hold.

use super::build::{base_name, Ids};
use super::gcp_names;
use super::given::{Given, Piece};
use super::iam::{self, Effect, Match, Statement, Template};
use super::iam_actions::{Target, ROWS};
use super::iam_aws::{self, managed_doc};
use super::iam_gcp;
use super::iam_names::{joined, Names, On};
use super::images;
use super::skeleton::Deed;
use super::state::{Address, Attrs, Resource, State};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

mod google;

/// The databases of AWS with a master user, whose logins a secret may hold.
pub(super) const DATABASES: [&str; 2] = ["aws_db_instance", "aws_rds_cluster"];

/// The attribute of a secret this file [makes](complete): the address of the resource that names it,
/// a database for its master password.
pub(super) const MADE_FOR: &str = "made_for";

/// RDS: "Must contain from 8 to ..." characters, the shortest of any engine. A shorter text is no
/// password of a database, and one that is only a part of a longer text is no evidence.
const SHORTEST: usize = 8;

/// The length of the secret of an access key, and what the id of a user's key starts with (IAM,
/// Understanding unique ID prefixes: "AKIA Access key").
const ACCESS_KEY_SECRET: usize = 40;
const ACCESS_KEY_ID: &str = "AKIA";

/// The label of the set that logs in to the database `db`.
pub(super) fn login_label(db: &Address) -> String {
    format!("the login of {db}")
}

/// What a secret may let its reader log in as.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Login {
    /// A user of the database of this address.
    Database(Address),
    /// The IAM user of this address, by its access key or its console password, or the service account,
    /// by a key.
    User(Address),
    /// A service account outside the state, as a grant names it.
    Member(String),
    /// The service account of this address on Cloud Storage only, by a signing key.
    Signing(Address),
}

impl Login {
    /// What a note calls it.
    pub(super) fn label(&self) -> String {
        match self {
            Login::Database(a) => login_label(a),
            Login::User(a) => a.to_string(),
            Login::Member(m) => m.clone(),
            Login::Signing(a) => signing_label(a),
        }
    }
}

/// The label of the set that holds a signing key of the service account at `address`.
pub(super) fn signing_label(address: &Address) -> String {
    format!("a signing key of {address}")
}

/// What one secret holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Held {
    /// The state shows it.
    pub proven: BTreeSet<Login>,
    /// The state does not show that it does not, for these reasons.
    pub assumed: BTreeSet<Login>,
    pub why: BTreeSet<String>,
    /// What it may hold that no state shows, where that could unlock more.
    pub unseen: Option<&'static str>,
}

/// What a component is given, as logins and as secrets.
#[derive(Clone)]
pub(super) struct Plain {
    pub of: Address,
    /// The logins that whoever may describe it reads, and those that whoever is inside it has.
    pub shown: Held,
    pub inside: Held,
    /// The secrets injected into it, each with whether the state proves it.
    pub secrets: Vec<(Address, bool)>,
    /// The components whoever is inside it gets to.
    pub beside: Vec<Address>,
    pub notes: Vec<String>,
}

/// What the secrets of the state unlock.
#[derive(Clone, Default)]
pub(super) struct Unlocks {
    pub secrets: BTreeMap<Address, Held>,
    pub given: Vec<Plain>,
    /// A note on a resource: what of it is not known.
    pub notes: Vec<(Address, String)>,
}

impl Unlocks {
    /// Whether the secret at `address` may hold a login of the database `db`.
    pub(super) fn opens(&self, address: &Address, db: &Address) -> bool {
        let login = Login::Database(db.clone());
        self.secrets
            .get(address)
            .is_some_and(|h| h.proven.contains(&login) || h.assumed.contains(&login))
    }

    /// The databases some secret or some environment unlocks.
    pub(super) fn databases(&self) -> BTreeSet<&Address> {
        let given = self.given.iter().flat_map(|g| [&g.shown, &g.inside]);
        let held = self.secrets.values().chain(given);
        held.flat_map(|h| h.proven.iter().chain(&h.assumed))
            .filter_map(|l| match l {
                Login::Database(a) => Some(a),
                _ => None,
            })
            .collect()
    }
}

// ---- the secrets the state proves and holds no resource of ---------------------------------------

/// The state with what it proves about secrets it holds no resource of, or whose ARN it does not
/// give: `None` when there is nothing to add. A secret or a repository of images with no ARN gets the ARNs its
/// name allows, as a [`Template`]. One that a database, a proxy or a version names, and that is no
/// `aws_secretsmanager_secret` of the state, is made as a resource at a [made](Address::made)
/// address. Only a state whose permissions are read needs them.
pub(super) fn complete(state: &State) -> Option<State> {
    let ids = Ids::new(state);
    let aws = iam_aws::has_iam(&ids) || iam_aws::resource::has_policied(&ids);
    let full = aws.then(|| complete_aws(state, &ids)).flatten();
    let made = match iam_gcp::has_iam(&ids) {
        true => google::made(&ids),
        false => Vec::new(),
    };
    if made.is_empty() {
        return full;
    }
    let mut full = full.unwrap_or_else(|| state.clone());
    full.resources.extend(made);
    Some(full)
}

fn complete_aws(state: &State, ids: &Ids<'_>) -> Option<State> {
    let secrets = ids.of_type("aws_secretsmanager_secret");
    let home = home_of(state);
    let mut made: Vec<Resource> = Vec::new();
    let known = |made: &[Resource], reference: &str| {
        secrets.iter().any(|s| is_named(s, reference))
            || made.iter().any(|s| is_named(s, reference))
    };
    for db in ids.of_types(&DATABASES) {
        let blocks = db.attrs.blocks("master_user_secret");
        let arns: Vec<&str> = blocks.iter().filter_map(|b| b.text("secret_arn")).collect();
        let key = blocks
            .iter()
            .find_map(|b| b.text("kms_key_id"))
            .or_else(|| db.attrs.text("master_user_secret_kms_key_id"));
        let label = format!("the secret RDS manages for {}", db.address);
        let base = format!("{}MasterSecret", base_name(db));
        for arn in &arns {
            if !known(&made, arn) {
                made.push(secret(&label, &base, arn, db).with(key, None));
            }
        }
        // RDS makes the secret, and the state does not say under which ARN.
        let manages = db.attrs.flag("manage_master_user_password") == Some(true);
        if arns.is_empty() && (manages || !blocks.is_empty()) {
            let arn = managed_template(db, &home);
            if someone_reads(ids, &arn, Some(db)) {
                made.push(secret(&label, &base, &arn, db).with(key, None));
            }
        }
    }
    for proxy in ids.of_type("aws_db_proxy") {
        let named = proxy.attrs.blocks("auth").into_iter().map(|a| {
            let arn = a.text("secret_arn");
            (a.text("auth_scheme") != Some("NONE"), arn)
        });
        for (with_secret, arn) in named {
            let unknown = arn.is_none() && with_secret;
            let arn = match arn {
                Some(arn) => arn.to_string(),
                None if unknown => any_template(proxy, &home),
                None => continue,
            };
            // Two secrets nobody can name are two.
            let add = match unknown {
                true => someone_reads(ids, &arn, None),
                false => !known(&made, &arn),
            };
            if add {
                let (label, base) = of(proxy, &arn, made.len());
                made.push(secret(&label, &base, &arn, proxy));
            }
        }
    }
    for version in ids.of_type("aws_secretsmanager_secret_version") {
        let named = references(version);
        if secrets.iter().any(|s| is_version_of(version, s))
            || made.iter().any(|s| is_version_of(version, s))
        {
            continue;
        }
        let arn = match (named.iter().find(|n| n.starts_with("arn:")), named.first()) {
            (Some(arn), _) => arn.to_string(),
            (None, Some(name)) => named_template(version, &home, name),
            // It is of some secret of the state, each of which is read as having it, or of none.
            (None, None) if !secrets.is_empty() => continue,
            (None, None) => {
                let any = any_template(version, &home);
                if !someone_reads(ids, &any, None) {
                    continue;
                }
                any
            }
        };
        let (label, base) = of(version, &arn, made.len());
        let name = named.first().copied().filter(|n| !n.starts_with("arn:"));
        made.push(secret(&label, &base, &arn, version).with(None, name));
    }
    let bare: Vec<usize> = state
        .resources
        .iter()
        .enumerate()
        .filter(|(_, r)| r.arn().is_none())
        .filter(|(_, r)| r.tf_type == "aws_secretsmanager_secret" || r.tf_type == images::ECR)
        .map(|(i, _)| i)
        .collect();
    if made.is_empty() && bare.is_empty() {
        return None;
    }
    let mut full = state.clone();
    for i in bare {
        let r = full.resources[i].clone();
        if r.tf_type == images::ECR {
            let arn = images::template(&r, &home.partition);
            full.resources[i] = r.with_text("arn", arn);
            continue;
        }
        let name = r.attrs.text("name").map(str::to_string).or_else(|| {
            let prefix = r.attrs.text("name_prefix")?;
            Some(format!("{prefix}?*"))
        });
        let arn = named_template(&r, &home, name.as_deref().unwrap_or("?*"));
        full.resources[i] = r.with_text("arn", arn);
    }
    full.resources.extend(made);
    Some(full)
}

/// A secret of its own, with the ARN the state gives it or a template of it.
fn secret(label: &str, base: &str, arn: &str, of: &Resource) -> Resource {
    let region = arn.split(':').nth(3);
    let made = Resource {
        address: Address::made(label),
        tf_type: "aws_secretsmanager_secret".to_string(),
        name: base.to_string(),
        index: None,
        attrs: Attrs::default(),
    };
    let made = made
        .with_text("arn", arn.to_string())
        .with_text(MADE_FOR, of.address.to_string());
    match region.filter(|r| !r.is_empty() && !r.contains('*')) {
        Some(region) => made.with_text("region", region.to_string()),
        None => made,
    }
}

impl Resource {
    /// The secret with its key and its name, where the state gives them.
    fn with(mut self, key: Option<&str>, name: Option<&str>) -> Self {
        for (k, v) in [("kms_key_id", key), ("name", name)] {
            if let Some(v) = v {
                self = self.with_text(k, v.to_string());
            }
        }
        self
    }
}

/// The label and the name of the secret `r` names, the `n`th one made.
fn of(r: &Resource, arn: &str, n: usize) -> (String, String) {
    let name = arn.rsplit(':').next().filter(|x| !x.contains('*'));
    let label = match name {
        Some(name) => format!("the secret {name} of {}", r.address),
        None => format!("the secret of {} (number {n})", r.address),
    };
    (label, format!("{}Secret", base_name(r)))
}

/// An account id nobody knows, after `front`. Its length keeps a template from running into the
/// parts after it; but after a `*`, a run of `?` makes the match of a [`Template`] try every place
/// it may start at, so there it is any text.
fn some_account(front: &[&str]) -> &'static str {
    match front.iter().any(|p| p.contains('*')) {
        true => "?*",
        false => "????????????",
    }
}

/// The partition and the account the ARNs of the state name, where they name one.
struct Home {
    partition: String,
    account: Option<String>,
}

fn home_of(state: &State) -> Home {
    let arns: Vec<Vec<&str>> = state
        .resources
        .iter()
        .filter_map(|r| Some(r.arn()?.split(':').collect()))
        .collect();
    let only = |n: usize, is: fn(&str) -> bool| -> Vec<&str> {
        let found: BTreeSet<&str> = arns
            .iter()
            .filter_map(|a| a.get(n).copied())
            .filter(|x| is(x))
            .collect();
        found.into_iter().collect()
    };
    let partition = match only(1, |p| p.starts_with("aws"))[..] {
        [] => "aws",
        [one] => one,
        _ => "aws*",
    };
    let id = |a: &str| a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit());
    let account = match only(4, id)[..] {
        [one] => Some(one.to_string()),
        _ => None,
    };
    Home {
        partition: partition.to_string(),
        account,
    }
}

/// The partition, the region and the account of `r`, by a wildcard where the state does not give
/// them.
fn place_of(r: &Resource, home: &Home) -> (String, String, String) {
    let part = |n: usize| {
        r.arn()
            .and_then(|a| a.split(':').nth(n))
            .filter(|p| !p.is_empty())
    };
    let partition = part(1).unwrap_or(&home.partition);
    let region = part(3).or_else(|| r.attrs.text("region")).unwrap_or("?*");
    let account = part(4)
        .or(home.account.as_deref())
        .unwrap_or_else(|| some_account(&[partition, region]));
    (
        partition.to_string(),
        region.to_string(),
        account.to_string(),
    )
}

/// The ARNs of the secret RDS manages for `db`. "Managed secrets use a naming convention that
/// includes the managing service ID", `rds!` (Secrets Manager, Secrets managed by other services).
fn managed_template(db: &Resource, home: &Home) -> String {
    let (partition, region, account) = place_of(db, home);
    format!("arn:{partition}:secretsmanager:{region}:{account}:secret:rds!?*")
}

fn any_template(r: &Resource, home: &Home) -> String {
    let (partition, region, _) = place_of(r, home);
    // A proxy may use a secret of another account.
    let account = some_account(&[&partition, &region]);
    format!("arn:{partition}:secretsmanager:{region}:{account}:secret:?*")
}

/// "Secrets Manager automatically adds a hyphen and six random characters after the secret name at
/// the end of the ARN" (CreateSecret).
fn named_template(r: &Resource, home: &Home, name: &str) -> String {
    let (partition, region, account) = place_of(r, home);
    format!("arn:{partition}:secretsmanager:{region}:{account}:secret:{name}-??????")
}

/// Whether `reference` names the secret: its ARN, its id or its name.
fn is_named(secret: &Resource, reference: &str) -> bool {
    [secret.arn(), secret.id(), secret.attrs.text("name")].contains(&Some(reference))
}

/// How a version names its secret.
fn references(version: &Resource) -> Vec<&str> {
    ["secret_id", "arn"]
        .iter()
        .filter_map(|k| version.attrs.text(k))
        .collect()
}

/// Whether the version is one of the secret: by the ARN where both give it, since a name is one only in
/// its Region, else by any name.
fn is_version_of(version: &Resource, secret: &Resource) -> bool {
    let named = references(version);
    let whole = |a: &str| a.starts_with("arn:") && !a.contains(['*', '?']);
    let arns: Vec<&str> = named.iter().copied().filter(|n| whole(n)).collect();
    match secret.arn().filter(|a| whole(a)) {
        Some(arn) if !arns.is_empty() => arns.contains(&arn),
        _ => named.iter().any(|n| is_named(secret, n)),
    }
}

// ---- who may read what ----------------------------------------------------------------------------

/// The statements of every identity policy of the state, each once per place it is written.
fn identity_statements(ids: &Ids<'_>) -> Vec<Statement> {
    let mut texts: Vec<&str> = Vec::new();
    let mut arns: BTreeSet<&str> = BTreeSet::new();
    for r in ids.resources() {
        match r.tf_type.as_str() {
            "aws_iam_role" => {
                let blocks = r.attrs.blocks("inline_policy");
                texts.extend(blocks.iter().filter_map(|b| b.text("policy")));
                arns.extend(r.attrs.texts("managed_policy_arns"));
            }
            "aws_iam_role_policy" | "aws_iam_user_policy" | "aws_iam_group_policy" => {
                texts.extend(r.attrs.text("policy"));
            }
            "aws_iam_policy" if !r.is_data() => texts.extend(r.attrs.text("policy")),
            "aws_iam_role_policy_attachment"
            | "aws_iam_user_policy_attachment"
            | "aws_iam_group_policy_attachment"
            | "aws_iam_policy_attachment" => arns.extend(r.attrs.text("policy_arn")),
            _ => {}
        }
    }
    let customer = iam_aws::customer_policies(ids);
    let managed = arns
        .into_iter()
        .filter(|a| !customer.contains_key(a))
        .flat_map(|a| managed_doc(ids, a).statements());
    texts
        .into_iter()
        .filter_map(|t| iam::statements(t).ok())
        .flatten()
        .chain(managed)
        .collect()
}

/// An `Allow` of everything on everything, as an administrator's.
fn is_everything(st: &Statement) -> bool {
    let star = |m: &Match| matches!(m, Match::Is(l) if l.iter().any(|x| x == "*"));
    star(&st.action)
        && st.resource.as_ref().is_none_or(star)
        && st.condition.iter().flatten().next().is_none()
}

/// Whether what an administrator of the state may do to a database is what another way to it would
/// give, so that the way adds nothing for one: no boundary, no organization and no `Deny` that the
/// way would go around, and one account.
pub(super) fn unlimited(ids: &Ids<'_>, account: Option<&str>) -> bool {
    let principals = ids.of_types(&["aws_iam_role", "aws_iam_user"]);
    let bounded = principals
        .iter()
        .any(|r| r.attrs.text("permissions_boundary").is_some());
    // A component whose ARN names no account is read as in every one.
    let mut accounts: BTreeSet<Option<&str>> = principals
        .iter()
        .map(|r| r.arn().and_then(|a| a.split(':').nth(4)))
        .collect();
    accounts.extend(account.filter(|a| !a.contains(['*', '?'])).map(Some));
    let organized = !ids.of_type("aws_organizations_policy").is_empty();
    let denied = identity_statements(ids).iter().any(|st| {
        st.effect == Effect::Deny
            && ROWS.iter().any(|r| {
                r.target == Target::Database
                    && matches!(r.deed, Deed::Read | Deed::Write)
                    && st.action.covers(r.action, false)
            })
    });
    accounts.len() <= 1 && !bounded && !organized && !denied
}

/// Whether an `Allow` gives a login of the database `db` on its own, so that it reads and writes the
/// database without the detour of a secret or a copy: everything, or `rds-db:connect` as one of its
/// users, with no condition.
pub(super) fn logs_in(st: &Statement, db: &Resource) -> bool {
    let connects = || {
        let user = db.arn().and_then(|arn| iam_aws::dbuser_template(db, arn));
        st.condition.iter().flatten().next().is_none()
            && st.action.covers("rds-db:connect", false)
            && user.is_some_and(|(t, _)| {
                let covers = |m: &Match| m.covers_some(&Template(&t), true);
                st.resource.as_ref().is_none_or(covers)
            })
    };
    is_everything(st) || connects()
}

/// Whether some policy lets one read a secret the template stands for who does not reach what it
/// opens anyway: the database `db`, or all of an account when no one database is known. Where none
/// does, the secret adds nothing.
fn someone_reads(ids: &Ids<'_>, template: &str, db: Option<&Resource>) -> bool {
    let account = template.split(':').nth(4);
    let reads = |st: &Statement| {
        [
            "secretsmanager:GetSecretValue",
            "secretsmanager:PutResourcePolicy",
        ]
        .iter()
        .any(|a| st.action.covers(a, false))
            && st
                .resource
                .as_ref()
                .is_none_or(|r| r.covers_some(&Template(template), true))
    };
    let already = |st: &Statement| match db {
        Some(db) => logs_in(st, db),
        None => is_everything(st),
    };
    !unlimited(ids, account)
        || identity_statements(ids)
            .iter()
            .any(|st| st.effect == Effect::Allow && !already(st) && reads(st))
}

// ---- what a value holds ----------------------------------------------------------------------------

/// A text of a secret's value: a string of its JSON with its key and the object it is in, or the
/// whole of a value that is no JSON.
struct Leaf {
    object: usize,
    key: Option<String>,
    text: String,
}

/// The keys AWS documents for a database secret that hold no password (Secrets Manager, JSON
/// structure of secrets).
const NO_PASSWORD: [&str; 10] = [
    "engine",
    "host",
    "username",
    "dbname",
    "port",
    "masterarn",
    "dbinstanceidentifier",
    "dbclusteridentifier",
    "ssl",
    "namespacename",
];

impl Leaf {
    fn key(&self) -> String {
        self.key.as_deref().unwrap_or_default().to_ascii_lowercase()
    }

    /// How many credentials the text shows by its own words: the logins of its URLs, and in a text
    /// with no key, each word for a password.
    fn credentials(&self) -> usize {
        let text = self.text.to_ascii_lowercase();
        let words = match self.key {
            None => text.matches("pass").count() + text.matches("pwd").count(),
            Some(_) => 0,
        };
        urls_with_login(&text)
            .max(words)
            .max(usize::from(self.is_password_like()))
    }

    /// It stands where an access key would.
    fn is_named_key(&self) -> bool {
        const WORDS: [&str; 3] = ["accesskey", "access_key", "secretkey"];
        let key = self.key();
        WORDS.iter().any(|w| key.contains(w))
    }

    fn may_be_key(&self) -> bool {
        self.text.chars().count() >= ACCESS_KEY_SECRET
    }

    /// The text may be a password or an access key by where it stands: under a key that says so, or
    /// after a word or in a URL that does.
    fn is_password_like(&self) -> bool {
        const WORDS: [&str; 5] = ["pass", "pwd", "accesskey", "access_key", "secretkey"];
        let key = self.key();
        let text = self.text.to_ascii_lowercase();
        key == "pw"
            || key.ends_with("_pw")
            || WORDS.iter().any(|w| key.contains(w))
            || urls_with_login(&text) > 0
            || (self.key.is_none() && WORDS.iter().any(|w| text.contains(w)))
    }

    /// The texts it may be compared as: itself, with its percent-encoding undone, and with its escapes
    /// undone.
    fn forms(&self) -> Vec<String> {
        let mut out = vec![self.text.clone()];
        for plain in [percent_decoded(&self.text), unescaped(&self.text)] {
            if plain != self.text {
                out.push(plain);
            }
        }
        out
    }

    /// It is `credential`, or a longer text that holds it.
    fn holds(&self, credential: &str) -> bool {
        self.forms().iter().any(|t| {
            t == credential || (credential.chars().count() >= SHORTEST && t.contains(credential))
        })
    }

    /// Whether it is or holds a password of Google Cloud, which may have any length: `true` when it
    /// stands there as a word, `false` when it is a part of one.
    fn shows(&self, password: &str) -> Option<bool> {
        let mut forms = self.forms();
        let decoded = base64_bytes(&self.text).and_then(|b| String::from_utf8(b).ok());
        forms.extend(decoded);
        let word = |t: &String| {
            t.match_indices(password).any(|(at, _)| {
                let before = t[..at].chars().next_back();
                let after = t[at + password.len()..].chars().next();
                ![before, after]
                    .iter()
                    .flatten()
                    .any(|c| c.is_alphanumeric())
            })
        };
        // A word too short for [`coded_parts`] may be the Base64 of a short password.
        let is_code = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_');
        let coded = password.len() < SHORTEST
            && (self.text.split(|c| !is_code(c)))
                .any(|w| base64_bytes(w).is_some_and(|b| b == password.as_bytes()));
        if coded || forms.iter().any(word) {
            return Some(true);
        }
        forms.iter().any(|t| t.contains(password)).then_some(false)
    }

    /// It may be a password the state does not give.
    fn may_be_password(&self) -> bool {
        self.text.chars().count() >= SHORTEST && self.is_no_other()
    }

    /// Its key is not one of something else than a password.
    fn is_no_other(&self) -> bool {
        !NO_PASSWORD.contains(&self.key().as_str())
    }
}

/// The URLs of a text that hold a user and a password.
fn urls_with_login(text: &str) -> usize {
    let rests = text.split("://").skip(1);
    rests
        .filter(|rest| {
            let front = rest.split(['/', '?', ' ', '\n']).next().unwrap_or_default();
            front
                .rsplit_once('@')
                .is_some_and(|(user, _)| user.contains(':'))
        })
        .count()
}

/// The leaves of a value being read.
#[derive(Default)]
struct Leaves {
    objects: usize,
    out: Vec<Leaf>,
    /// Nobody says that a text of it is JSON: one that looks like it may be a script.
    plain: bool,
    /// A part of it is compressed.
    packed: bool,
}

/// The leaves of a value, and whether it is read whole: not when it looks like JSON and is not.
fn leaves(text: &str) -> (Leaves, bool) {
    let mut to = Leaves::default();
    let whole = read_text(text, None, 0, 0, &mut to);
    (to, whole)
}

/// Reads a text, and what is encoded in it. False when a part looks like JSON and is not.
fn read_text(text: &str, key: Option<&str>, object: usize, depth: usize, to: &mut Leaves) -> bool {
    let trimmed = text.trim_start();
    if trimmed.starts_with(['{', '[', '"']) && depth < 8 {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::String(s)) if s == text => {}
            Ok(v) => return read_value(&v, key, object, depth + 1, to),
            Err(_) if key.is_none() && !to.plain => return false,
            // A password may start with any character.
            Err(_) => {}
        }
    }
    if let Some(lines) = settings(text) {
        let mut whole = true;
        let mut mine = 0;
        for line in lines {
            match line {
                Some((k, v)) if mine > 0 => whole &= read_text(v, Some(k), mine, depth + 1, to),
                // A section, or the first line.
                line => {
                    to.objects += 1;
                    mine = to.objects;
                    if let Some((k, v)) = line {
                        whole &= read_text(v, Some(k), mine, depth + 1, to);
                    }
                }
            }
        }
        return whole;
    }
    let mut whole = true;
    if let Some(inner) = base64_decoded(text).filter(|_| depth < 8) {
        let inner_key = key.unwrap_or_default();
        whole = read_text(&inner, Some(inner_key), object, depth + 1, to);
    } else if depth < 8 {
        for v in objects_in(text) {
            read_value(&v, None, object, depth + 1, to);
        }
        to.packed |= is_packed(text);
        for part in coded_parts(text) {
            if is_packed(&part) {
                to.packed = true;
            } else if let Some(inner) = base64_decoded(&part) {
                read_text(&inner, Some(key.unwrap_or_default()), object, depth + 1, to);
            }
        }
    }
    to.out.push(Leaf {
        object,
        key: key.map(str::to_string),
        text: text.to_string(),
    });
    whole
}

/// The lines of a text that is a file of settings, each `KEY=value` or `key: value`, and `None` for
/// the head of a section. A text of one line is none: a password may look like one.
fn settings(text: &str) -> Option<Vec<Option<(&str, &str)>>> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(['#', ';']))
        .collect();
    if text.trim().lines().count() < 2 {
        return None;
    }
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let read = |line: &'_ str| -> Option<Option<(usize, usize)>> {
        if line.starts_with('[') && line.ends_with(']') {
            return Some(None);
        }
        let start = line.strip_prefix("export ").map_or(0, |_| "export ".len());
        let at = start + line[start..].find(['=', ':'])?;
        let key = line[start..at].trim();
        // `scheme://` is a URL, not a key.
        let url = line[at..].starts_with("://");
        (!key.is_empty() && key.chars().all(part) && !url).then_some(Some((start, at)))
    };
    lines
        .into_iter()
        .map(|line| {
            Some(read(line)?.map(|(start, at)| {
                let value = line[at + 1..].trim();
                let bare = ['"', '\'']
                    .iter()
                    .find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q));
                (line[start..at].trim(), bare.unwrap_or(value))
            }))
        })
        .collect()
}

/// The JSON objects in a text: a command line or a script may have a file of credentials in it.
fn objects_in(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut from = 0;
    for (at, _) in text.match_indices('{').take(200) {
        if at < from {
            continue;
        }
        let mut found = serde_json::Deserializer::from_str(&text[at..]).into_iter::<Value>();
        if let Some(Ok(v @ Value::Object(_))) = found.next() {
            from = at + found.byte_offset();
            out.push(v);
        }
    }
    out
}

/// The parts of a text that may be Base64: each word of it, and the words of lines that follow each other.
fn coded_parts(text: &str) -> Vec<String> {
    let coded = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_');
    let mut out: Vec<String> = Vec::new();
    let plain = unescaped(text);
    for text in [text, &plain]
        .into_iter()
        .take(1 + usize::from(plain != text))
    {
        let mut words: Vec<&str> = Vec::new();
        let mut rest = text;
        while let Some(at) = rest.find(coded) {
            let (between, from) = rest.split_at(at);
            if !(between.contains('\n') && between.trim().is_empty()) {
                joined_lines(&words, &mut out);
                words.clear();
            }
            let (word, more) = from.split_at(from.find(|c| !coded(c)).unwrap_or(from.len()));
            if word.len() >= SHORTEST && word.len() < text.trim().len() {
                out.push(word.to_string());
            }
            words.push(word);
            rest = more;
        }
        joined_lines(&words, &mut out);
    }
    out
}

/// The files that lines of Base64 may be. The lines of one have one width, and the last may be shorter. What a
/// shell or a message puts around them, as the `EOF` of a here document, may look like one more line.
fn joined_lines(lines: &[&str], out: &mut Vec<String>) {
    if lines.len() > 1 {
        out.push(lines.concat());
    }
    let mut rest = lines;
    while let Some(first) = rest.first() {
        let is_full = |l: &&&str| l.len() == first.len();
        let (full, more) = rest.split_at(rest.iter().take_while(is_full).count());
        if full.len() > 1 {
            out.push(full.concat());
        }
        if let Some(last) = more.first().filter(|l| l.len() < first.len()) {
            out.push(full.concat() + last);
        }
        rest = more;
    }
}

/// It encodes what gzip writes: "ID1 = 31 (0x1f), ID2 = 139 (0x8b)" (RFC 1952).
fn is_packed(text: &str) -> bool {
    text.trim().starts_with("H4sI") && base64_bytes(text).is_some_and(|b| b.starts_with(&[31, 139]))
}

fn read_value(
    value: &Value,
    key: Option<&str>,
    object: usize,
    depth: usize,
    to: &mut Leaves,
) -> bool {
    match value {
        Value::String(s) => read_text(s, key, object, depth, to),
        Value::Number(n) => {
            to.out.push(Leaf {
                object,
                key: key.map(str::to_string),
                text: n.to_string(),
            });
            true
        }
        // Every part is read, whatever another one is.
        Value::Array(list) => {
            let mut whole = true;
            for v in list {
                whole &= read_value(v, key, object, depth, to);
            }
            whole
        }
        Value::Object(map) => {
            to.objects += 1;
            let mine = to.objects;
            let mut whole = true;
            for (k, v) in map {
                whole &= read_value(v, Some(k), mine, depth, to);
            }
            whole
        }
        Value::Bool(_) | Value::Null => true,
    }
}

/// The text without the backslashes that JSON, a shell or YAML put before a character.
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let code: String = chars.clone().take(4).collect();
                let read = u32::from_str_radix(&code, 16).ok().and_then(char::from_u32);
                match read.filter(|_| code.len() == 4) {
                    Some(c) => {
                        out.push(c);
                        chars.nth(3);
                    }
                    None => out.push('u'),
                }
            }
            Some(c) => out.push(c),
            None => out.push('\\'),
        }
    }
    out
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |b: Option<&u8>| (*b? as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
            (b'%', Some(a), Some(b)) => {
                out.push(a * 16 + b);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// The text a Base64 text encodes, when it is one and encodes a printable text.
fn base64_decoded(text: &str) -> Option<String> {
    if text.trim().trim_end_matches('=').len() < SHORTEST {
        return None;
    }
    let text = String::from_utf8(base64_bytes(text)?).ok()?;
    let printable = |c: char| !c.is_control() || c.is_ascii_whitespace();
    (!text.is_empty() && text.chars().all(printable)).then_some(text)
}

/// The bytes a Base64 text encodes.
pub(super) fn base64_bytes(text: &str) -> Option<Vec<u8>> {
    let body = text.trim().trim_end_matches('=');
    let (mut bits, mut n, mut out) = (0u32, 0, Vec::new());
    for b in body.bytes().filter(|b| !matches!(b, b'\n' | b'\r')) {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    Some(out)
}

// ---- the logins of the state -----------------------------------------------------------------------

/// A database whose login a secret may hold.
struct Database<'a> {
    r: &'a Resource,
    /// The names it answers to: its own, its members', its proxies', and the records that point at
    /// one of them.
    hosts: BTreeSet<String>,
    /// The identifiers whose addresses the state does not give.
    bare: BTreeSet<String>,
    identifiers: BTreeSet<String>,
    /// The passwords of its users that the state gives.
    passwords: Vec<&'a str>,
    /// It has a password the state does not give.
    open: bool,
    /// RDS keeps the master password in a secret of its own.
    managed: bool,
    /// The database whose users it has: the source of a replica.
    same: usize,
    /// The databases it was restored from, or may be a replica of: it may have their logins.
    restored: Vec<usize>,
    /// An instance of Cloud SQL.
    google: bool,
}

impl Database<'_> {
    /// `text`, in lower case, holds an address of it.
    fn is_at(&self, text: &str) -> bool {
        let bare = |id: &String| match self.google {
            true => has_connection(text, id),
            false => has_rds_host(text, id),
        };
        self.hosts.iter().any(|h| has_host(text, h)) || self.bare.iter().any(bare)
    }
}

/// What the state knows a value may be compared with.
struct Known<'a> {
    dbs: Vec<Database<'a>>,
    keys: Vec<Key<'a>>,
    /// The service accounts by email.
    accounts: Vec<(&'a str, Login)>,
}

/// A credential in the state of who is no database: an IAM user, a service account.
struct Key<'a> {
    of: Login,
    /// The resource of a key whose user is one of several of the name, for all the state shows.
    unplaced: Option<&'a Address>,
    id: Option<&'a str>,
    /// The texts that are it; none where the state does not give it.
    secrets: Vec<Cow<'a, str>>,
    /// What a note calls it, when it is a key, whose secret has one length; a console password is none.
    word: Option<&'static str>,
}

fn host(text: &str) -> String {
    let text = text.trim().trim_end_matches('.').to_ascii_lowercase();
    match text.rsplit_once(':') {
        Some((front, port)) if port.bytes().all(|b| b.is_ascii_digit()) => front.to_string(),
        _ => text,
    }
}

/// `name` stands in `text` as a whole host name.
fn has_host(text: &str, name: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = &text[at + name.len()..];
        let more = after.strip_prefix('.').unwrap_or(after);
        !before.is_some_and(|c| part(c) || c == '.')
            && !after.starts_with(part)
            && !(after.starts_with('.') && more.starts_with(part))
    })
}

/// `text` holds an address RDS gives something named `id`.
fn has_rds_host(text: &str, id: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    let front = format!("{id}.");
    text.match_indices(&front).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let name: String = text[at..].chars().take_while(|c| part(*c)).collect();
        !before.is_some_and(part) && name.contains(".rds.amazonaws.com")
    })
}

/// `text` holds a connection name of Cloud SQL that ends in `end`.
fn has_connection(text: &str, end: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-';
    text.match_indices(end)
        .any(|(at, _)| !text[at + end.len()..].starts_with(part))
}

/// Gives the databases of each pair one set of users.
fn join(dbs: &mut [Database<'_>], pairs: &[(usize, usize)]) {
    for _ in 0..dbs.len() {
        for &(a, b) in pairs {
            let low = dbs[a].same.min(dbs[b].same);
            dbs[a].same = low;
            dbs[b].same = low;
        }
    }
}

fn databases<'a>(ids: &Ids<'a>) -> Vec<Database<'a>> {
    let found = ids.of_types(&DATABASES);
    let all = &found;
    let identifier = |r: &'a Resource| {
        let key = if r.tf_type == "aws_db_instance" {
            "identifier"
        } else {
            "cluster_identifier"
        };
        r.attrs.text(key)
    };
    // An ARN names one database. An identifier or an id names the one of the Region and the account of
    // `by`, which writes it, or where none is there, each that has it: a name is one only in its Region.
    let named = |reference: Option<&str>, by: &Resource| -> Vec<usize> {
        let Some(reference) = reference else {
            return Vec::new();
        };
        let found: Vec<usize> = (0..all.len())
            .filter(|&i| [identifier(all[i]), all[i].arn(), all[i].id()].contains(&Some(reference)))
            .collect();
        let near = |&i: &usize| match (region_and_account(all[i]), region_and_account(by)) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        match found.iter().copied().filter(near).collect::<Vec<_>>() {
            here if here.is_empty() || reference.starts_with("arn:") => found,
            here => here,
        }
    };
    let mut out: Vec<Database<'a>> = Vec::new();
    for (i, &r) in all.iter().enumerate() {
        let mut parts: Vec<(&Resource, Option<&str>)> = vec![(r, identifier(r))];
        if r.tf_type == "aws_rds_cluster" {
            for m in ids.of_type("aws_rds_cluster_instance") {
                if named(m.attrs.text("cluster_identifier"), m).contains(&i) {
                    parts.push((m, m.attrs.text("identifier")));
                }
            }
            for e in ids.of_type("aws_rds_cluster_endpoint") {
                if named(e.attrs.text("cluster_identifier"), e).contains(&i) {
                    parts.push((e, e.attrs.text("cluster_endpoint_identifier")));
                }
            }
        }
        let (mut hosts, mut bare) = (BTreeSet::new(), BTreeSet::new());
        for (part, id) in &parts {
            let known: Vec<String> = ["address", "endpoint", "reader_endpoint"]
                .iter()
                .filter_map(|k| part.attrs.text(k))
                .map(host)
                .collect();
            if known.is_empty() {
                bare.extend(id.map(str::to_ascii_lowercase));
            }
            hosts.extend(known);
        }
        let restored = r
            .attrs
            .blocks("restore_to_point_in_time")
            .iter()
            .flat_map(|b| {
                [
                    b.text("source_db_instance_identifier"),
                    b.text("source_cluster_identifier"),
                    b.text("source_dbi_resource_id"),
                    b.text("source_cluster_resource_id"),
                    b.text("source_db_instance_automated_backups_arn"),
                ]
            })
            .chain([snapshot_source(ids, r)])
            .flat_map(|reference| {
                let by_resource = (0..all.len()).filter(move |&i| {
                    reference.is_some()
                        && [
                            all[i].attrs.text("resource_id"),
                            all[i].attrs.text("cluster_resource_id"),
                        ]
                        .contains(&reference)
                });
                named(reference, r).into_iter().chain(by_resource)
            })
            .filter(|&s| s != i)
            .collect();
        let password = r
            .attrs
            .text("password")
            .or_else(|| r.attrs.text("master_password"));
        out.push(Database {
            r,
            hosts,
            bare,
            identifiers: parts
                .iter()
                .filter_map(|(_, id)| id.map(str::to_ascii_lowercase))
                .collect(),
            passwords: password.into_iter().collect(),
            open: password.is_none(),
            managed: r.attrs.flag("manage_master_user_password") == Some(true)
                || !r.attrs.blocks("master_user_secret").is_empty(),
            same: i,
            restored,
            google: false,
        });
    }
    // A replica has its source's users; the clusters of a global database are one.
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (i, r) in all.iter().enumerate() {
        for key in ["replicate_source_db", "replication_source_identifier"] {
            let sources = named(r.attrs.text(key), r);
            match sources[..] {
                [source] => pairs.push((i, source)),
                // It is one of them, and nothing says which: each may share its logins with it.
                _ => {
                    for source in sources {
                        out[i].restored.push(source);
                        out[source].restored.push(i);
                    }
                }
            }
        }
        if let Some(global) = r.attrs.text("global_cluster_identifier") {
            let same = |x: &&Resource| x.attrs.text("global_cluster_identifier") == Some(global);
            pairs.extend((0..i).filter(|&j| same(&all[j])).map(|j| (i, j)));
        }
    }
    join(&mut out, &pairs);
    add_aliases(ids, &mut out);
    out
}

/// The database a snapshot of the state is of, when `r` was restored from it.
fn snapshot_source<'a>(ids: &Ids<'a>, r: &Resource) -> Option<&'a str> {
    let from = r.attrs.text("snapshot_identifier")?;
    let of = |ty: &str, id: &str, arn: &str, source: &str| {
        ids.of_type(ty)
            .iter()
            .find(|s| [s.id(), s.attrs.text(id), s.attrs.text(arn)].contains(&Some(from)))
            .and_then(|s| s.attrs.text(source))
    };
    of(
        "aws_db_snapshot",
        "db_snapshot_identifier",
        "db_snapshot_arn",
        "db_instance_identifier",
    )
    .or_else(|| {
        of(
            "aws_db_cluster_snapshot",
            "db_cluster_snapshot_identifier",
            "db_cluster_snapshot_arn",
            "db_cluster_identifier",
        )
    })
}

/// The proxy endpoints and the DNS records of the state that lead to each database.
fn add_aliases(ids: &Ids<'_>, dbs: &mut [Database<'_>]) {
    for proxy in ids.of_type("aws_db_proxy") {
        let endpoints = ids
            .of_type("aws_db_proxy_endpoint")
            .iter()
            .filter(|e| is_same_proxy(e, proxy))
            .chain([proxy])
            .filter_map(|e| e.attrs.text("endpoint"))
            .map(host)
            .collect::<Vec<_>>();
        let (targets, _) = targets_of(ids, proxy, dbs);
        for i in targets {
            dbs[i].hosts.extend(endpoints.iter().cloned());
        }
    }
    // A record may point at another record.
    for _ in 0..4 {
        for record in ids.of_type("aws_route53_record") {
            let mut to: Vec<String> = record
                .attrs
                .texts("records")
                .into_iter()
                .map(host)
                .collect();
            let aliases = record.attrs.blocks("alias");
            to.extend(aliases.iter().filter_map(|a| a.text("name")).map(host));
            let names = ["fqdn", "name"].map(|k| record.attrs.text(k).map(host));
            for db in dbs.iter_mut() {
                let leads = |t: &String| {
                    let bare = || db.bare.iter().any(|id| has_rds_host(t, id));
                    db.hosts.contains(t) || (!db.google && bare())
                };
                if to.iter().any(leads) {
                    db.hosts.extend(names.iter().flatten().cloned());
                }
            }
        }
    }
}

fn is_same_proxy(part: &Resource, proxy: &Resource) -> bool {
    let name = proxy.attrs.text("name").or(proxy.id());
    let regions = [part.attrs.text("region"), proxy.attrs.text("region")];
    let apart = matches!(regions, [Some(a), Some(b)] if a != b);
    name.is_some() && part.attrs.text("db_proxy_name") == name && !apart
}

/// The Region and the account the ARN of `r` names.
fn region_and_account(r: &Resource) -> Option<(&str, &str)> {
    let mut parts = r.arn()?.split(':').skip(3);
    Some((parts.next()?, parts.next()?))
}

/// The databases the proxy leads to, and whether the state shows them all.
fn targets_of(ids: &Ids<'_>, proxy: &Resource, dbs: &[Database<'_>]) -> (BTreeSet<usize>, bool) {
    let mut out = BTreeSet::new();
    let mut whole = true;
    let mut some = false;
    for t in ids.of_type("aws_db_proxy_target") {
        if !is_same_proxy(t, proxy) {
            continue;
        }
        some = true;
        let id = ["db_instance_identifier", "db_cluster_identifier"]
            .iter()
            .find_map(|k| t.attrs.text(k))
            .map(str::to_ascii_lowercase);
        let found: Vec<usize> = (0..dbs.len())
            .filter(|&i| {
                id.as_ref()
                    .is_some_and(|id| dbs[i].identifiers.contains(id))
            })
            // One identifier may be used in each region of each account.
            .filter(
                |&i| match (region_and_account(dbs[i].r), region_and_account(proxy)) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                },
            )
            .collect();
        whole &= !found.is_empty();
        out.extend(found);
    }
    (out, whole && some)
}

fn user_keys<'a>(ids: &'a Ids<'a>) -> Vec<Key<'a>> {
    let names = Names::new(ids);
    let mut out = Vec::new();
    for (ty, secret, access_key) in [
        ("aws_iam_access_key", "secret", true),
        ("aws_iam_user_login_profile", "password", false),
    ] {
        for k in ids.of_type(ty) {
            let every = ids.of_type("aws_iam_user").iter();
            let users = match k.attrs.text("user") {
                None => every
                    .map(|what| On {
                        what: *what,
                        sure: true,
                    })
                    .collect(),
                Some(_) => names.users_of(k),
            };
            out.extend(users.into_iter().map(|On { what: u, sure }| Key {
                of: Login::User(u.address.clone()),
                unplaced: (!sure).then_some(&k.address),
                id: k.id().filter(|i| access_key && i.len() >= 16),
                secrets: k.attrs.text(secret).map(Cow::from).into_iter().collect(),
                word: access_key.then_some("the access key of"),
            }));
        }
    }
    out
}

// ---- the evidence ------------------------------------------------------------------------------------

/// What each secret of the state unlocks, by the table of Decision 9.
pub(super) fn unlocks(ids: &Ids<'_>, given: Vec<Given<'_>>) -> Unlocks {
    let aws = ids.of_type("aws_secretsmanager_secret");
    let google = ids.of_types(&gcp_names::SECRETS);
    let mut out = Unlocks::default();
    if aws.is_empty() && google.is_empty() && given.is_empty() {
        return out;
    }
    let known = known(ids);
    let Known { dbs, keys, .. } = &known;
    let secrets: Vec<&Resource> = aws.iter().chain(&google).copied().collect();
    // By secret: the databases and the users the state shows, and whether it proves the place of
    // their own credential, not of another user's of the same database.
    let mut found: Vec<Finding> = aws.iter().map(|s| look(ids, s, &known)).collect();
    found.extend(google.iter().map(|s| google::look(ids, s, &known)));
    for proxy in ids.of_type("aws_db_proxy") {
        let auths = proxy.attrs.blocks("auth");
        let (targets, whole) = targets_of(ids, proxy, dbs);
        for (s, f) in secrets.iter().zip(&mut found) {
            let arns = auths.iter().filter_map(|a| a.text("secret_arn"));
            let named = arns.map(|a| is_named(s, a));
            let unsaid = s.attrs.text(MADE_FOR) == Some(proxy.address.as_str());
            if f.managed || !(unsaid || named.into_iter().any(|n| n)) {
                continue;
            }
            f.holds.extend(targets.iter().copied());
            f.explained = true;
            if !whole {
                f.all = true;
                f.why.insert(format!(
                    "{} uses it, and the state does not show every target of that proxy",
                    proxy.address
                ));
            }
        }
        if !whole && !auths.is_empty() {
            out.notes.push((
                proxy.address.clone(),
                "the state does not show every target of it, so what its secrets open is not \
                 known"
                    .to_string(),
            ));
        }
    }
    // The databases and the keys whose every credential is in some secret of one cloud: a copy of it in
    // the other says nothing of the secrets there.
    let settled = |google: bool| -> (BTreeSet<usize>, BTreeSet<usize>) {
        let of = || found.iter().filter(|f| f.google == google);
        let places: BTreeSet<(usize, usize)> = of().flat_map(|f| f.places.clone()).collect();
        let whole = |i: usize| {
            let db = &dbs[i];
            let mut each = 0..db.passwords.len();
            db.managed || (!db.open && each.all(|n| places.contains(&(i, n))))
        };
        let mut placed: BTreeSet<usize> = (0..dbs.len()).filter(|&i| whole(i)).collect();
        let groups: BTreeSet<usize> = placed.iter().map(|&i| dbs[i].same).collect();
        placed.extend((0..dbs.len()).filter(|&i| groups.contains(&dbs[i].same)));
        (placed, of().flat_map(|f| f.keys.clone()).collect())
    };
    let by_cloud = [settled(false), settled(true)];
    // Whom a key made outside Terraform may be of.
    let mut people: BTreeSet<Login> = known.accounts.iter().map(|(_, l)| l.clone()).collect();
    let users = ids.of_type("aws_iam_user").iter();
    people.extend(users.map(|u| Login::User(u.address.clone())));
    let who = Who {
        people: &people,
        users: ids.of_type("aws_iam_user"),
    };
    for (s, f) in secrets.iter().zip(found) {
        let settled = &by_cloud[usize::from(f.google)];
        let (held, _) = hold(f, &known, settled, &who);
        out.secrets.insert(s.address.clone(), held);
    }
    // An environment proves the place of no credential: whoever put one there may have put it elsewhere.
    let some = !dbs.is_empty() || !keys.is_empty();
    let has_source = [false, true].map(|google| super::code::has_source(ids, google));
    for g in given {
        let settled = &by_cloud[usize::from(g.google)];
        let look = |lacks: &BTreeSet<String>, inside: bool| {
            let mut f = Finding {
                google: g.google,
                plain: true,
                ..Finding::default()
            };
            lacks.iter().for_each(|l| f.unknown(l));
            for p in g.pieces.iter().filter(|p| p.shown || inside) {
                read_given(&mut f, p, &known);
            }
            let unread = if f.unknown {
                f.why.clone()
            } else {
                BTreeSet::new()
            };
            let (held, remarks) = hold(f, &known, settled, &who);
            (held, remarks, unread)
        };
        let (shown, more, _) = look(&g.lacks, false);
        let (inside, remarks, unread) = look(&g.lacks_inside, true);
        let mut notes = g.notes;
        // Whoever is inside may hold more, by a value that is for nobody else.
        let more = more.difference(&remarks);
        notes.extend(more.map(|n| format!("for whoever may read its settings, {n}")));
        notes.extend(remarks.iter().cloned());
        if some && !unread.is_empty() && inside.assumed.is_empty() {
            let lacks: Vec<&str> = unread.iter().map(String::as_str).collect();
            notes.push(format!(
                "what it is given is not all read: {}",
                lacks.join("; ")
            ));
        }
        // What names code matters where the state holds something to take it from.
        let source = has_source[usize::from(g.google)];
        let unsaid = g
            .unsaid
            .into_iter()
            .filter(|(_, code)| some || (*code && source));
        let what: Vec<String> = unsaid.map(|(what, _)| what).collect();
        if !what.is_empty() {
            notes.push(format!(
                "the state gives null for {}, as the provider also writes what is not set; it is read as \
                 giving nothing",
                joined(&what, "and")
            ));
        }
        out.given.push(Plain {
            of: g.of.clone(),
            shown,
            inside,
            secrets: g.secrets.into_iter().map(|(s, p)| (s.clone(), p)).collect(),
            beside: g.beside.into_iter().cloned().collect(),
            notes,
        });
    }
    out
}

/// Who a key that the state does not hold may be of.
struct Who<'a> {
    people: &'a BTreeSet<Login>,
    users: &'a [&'a Resource],
}

/// What a finding lets one hold, by the databases and the keys whose every credential is placed elsewhere, and
/// what else a note says of it.
fn hold(
    f: Finding,
    known: &Known<'_>,
    (placed, keyed): &(BTreeSet<usize>, BTreeSet<usize>),
    who: &Who<'_>,
) -> (Held, BTreeSet<String>) {
    let Known { dbs, keys, .. } = known;
    let login = |i: usize| Login::Database(dbs[i].r.address.clone());
    let mut remarks = f.remarks.clone();
    let mut held = Held::default();
    // A replica has the users of its source.
    let same: BTreeSet<usize> = f.holds.iter().map(|&i| dbs[i].same).collect();
    let holds: BTreeSet<usize> = (0..dbs.len())
        .filter(|&i| same.contains(&dbs[i].same))
        .collect();
    held.proven.extend(holds.iter().map(|&i| login(i)));
    let shown = f.keys.iter().filter(|&&k| keys[k].unplaced.is_none());
    held.proven.extend(shown.map(|&k| keys[k].of.clone()));
    let any = f.unknown && !f.explained;
    let unknown = f.all || any;
    let mut why = f.why;
    let mut assumed: BTreeSet<Login> = f.likely;
    for &k in &f.keys {
        if let Some(of) = keys[k].unplaced {
            why.insert(format!("the state does not show which user {of} is of"));
            assumed.insert(keys[k].of.clone());
        }
    }
    let open = (0..dbs.len())
        .filter(|&i| (f.all && dbs[i].google == f.google) || (any && !placed.contains(&i)));
    assumed.extend(open.map(login));
    for &i in &f.maybe {
        why.insert(format!(
            "it may hold a password of {} as a part of another text",
            dbs[i].r.address
        ));
        assumed.insert(login(i));
    }
    if f.signer {
        assumed.extend(google::signers(known));
    }
    if any {
        let open = (0..keys.len()).filter(|k| !keyed.contains(k));
        assumed.extend(open.map(|k| keys[k].of.clone()));
    }
    if f.somebody {
        assumed.extend(who.users.iter().map(|u| Login::User(u.address.clone())));
    }
    // A credential the state does not give cannot be told from a text of the value.
    if !unknown {
        for i in (0..dbs.len()).filter(|i| dbs[*i].open && !placed.contains(i)) {
            let (may_be, word) = match dbs[i].google {
                true => (f.may_be_short, "a password"),
                false => (f.may_be_password, "the password"),
            };
            if !may_be {
                continue;
            }
            why.insert(format!(
                "{word} of {} is not in the state, so the value cannot be compared with it",
                dbs[i].r.address
            ));
            assumed.insert(login(i));
        }
    }
    if f.may_be_key && !unknown {
        for k in keys.iter().filter(|k| k.secrets.is_empty()) {
            let Some(word) = k.word else {
                continue;
            };
            let what = match &k.of {
                of @ Login::Signing(_) => of.label(),
                of => format!("{word} {}", of.label()),
            };
            why.insert(format!(
                "{what} is not in the state, so the value cannot be compared with it"
            ));
            assumed.insert(k.of.clone());
        }
    }
    // A password of Google Cloud may have any length.
    let may_open = |i: usize| {
        let some = if dbs[i].google { f.short } else { f.texts };
        some && dbs[i].open && !placed.contains(&i)
    };
    for &i in &f.addressed {
        let address = &dbs[i].r.address;
        if may_open(i) {
            why.insert(format!(
                "it names the address of {address}, whose password is not in the state"
            ));
            assumed.insert(login(i));
        } else {
            remarks.insert(format!(
                "it names the address of {address}, and no password of it that the state gives; one of a \
                 user that is in no state is not read"
            ));
        }
    }
    if f.plain && !unknown {
        let open = (0..dbs.len()).filter(|&i| may_open(i));
        let mut lacks: Vec<String> = open
            .map(login)
            .filter(|l| !held.proven.contains(l) && !assumed.contains(l))
            .map(|l| l.label())
            .collect();
        let keys = keys.iter().filter(|k| f.long && k.secrets.is_empty());
        let keys = keys.filter(|k| k.word.is_some() && !assumed.contains(&k.of));
        lacks.extend(keys.map(|k| format!("a key of {}", k.of.label())));
        lacks.dedup();
        if !lacks.is_empty() {
            remarks.insert(format!(
                "the state does not give the value of {}, so what it is given cannot be compared with it, \
                 and is read as holding none",
                lacks.join(", ")
            ));
        }
    }
    // A restored copy keeps the logins of what it was restored from until someone changes them.
    for _ in 0..dbs.len() {
        for (i, db) in dbs.iter().enumerate() {
            let from = db
                .restored
                .iter()
                .find(|&&s| held.proven.contains(&login(s)) || assumed.contains(&login(s)));
            if let Some(&s) = from {
                if !held.proven.contains(&login(i)) && assumed.insert(login(i)) {
                    why.insert(format!(
                        "{} was restored or replicated from {}, or the other way round, and may have its \
                         logins",
                        db.r.address, dbs[s].r.address
                    ));
                }
            }
        }
    }
    assumed.retain(|l| !held.proven.contains(l));
    if !assumed.is_empty() {
        held.assumed = assumed;
        held.why = why;
    }
    let is_held = |l: &Login| held.proven.contains(l) || held.assumed.contains(l);
    let some_person = who.people.iter().any(|l| !is_held(l));
    held.unseen = if f.managed {
        None
    } else if any {
        some_person.then_some(
            "a key made outside Terraform is in no state, so whoever reads the secret is not read as \
             holding one",
        )
    } else {
        let some_database = (0..dbs.len()).any(|i| !is_held(&login(i)));
        (some_person || some_database).then_some(
            "a version added to it outside Terraform is in no state, so what only such a version holds \
             is not read",
        )
    };
    (held, remarks)
}

/// Every credential and every address of the state.
fn known<'a>(ids: &'a Ids<'a>) -> Known<'a> {
    let mut dbs = databases(ids);
    let more = google::databases(ids, dbs.len());
    if !more.is_empty() {
        dbs.extend(more);
        add_aliases(ids, &mut dbs);
    }
    google::add_aliases(ids, &mut dbs);
    let accounts = google::accounts(ids);
    let mut keys = user_keys(ids);
    keys.extend(google::keys(ids, &accounts));
    Known {
        dbs,
        keys,
        accounts,
    }
}

/// What one secret shows on its own.
#[derive(Default)]
struct Finding {
    /// It is a secret of Google Cloud.
    google: bool,
    /// The databases it holds a login of, and which of their passwords the state gives it holds.
    holds: BTreeSet<usize>,
    places: BTreeSet<(usize, usize)>,
    /// The databases of which a text of it holds a password as a part of a word.
    maybe: BTreeSet<usize>,
    /// The other credentials it holds.
    keys: BTreeSet<usize>,
    /// Those it names, and the state does not give.
    likely: BTreeSet<Login>,
    /// The state does not show what it holds.
    unknown: bool,
    /// It holds a login of some database of its cloud, whichever.
    all: bool,
    /// It holds an access key of no resource of the state, so of some user.
    somebody: bool,
    /// It holds a signing key of no resource of the state, so of some service account.
    signer: bool,
    /// What its value holds is a login found by another way than its password.
    explained: bool,
    /// RDS, or the managed rotation of Google Cloud, writes it.
    managed: bool,
    may_be_password: bool,
    /// The same for a password of any length.
    may_be_short: bool,
    may_be_key: bool,
    /// It is what a component is given, which is no store of credentials: an address or the id of a key in it
    /// says nothing alone.
    plain: bool,
    /// The databases whose address it names.
    addressed: BTreeSet<usize>,
    /// It has a text that nothing explains, and one as long as the shortest password of RDS.
    short: bool,
    texts: bool,
    /// A text of it is as long as the secret of a key.
    long: bool,
    /// What a note says of it that gives nothing.
    remarks: BTreeSet<String>,
    why: BTreeSet<String>,
}

impl Finding {
    fn unknown(&mut self, why: &str) {
        self.unknown = true;
        self.why.insert(why.to_string());
    }
}

/// Compares a value, whatever it is.
fn read_payload(f: &mut Finding, text: &str, known: &Known<'_>) {
    let (found, whole) = leaves(text);
    if found.packed {
        f.unknown(PACKED);
    }
    if whole {
        return compare(f, &found.out, known);
    }
    let mut words = Leaves {
        plain: true,
        ..Leaves::default()
    };
    read_text(text, None, 0, 0, &mut words);
    if words.packed {
        f.unknown(PACKED);
    }
    compare(f, &words.out, known);
    f.unknown("its value looks like JSON and is not");
}

const PACKED: &str = "a part of it is compressed";

/// Compares what a component is given in plain text: values that stand together.
fn read_given(f: &mut Finding, piece: &Piece, known: &Known<'_>) {
    let mut found = Leaves {
        plain: true,
        ..Leaves::default()
    };
    read_value(&piece.value, None, 0, 0, &mut found);
    if found.packed {
        f.unknown(PACKED);
    }
    compare(f, &found.out, known);
}

fn look(ids: &Ids<'_>, s: &Resource, known: &Known<'_>) -> Finding {
    let mut f = Finding::default();
    // RDS writes the secret of a master password, and nobody else does.
    for (i, db) in known.dbs.iter().enumerate() {
        let blocks = db.r.attrs.blocks("master_user_secret");
        let arns: Vec<&str> = blocks.iter().filter_map(|b| b.text("secret_arn")).collect();
        let made = s.attrs.text(MADE_FOR) == Some(db.r.address.as_str());
        if made || (s.arn().is_some() && arns.iter().any(|a| s.arn() == Some(a))) {
            f.managed = true;
            f.holds.insert(i);
        }
    }
    if f.managed {
        return f;
    }
    let mut versions = 0;
    for v in ids.of_type("aws_secretsmanager_secret_version") {
        // One that names no secret, or only a name that several have, may be a version of each, and
        // shows none of them whole.
        let named = !references(v).is_empty();
        if named && !is_version_of(v, s) {
            continue;
        }
        let secrets = ids.of_type("aws_secretsmanager_secret").iter();
        let one = named && secrets.filter(|x| is_version_of(v, x)).count() == 1;
        versions += usize::from(one);
        match v.attrs.text("secret_string") {
            Some(text) => read_payload(&mut f, text, known),
            None if v.attrs.text("secret_binary").is_some() => f.unknown("its value is binary"),
            None => f.unknown("the state does not give its value"),
        }
    }
    if versions == 0 {
        f.unknown("the state has no version of it");
    }
    let rotated = ids
        .of_type("aws_secretsmanager_secret_rotation")
        .iter()
        .any(|r| r.attrs.text("secret_id").is_none_or(|n| is_named(s, n)));
    if rotated || s.attrs.flag("rotation_enabled") == Some(true) {
        f.unknown("it is rotated, so its value is newer than the state's");
    }
    f
}

/// What of an object of a value is found, to tell which other texts of it that explains.
#[derive(Default)]
struct Beside {
    /// The databases a text without a credential names, by the one whose users each has.
    named: BTreeSet<usize>,
    /// Those of which the object holds the master password.
    opened: BTreeSet<usize>,
    /// The keys whose id it holds, and those whose secret it does.
    ids: BTreeSet<usize>,
    secrets: BTreeSet<usize>,
}

/// Compares one value with every credential and every address of the state.
///
/// An address says what one password beside it is for, and the id of a key what one secret beside
/// it is: a value may hold the settings of a whole application.
fn compare(f: &mut Finding, leaves: &[Leaf], known: &Known<'_>) {
    let Known { dbs, keys, .. } = known;
    let mut beside: BTreeMap<usize, Beside> = BTreeMap::new();
    // The texts nothing in themselves explains.
    let mut open: Vec<&Leaf> = Vec::new();
    // The databases whose address a text holds, and whether that text shows a password too.
    let mut addressed: Vec<(usize, bool)> = Vec::new();
    for leaf in leaves {
        let credentials = match f.plain {
            true => urls_with_login(&leaf.text),
            false => leaf.credentials(),
        };
        let object = beside.entry(leaf.object).or_default();
        let (mut named, mut opened) = (BTreeSet::new(), BTreeSet::new());
        for (i, db) in dbs.iter().enumerate() {
            for (n, p) in db.passwords.iter().enumerate() {
                let shown = match db.google {
                    true => leaf.shows(p),
                    false => leaf.holds(p).then_some(true),
                };
                match shown {
                    Some(true) => {
                        f.holds.insert(i);
                        f.places.insert((i, n));
                        opened.insert(db.same);
                    }
                    Some(false) => {
                        f.maybe.insert(i);
                    }
                    None => {}
                }
            }
            let key = leaf.key();
            // Of what compute is given, no name of a variable decides (docs/compute-roles.md, Decision 6).
            let by_id = !f.plain
                && ["dbinstanceidentifier", "dbclusteridentifier"].contains(&key.as_str())
                && db.identifiers.contains(&leaf.text.to_ascii_lowercase());
            let mut forms = leaf.forms().into_iter();
            let at = forms.any(|t| db.is_at(&t.to_ascii_lowercase()));
            if by_id || at {
                if !f.plain {
                    f.holds.insert(i);
                }
                addressed.push((i, credentials > 0));
                named.insert(db.same);
            }
        }
        let mut found_keys = 0;
        for (k, key) in keys.iter().enumerate() {
            let id = key.id.is_some_and(|id| leaf.text.contains(id));
            let secret = key.secrets.iter().any(|s| leaf.holds(s));
            if id {
                object.ids.insert(k);
            }
            if secret {
                object.secrets.insert(k);
            }
            if secret || (id && !f.plain) {
                f.keys.insert(k);
            }
            found_keys += usize::from(id || secret);
        }
        let found = named.union(&opened).count() + found_keys;
        // The text of an address alone is no credential, and explains one beside it.
        if credentials == 0 {
            object.named.extend(named);
        }
        object.opened.extend(opened);
        if found == 0 || credentials > found {
            open.push(leaf);
        } else if f.plain {
            unmatched_words(f, leaf, known);
        }
    }
    if f.plain {
        compare_given(f, &open, &addressed, &beside, known);
        return google::files(f, leaves, known);
    }
    for (object, beside) in &beside {
        let here = || open.iter().filter(|l| l.object == *object);
        let logins = beside.named.difference(&beside.opened).count();
        let secrets = beside.ids.difference(&beside.secrets).count();
        let is_secret = |l: &Leaf| secrets > 0 && (l.is_named_key() || l.may_be_key());
        let is_login = |l: &Leaf| !is_secret(l) && !l.is_named_key() && l.credentials() > 0;
        let all_secrets = here().filter(|l| is_secret(l)).count() <= secrets;
        let all_logins = here()
            .filter(|l| is_login(l))
            .map(|l| l.credentials())
            .sum::<usize>()
            <= logins;
        for leaf in here() {
            if (is_secret(leaf) && all_secrets) || (is_login(leaf) && all_logins) {
                continue;
            }
            if has_key_id(&leaf.text) {
                f.somebody = true;
                f.why.insert(
                    "it holds an access key that is no aws_iam_access_key of the state".to_string(),
                );
            }
            if leaf.is_password_like() {
                f.unknown(
                    "a password in it is none the state gives, and nothing says what it is for",
                );
            }
            if !known.accounts.is_empty() && google::has_signing_id(&leaf.text) {
                f.signer = true;
                f.why.insert(
                    "it holds a signing key that is no google_storage_hmac_key of the state"
                        .to_string(),
                );
            }
            f.may_be_key |= leaf.may_be_key();
            if f.google && google::is_of_file(leaf, leaves) {
                continue;
            }
            f.may_be_password |= leaf.may_be_password();
            f.may_be_short |= leaf.is_no_other();
        }
    }
    google::files(f, leaves, known);
}

/// What the texts of an environment that match nothing leave open. A database user's name, a host or the id of
/// a key is no credential, and is there beside a password that is injected as often as not.
fn compare_given(
    f: &mut Finding,
    open: &[&Leaf],
    addressed: &[(usize, bool)],
    beside: &BTreeMap<usize, Beside>,
    known: &Known<'_>,
) {
    let Known { dbs, keys, .. } = known;
    let all = |of: fn(&Beside) -> &BTreeSet<usize>| -> BTreeSet<usize> {
        beside
            .values()
            .flat_map(|b| of(b).iter().copied())
            .collect()
    };
    let opened = all(|b| &b.opened);
    for leaf in open {
        f.short |= !leaf.text.trim().is_empty();
        f.texts |= leaf.text.chars().count() >= SHORTEST;
        f.long |= leaf.may_be_key();
    }
    let secret = f.long;
    for &(i, itself) in addressed {
        if opened.contains(&dbs[i].same) {
            continue;
        }
        let address = &dbs[i].r.address;
        // A replica has the users of its source.
        let same = (0..dbs.len()).filter(|&j| dbs[j].same == dbs[i].same);
        if itself {
            f.why.insert(format!(
                "it holds a URL with the address of {address} and a password"
            ));
            f.likely
                .extend(same.map(|j| Login::Database(dbs[j].r.address.clone())));
        } else {
            f.addressed.extend(same);
        }
    }
    let secrets = all(|b| &b.secrets);
    for &k in all(|b| &b.ids).difference(&secrets) {
        if !keys[k].secrets.is_empty() {
            continue;
        }
        let of = keys[k].of.label();
        let what = format!("it names the id of a key of {of}, whose secret is not in the state");
        if secret {
            f.why.insert(what);
            f.likely.insert(keys[k].of.clone());
        } else {
            f.remarks.insert(what);
        }
    }
    for leaf in open {
        if has_key_id(&leaf.text) {
            let what =
                "it holds the id of an access key that is no aws_iam_access_key of the state";
            f.somebody |= secret;
            match secret {
                true => f.why.insert(what.to_string()),
                false => f.remarks.insert(what.to_string()),
            };
        }
        if !known.accounts.is_empty() && google::has_signing_id(&leaf.text) {
            let what =
                "it holds the id of a signing key that is no google_storage_hmac_key of the state";
            f.signer |= secret;
            match secret {
                true => f.why.insert(what.to_string()),
                false => f.remarks.insert(what.to_string()),
            };
        }
        if urls_with_login(&leaf.text) > 0 {
            f.may_be_password = true;
            f.may_be_short = true;
            f.remarks.insert(
                "a password in a URL of it is none that the state gives; it gives nothing by itself"
                    .to_string(),
            );
        }
    }
}

/// The words of a text beside the address or the key found in it: a command line with the address of a
/// database may have the password of it as well, and one password may be that of two databases.
fn unmatched_words(f: &mut Finding, leaf: &Leaf, known: &Known<'_>) {
    let Known { dbs, keys, .. } = known;
    let is_at = |word: &str| {
        let lower = word.to_ascii_lowercase();
        dbs.iter().any(|db| db.is_at(&lower))
    };
    for mut text in leaf.forms() {
        for k in keys {
            for found in k.id.into_iter().chain(k.secrets.iter().map(|s| &**s)) {
                text = text.replace(found, " ");
            }
        }
        let ends = |c: char| c.is_whitespace() || c == '"' || c == '\'';
        let mut words: Vec<&str> = Vec::new();
        for word in text.split(ends) {
            // A line of `.pgpass` is `hostname:port:database:username:password`, whatever is in the last.
            let mut fields = word.splitn(5, ':');
            let host = fields.next().unwrap_or_default();
            words.extend(fields.nth(3).filter(|_| is_at(host)));
            match is_at(word) {
                true => words.extend(
                    word.split([':', '@', '/', ',', ';', '&', '='])
                        .filter(|w| !is_at(w)),
                ),
                false => words.push(word.trim_matches([':', '/'])),
            }
        }
        for word in words.into_iter().filter(|w| !w.is_empty()) {
            f.short = true;
            f.texts |= word.chars().count() >= SHORTEST;
            f.long |= word.chars().count() >= ACCESS_KEY_SECRET;
        }
    }
}

/// The text holds the id of a user's access key.
fn has_key_id(text: &str) -> bool {
    text.match_indices(ACCESS_KEY_ID).any(|(at, _)| {
        let rest = &text[at + ACCESS_KEY_ID.len()..];
        let long = rest
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        long.count() >= 12
    })
}
