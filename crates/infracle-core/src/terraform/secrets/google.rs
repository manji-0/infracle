//! The Google Cloud side of what a secret unlocks (docs/data-policies.md, Implemented (P50e)): the
//! secrets of Secret Manager, the logins of Cloud SQL, and the keys of service accounts. As in the
//! parent module, no value leaves these files.

use super::super::gcp_names::{self, names_of, same_project, Same, Thing, SECRETS};
use super::super::iam_gcp;
use super::super::pubsub::google_managed;
use super::*;

const SQL: &str = "google_sql_database_instance";

/// A managed rotation, which says whose password a regional secret holds.
const ROTATION: &str = "google_secret_manager_regional_secret_managed_rotation";

/// The versions of a global secret and of a regional one, managed or read as data.
const VERSIONS: [[&str; 2]; 2] = [
    [
        "google_secret_manager_secret_version",
        "google_secret_manager_secret_version_access",
    ],
    [
        "google_secret_manager_regional_secret_version",
        "google_secret_manager_regional_secret_version_access",
    ],
];

/// The parts of a credentials file that are no credential.
const FILE_KEYS: [&str; 12] = [
    "type",
    "project_id",
    "private_key_id",
    "private_key",
    "client_email",
    "client_id",
    "auth_uri",
    "token_uri",
    "auth_provider_x509_cert_url",
    "client_x509_cert_url",
    "universe_domain",
    "quota_project_id",
];

// ---- the secrets the state proves and holds no resource of ---------------------------------------

/// The secrets that a version, a data source or a grant of the state names and that no resource of it is: each exists,
/// and who may read it is asked as for any other.
pub(super) fn made(ids: &Ids<'_>) -> Vec<Resource> {
    let mut out: Vec<Resource> = Vec::new();
    for (n, ty) in SECRETS.iter().enumerate() {
        let known = ids.of_type(ty);
        let first = out.len();
        let grants = ["member", "binding", "policy"].map(|k| format!("{ty}_iam_{k}"));
        let data = format!("data.{ty}");
        let mut types: Vec<&str> = VERSIONS[n].to_vec();
        types.push(&data);
        types.extend(grants.iter().map(String::as_str));
        for r in ids.of_types(&types) {
            let names = names_of(r);
            let new = match names.is_empty() {
                // It is of some secret of the state, or of none.
                true => known.is_empty() && out.len() == first && !r.tf_type.contains("_iam_"),
                false => known
                    .iter()
                    .copied()
                    .chain(&out[first..])
                    .all(|s| gcp_names::same(ids, &names, &names_of(s)) == Same::No),
            };
            if !new {
                continue;
            }
            let name = names.first();
            let label = match name.and_then(|n| n.last()) {
                Some(name) => format!("the secret {name} of {}", r.address),
                None => format!("the secret of {}", r.address),
            };
            let mut secret = Resource {
                address: Address::made(label),
                tf_type: ty.to_string(),
                name: match r.tf_type.starts_with("data.") {
                    true => base_name(&Resource {
                        tf_type: ty.to_string(),
                        ..r.clone()
                    }),
                    false => format!("{}Secret", base_name(r)),
                },
                index: None,
                attrs: Attrs::default(),
            }
            .with_text(MADE_FOR, r.address.to_string());
            for (key, text) in [
                ("secret_id", name.and_then(|n| n.last())),
                ("project", name.and_then(|n| n.project())),
                ("location", name.and_then(|n| n.location())),
            ] {
                if let Some(text) = text {
                    secret = secret.with_text(key, text.to_string());
                }
            }
            out.push(secret);
        }
    }
    out
}

// ---- the logins of the state -----------------------------------------------------------------------

/// The instances of `all` that a reference names: `name` in `project`, or `project:name`.
fn instances<'a>(
    ids: &Ids<'a>,
    all: &[&'a Resource],
    reference: Option<&'a str>,
    project: Option<&'a str>,
) -> Vec<usize> {
    let Some(reference) = reference else {
        return Vec::new();
    };
    let (project, name) = match reference.rsplit_once(':') {
        Some((p, name)) => (Some(p), name),
        None => (project, reference.rsplit('/').next().unwrap_or(reference)),
    };
    let is = |r: &'a Resource| {
        let theirs: Vec<&'a str> = r.attrs.text("project").into_iter().collect();
        r.attrs.text("name") == Some(name) && same_project(ids, project, &theirs) != Same::No
    };
    (0..all.len()).filter(|&i| is(all[i])).collect()
}

/// A user that logs in with a password. The state writes an unset type as `""`.
fn has_password(user: &Resource) -> bool {
    !user
        .attrs
        .text("type")
        .is_some_and(|t| t.starts_with("CLOUD_IAM_") || t.starts_with("ENTRAID_"))
}

/// The addresses the state gives an instance: its IP addresses, its connection name and its DNS names,
/// those of a blue-green twin that takes its place, and those of its endpoints of Private Service
/// Connect.
fn addresses(ids: &Ids<'_>, r: &Resource) -> BTreeSet<String> {
    let mut out: Vec<&str> = Vec::new();
    let of = |a: &'_ Attrs, block: &str, key: &str| -> Vec<String> {
        let blocks = a.blocks(block).into_iter();
        blocks
            .filter_map(|b| b.text(key).map(str::to_string))
            .collect()
    };
    for key in [
        "connection_name",
        "dns_name",
        "first_ip_address",
        "public_ip_address",
        "private_ip_address",
    ] {
        out.extend(r.attrs.text(key));
    }
    let mut out: Vec<String> = out.into_iter().map(str::to_string).collect();
    out.extend(of(&r.attrs, "ip_address", "ip_address"));
    out.extend(of(&r.attrs, "dns_names", "name"));
    out.extend(of(&r.attrs, "replication_cluster", "psa_write_endpoint"));
    for b in r.attrs.blocks("blue_green_deployment") {
        for key in [
            "target_instance_connection_name",
            "old_source_instance_connection_name",
        ] {
            out.extend(b.text(key).map(str::to_string));
        }
        out.extend(of(b, "target_instance_ip_addresses", "ip_address"));
    }
    for psc in r
        .attrs
        .blocks("settings")
        .into_iter()
        .flat_map(|s| s.blocks("ip_configuration"))
        .flat_map(|i| i.blocks("psc_config"))
    {
        out.extend(of(psc, "psc_auto_connections", "ip_address"));
    }
    if let Some(link) = r.attrs.text("psc_service_attachment_link") {
        let rules = ids.of_type("google_compute_forwarding_rule").iter();
        let mine = rules.filter(|f| f.attrs.text("target").is_some_and(|t| t.ends_with(link)));
        out.extend(mine.filter_map(|f| f.attrs.text("ip_address").map(str::to_string)));
    }
    out.iter()
        .map(|a| a.trim_end_matches('.').to_ascii_lowercase())
        .collect()
}

/// The instances of Cloud SQL, to stand after the `first` databases of another cloud.
pub(super) fn databases<'a>(ids: &Ids<'a>, first: usize) -> Vec<Database<'a>> {
    let all: Vec<&'a Resource> = ids.of_type(SQL).to_vec();
    let mut out: Vec<Database<'a>> = Vec::new();
    for (i, &r) in all.iter().enumerate() {
        let hosts = addresses(ids, r);
        // The connection name is made of the project, the region and the name.
        let mut bare = BTreeSet::new();
        if r.attrs.text("connection_name").is_none() {
            bare.extend(r.attrs.text("name").map(|name| {
                let region = r.attrs.text("region").map(|x| format!("{x}:"));
                format!(":{}{name}", region.unwrap_or_default()).to_ascii_lowercase()
            }));
        }
        let mut restored: Vec<usize> = Vec::new();
        let project = r.attrs.text("project");
        for (block, name, of) in [
            ("clone", "source_instance_name", "source_project"),
            ("restore_backup_context", "instance_id", "project"),
        ] {
            for b in r.attrs.blocks(block) {
                restored.extend(instances(ids, &all, b.text(name), b.text(of).or(project)));
            }
        }
        // The state names a backup, and not what it is of.
        if r.attrs.text("backupdr_backup").is_some()
            || !r.attrs.blocks("point_in_time_restore_context").is_empty()
        {
            restored.extend(0..all.len());
        }
        restored.retain(|&s| s != i);
        let mut passwords: Vec<&'a str> = r.attrs.text("root_password").into_iter().collect();
        // SQL Server has no instance without one.
        let engine = r.attrs.text("database_version").unwrap_or_default();
        let mut open = passwords.is_empty()
            && (r.attrs.is_set("root_password_wo_version") || engine.starts_with("SQLSERVER"));
        for u in ids.of_type("google_sql_user") {
            let instance = u.attrs.text("instance");
            let mine = instance.is_none()
                || instances(ids, &all, instance, u.attrs.text("project")).contains(&i);
            if !mine || !has_password(u) {
                continue;
            }
            passwords.extend(u.attrs.text("password"));
            open |= u.attrs.text("password").is_none()
                || instance.is_none()
                || u.attrs.text("dual_password_type") == Some("DUAL_PASSWORD");
        }
        open |= passwords.is_empty();
        out.push(Database {
            r,
            hosts,
            bare,
            identifiers: BTreeSet::new(),
            passwords,
            open,
            managed: false,
            same: first + i,
            restored: restored.iter().map(|s| first + s).collect(),
            google: true,
        });
    }
    // "All user management is done on the primary": a replica, and the twin that takes the place of an
    // instance, have its users.
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (i, r) in all.iter().enumerate() {
        let project = r.attrs.text("project");
        let mut others = vec![r.attrs.text("master_instance_name")];
        for b in r.attrs.blocks("replication_cluster") {
            others.push(b.text("failover_dr_replica_name"));
        }
        for b in r.attrs.blocks("blue_green_deployment") {
            others.extend(
                ["target_instance_name", "old_source_instance_name"].map(|key| b.text(key)),
            );
        }
        for other in others {
            let found = instances(ids, &all, other, project);
            pairs.extend(found.into_iter().map(|j| (i, j)));
        }
    }
    join(&mut out, &pairs);
    out
}

/// The records of Cloud DNS that lead to each database. A record may point at another record.
pub(super) fn add_aliases(ids: &Ids<'_>, dbs: &mut [Database<'_>]) {
    for _ in 0..4 {
        for record in ids.of_type("google_dns_record_set") {
            let to: Vec<String> = record
                .attrs
                .texts("rrdatas")
                .into_iter()
                .map(host)
                .collect();
            let name = record.attrs.text("name").map(host);
            for db in dbs.iter_mut() {
                if to.iter().any(|t| db.hosts.contains(t)) {
                    db.hosts.extend(name.clone());
                }
            }
        }
    }
}

/// The service accounts a value may hold a key of, by email: those of the state, and those outside it
/// that a grant of it names.
pub(super) fn accounts<'a>(ids: &Ids<'a>) -> Vec<(&'a str, Login)> {
    let mut out: Vec<(&'a str, Login)> = Vec::new();
    for r in ids.of_type("google_service_account") {
        if let Some(email) = r.attrs.text("email") {
            out.push((email, Login::User(r.address.clone())));
        }
    }
    for r in ids.of_types(&iam_gcp::GRANTS) {
        let members = r.attrs.texts("members").into_iter();
        for m in members.chain(r.attrs.text("member")) {
            let Some(email) = m.strip_prefix("serviceAccount:") else {
                continue;
            };
            if !google_managed(email) && !out.iter().any(|(e, _)| *e == email) {
                out.push((email, Login::Member(m.to_string())));
            }
        }
    }
    out
}

/// The keys of the service accounts: a file that acts as the account everywhere, and a signing key that
/// acts as it on Cloud Storage.
pub(super) fn keys<'a>(ids: &Ids<'a>, accounts: &[(&'a str, Login)]) -> Vec<Key<'a>> {
    let mut out: Vec<Key<'a>> = Vec::new();
    for k in ids.of_type("google_service_account_key") {
        let named = k.attrs.text("service_account_id");
        let short = named.map(|n| n.rsplit('/').next().unwrap_or(n));
        let resources = ids.of_type("google_service_account").iter();
        let mut owners: Vec<Login> = resources
            .filter(|r| {
                let names = [r.id(), r.attrs.text("name")];
                let shorts = ["email", "unique_id", "account_id"].map(|key| r.attrs.text(key));
                named.is_none() || names.contains(&named) || shorts.contains(&short)
            })
            .map(|r| Login::User(r.address.clone()))
            .collect();
        if owners.is_empty() {
            let of = accounts.iter().find(|(e, _)| Some(*e) == short);
            owners.extend(of.map(|(_, l)| l.clone()));
        }
        let given = k.attrs.text("private_key");
        let mut secrets: Vec<Cow<'a, str>> = given.map(Cow::from).into_iter().collect();
        if let Some(file) = given.and_then(base64_decoded) {
            let pem = serde_json::from_str::<Value>(&file).ok();
            let pem = pem.as_ref().and_then(|v| v.get("private_key")?.as_str());
            secrets.extend(pem.and_then(line_of).map(Cow::from));
            secrets.push(Cow::from(file));
        }
        let id = k.attrs.text("name").and_then(|n| n.rsplit('/').next());
        out.extend(owners.into_iter().map(|of| Key {
            unplaced: None,
            of,
            id: id.filter(|i| i.len() >= 16),
            secrets: secrets.clone(),
            word: Some("a key of"),
        }));
    }
    for k in ids.of_type("google_storage_hmac_key") {
        let email = k.attrs.text("service_account_email");
        let owners = accounts
            .iter()
            .filter(|(e, _)| email.is_none_or(|x| x == *e));
        out.extend(owners.map(|(_, of)| Key {
            unplaced: None,
            of: signing(of),
            id: k.attrs.text("access_id").filter(|i| i.len() >= 16),
            secrets: k.attrs.text("secret").map(Cow::from).into_iter().collect(),
            word: Some("a signing key of"),
        }));
    }
    out
}

/// A line of a private key that stands for it: a file may write the line breaks as `\n`, as a space or
/// not at all. The first line says little but the kind of the key.
fn line_of(pem: &str) -> Option<String> {
    let lines = pem.lines().map(str::trim);
    let body: Vec<&str> = lines
        .filter(|l| !l.is_empty() && !l.starts_with('-'))
        .collect();
    let line = body.get(1).or_else(|| body.first())?;
    (line.len() >= 16).then(|| line.to_string())
}

/// Who holds a signing key of an account: an account outside the state has no set of its own for it, so
/// the key is read as the whole account.
fn signing(of: &Login) -> Login {
    match of {
        Login::User(a) => Login::Signing(a.clone()),
        other => other.clone(),
    }
}

/// The text holds the id of a signing key of a service account: `GOOG` and 57 more characters.
pub(super) fn has_signing_id(text: &str) -> bool {
    text.match_indices("GOOG").any(|(at, _)| {
        let rest = text[at + 4..].bytes();
        rest.take_while(u8::is_ascii_alphanumeric).count() >= 16
    })
}

/// Every service account of the state, by its signing keys.
pub(super) fn signers(known: &Known<'_>) -> Vec<Login> {
    known.accounts.iter().map(|(_, l)| signing(l)).collect()
}

/// The accounts whose credentials file the value holds, by the email in it: one of a key that is no
/// resource of the state names itself.
pub(super) fn files(f: &mut Finding, leaves: &[Leaf], known: &Known<'_>) {
    for leaf in leaves.iter().filter(|l| l.key() == "client_email") {
        let beside = || leaves.iter().filter(|l| l.object == leaf.object);
        if !beside().any(|l| l.key() == "private_key") {
            continue;
        }
        for (_, l) in known.accounts.iter().filter(|(e, _)| *e == leaf.text) {
            if !f.keys.iter().any(|&k| known.keys[k].of == *l) {
                f.why.insert(format!(
                    "it holds a key of {} that is no google_service_account_key of the state",
                    l.label()
                ));
                f.likely.insert(l.clone());
            }
        }
    }
}

/// The text is a part of a credentials file that is no password.
pub(super) fn is_of_file(leaf: &Leaf, leaves: &[Leaf]) -> bool {
    FILE_KEYS.contains(&leaf.key().as_str())
        && leaves
            .iter()
            .any(|l| l.object == leaf.object && l.key() == "type" && l.text == "service_account")
}

// ---- the evidence ------------------------------------------------------------------------------------

/// What one secret of Secret Manager shows on its own.
pub(super) fn look<'a>(ids: &Ids<'a>, s: &'a Resource, known: &Known<'a>) -> Finding {
    let mut f = Finding {
        google: true,
        ..Finding::default()
    };
    let mine = names_of(s);
    let regional = Thing::of(&s.tf_type) == Some(Thing::RegionalSecret);
    let is_of = |r: &'a Resource| gcp_names::same(ids, &names_of(r), &mine);
    if regional {
        rotated(&mut f, ids, s, known, is_of);
        if f.managed {
            return f;
        }
    }
    let mut versions = 0;
    let all = ids.of_type(&s.tf_type);
    for v in ids.of_types(&VERSIONS[usize::from(regional)]) {
        // "Destroying a secret version is a permanent action."
        if is_of(v) == Same::No || v.attrs.text("destroy_time").is_some() {
            continue;
        }
        let names = names_of(v);
        let may_be = |x: &&&'a Resource| gcp_names::same(ids, &names, &names_of(x)) != Same::No;
        versions += usize::from(!names.is_empty() && all.iter().filter(may_be).count() == 1);
        let coded = v.attrs.flag("is_secret_data_base64") == Some(true);
        let text = v.attrs.text("secret_data");
        let payload = match (text, coded) {
            (Some(t), true) => base64_bytes(t)
                .and_then(|b| String::from_utf8(b).ok())
                .map(Cow::from),
            (t, _) => t.map(Cow::from),
        };
        match payload {
            Some(text) => read_payload(&mut f, &text, known),
            None if text.is_some() => f.unknown("its value is binary"),
            None => f.unknown("the state does not give its value"),
        }
    }
    if versions == 0 {
        f.unknown("the state has no version of it");
    }
    if !s.attrs.blocks("rotation").is_empty() {
        f.unknown("it is rotated, so its value is newer than the state's");
    }
    f
}

/// Reads a regional secret that Google rotates: "Secret Manager adds a new secret version containing the
/// credentials and updates the password of the Cloud SQL database user".
fn rotated<'a>(
    f: &mut Finding,
    ids: &Ids<'a>,
    s: &'a Resource,
    known: &Known<'a>,
    is_of: impl Fn(&'a Resource) -> Same,
) {
    let first = known.dbs.iter().position(|d| d.google);
    let all: Vec<&'a Resource> = ids.of_type(SQL).to_vec();
    for r in ids.of_type(ROTATION) {
        let is = is_of(r);
        if is == Same::No {
            continue;
        }
        let project = r.attrs.text("project").or_else(|| s.attrs.text("project"));
        for b in r.attrs.blocks("cloud_sql_single_user_credentials") {
            let found = instances(ids, &all, b.text("instance_id"), project);
            f.managed |= is == Same::Yes && !found.is_empty();
            f.holds
                .extend(found.iter().map(|i| first.unwrap_or_default() + i));
        }
    }
    if !f.managed && s.attrs.text("secret_type") == Some("CLOUD_SQL_DB_CREDENTIALS") {
        f.all = true;
        f.why.insert(
            "it holds a login of some Cloud SQL instance, and the state does not say of which"
                .to_string(),
        );
    }
}
