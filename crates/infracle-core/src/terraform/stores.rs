//! The data stores that only the permission checks read (docs/data-policies.md, Decision 1): an S3
//! bucket, a DynamoDB table, a Secrets Manager secret, a KMS key, a Cloud Storage bucket, and a secret
//! and a key of Google Cloud. Each is
//! a plain `Component` with its `type`, its region and its address, and no figure: the state gives
//! no storage class of the objects and no replica, and nothing of the file requires it. Its
//! `account` is written with the permission sets, where the state names it.

use super::alloydb;
use super::build::{BuildError, Ids, Pass};
use super::gcp_names::{self, Same};
use super::messaging::{Dropped, Notes};
use super::secrets::MADE_FOR;
use super::skeleton::{Field, KeyNeed, Ty};
use super::state::{Attrs, Resource};

/// An S3 bucket, a DynamoDB table, a Secrets Manager secret, a KMS key or a repository of images, in the region its
/// `region` or its ARN names.
pub(super) fn aws(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let word = match r.tf_type.as_str() {
        "aws_s3_bucket" => "s3",
        "aws_dynamodb_table" => "dynamodb",
        "aws_secretsmanager_secret" => "secret",
        super::images::ECR | super::images::ECR_PUBLIC => "registry",
        _ => "key",
    };
    if r.arn().is_some_and(|a| a.contains(['*', '?'])) {
        p.note_late(format!(
            "{}: the state does not give its ARN; a policy is matched against every ARN it may have",
            r.address
        ));
    }
    if r.arn().is_none() {
        p.note(format!(
            "{}: the state has no `arn`, so no policy is read as reaching it",
            r.address
        ));
    }
    let region = r
        .attrs
        .text("region")
        .or_else(|| r.attrs.text("bucket_region"))
        .or_else(|| {
            let region = r.arn()?.split(':').nth(3);
            region.filter(|x| !x.is_empty() && !x.contains('*'))
        })
        .map(str::to_string);
    declare(r, p, word, region, "the state does not name its region");
    Ok(())
}

/// A repository of images of Artifact Registry, in its location: a region, or a multi-region as `us`. One of another
/// format holds packages, which no attribute of the compute that the import reads names.
pub(super) fn google_repository(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    if !super::images::is_docker(r) {
        p.not_modeled(r);
        return Ok(());
    }
    let location = r.attrs.text("location").map(str::to_lowercase);
    let region = location.clone().filter(|l| l.contains('-'));
    let why = match &location {
        Some(l) => format!("its location {l} is no single region"),
        None => "the state does not name its location".to_string(),
    };
    declare(r, p, "registry", region, &why);
    Ok(())
}

/// A Cloud Storage bucket: `location` is a region (`ASIA-NORTHEAST1`), or a dual-region or
/// multi-region (`NAM4`, `EU`), which no one region holds.
pub(super) fn gcs(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let location = r.attrs.text("location").map(str::to_lowercase);
    let region = location.clone().filter(|l| l.contains('-'));
    let why = match &location {
        Some(l) => format!("its location {l} is no single region"),
        None => "the state does not name its location".to_string(),
    };
    declare(r, p, "gcs", region, &why);
    Ok(())
}

/// A secret of Secret Manager: a regional one is in its location, a global one in the region of its
/// one replica, or in none.
pub(super) fn google_secret(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let mut regions: Vec<String> = r
        .attrs
        .blocks("replication")
        .into_iter()
        .flat_map(|b| b.blocks("user_managed"))
        .flat_map(|b| b.blocks("replicas"))
        .filter_map(|b| b.text("location"))
        .chain(r.attrs.text("location"))
        .map(str::to_lowercase)
        .collect();
    regions.sort_unstable();
    regions.dedup();
    let why = match regions.len() {
        0 => "Google replicates it, or the state does not name its regions".to_string(),
        n => format!("it is replicated to {n} regions"),
    };
    let region = (regions.len() == 1).then(|| regions.remove(0));
    declare(r, p, "secret", region, &why);
    Ok(())
}

/// The protection level of the versions of a crypto key.
pub(super) fn protection(r: &Resource) -> Option<&str> {
    let template = r.attrs.blocks("version_template").into_iter().next()?;
    template.text("protection_level")
}

/// A crypto key of Cloud KMS, in the location of its ring: a region (`asia-northeast1`), a
/// multi-region (`europe`) or `global`.
pub(super) fn google_key(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let location = gcp_names::names_of(r)
        .iter()
        .find_map(|n| n.location())
        .map(str::to_lowercase);
    let region = location.clone().filter(|l| l.contains('-'));
    let why = match &location {
        Some(l) => format!("its location {l} is no single region"),
        None => "the state does not name its location".to_string(),
    };
    declare(r, p, "key", region, &why);
    Ok(())
}

fn declare(r: &Resource, p: &mut Pass<'_>, word: &'static str, region: Option<String>, why: &str) {
    let place = match region {
        Some(region) => Field::In(vec![p.region_named(&region)]),
        None => {
            p.note(format!(
                "{}: {why}, so it is in no region and no region loss reaches it",
                r.address
            ));
            Field::Scope("global")
        }
    };
    p.declare(r, Ty::Component, vec![Field::Type(word), place]);
}

/// The bucket an S3 resource of its own (its policy, its access block, its encryption) is for:
/// `bucket` names it, or its id.
pub(super) fn is_for_bucket(r: &Resource, bucket: &Resource) -> bool {
    let named = r.attrs.text("bucket");
    named.is_some() && [bucket.attrs.text("bucket"), bucket.id()].contains(&named)
}

/// A key AWS manages (`alias/aws/s3`): nobody else can delete it or change who may use it.
fn customer(key: &&str) -> bool {
    !key.is_empty() && !key.contains("alias/aws/")
}

/// Whether whoever writes `r` or describes it may need a key of the customer's, which no row and no
/// `encryptedWith` asks for.
pub(super) fn has_customer_key(r: &Resource, ids: &Ids<'_>) -> bool {
    let more = match r.tf_type.as_str() {
        "aws_sns_topic" => vec![r.attrs.text("kms_master_key_id")],
        "aws_lambda_function" => vec![r.attrs.text("kms_key_arn")],
        "aws_sfn_state_machine" => {
            let blocks = r.attrs.blocks("encryption_configuration");
            blocks.iter().map(|b| b.text("kms_key_id")).collect()
        }
        _ => Vec::new(),
    };
    more.iter().flatten().any(customer) || !named_keys(r, ids).is_empty()
}

/// Whether the state shows what `r` is encrypted with. That of a bucket is in a resource of its own, which another
/// state may hold; after a refresh the bucket shows it too.
pub(super) fn keys_shown(r: &Resource, ids: &Ids<'_>) -> bool {
    let named = "server_side_encryption_configuration";
    let own = ids.of_type("aws_s3_bucket_server_side_encryption_configuration");
    r.tf_type != "aws_s3_bucket" || r.attrs.has(named) || own.iter().any(|c| is_for_bucket(c, r))
}

/// The customer keys an AWS resource names as the ones that encrypt its data, as the state writes
/// them, each once.
fn named_keys<'a>(r: &'a Resource, ids: &Ids<'a>) -> Vec<&'a str> {
    let default_of = |r: &'a Resource, block: &str| -> Vec<&'a str> {
        r.attrs
            .blocks(block)
            .into_iter()
            .flat_map(|b| b.blocks("apply_server_side_encryption_by_default"))
            .filter_map(|b| b.text("kms_master_key_id"))
            .collect()
    };
    let mut keys: Vec<&str> = match r.tf_type.as_str() {
        "aws_s3_bucket" => {
            let mut keys: Vec<&str> = ids
                .of_type("aws_s3_bucket_server_side_encryption_configuration")
                .iter()
                .filter(|c| is_for_bucket(c, r))
                .flat_map(|c| default_of(c, "rule"))
                .collect();
            keys.extend(
                r.attrs
                    .blocks("server_side_encryption_configuration")
                    .into_iter()
                    .flat_map(|c| c.blocks("rule"))
                    .flat_map(|b| b.blocks("apply_server_side_encryption_by_default"))
                    .filter_map(|b| b.text("kms_master_key_id")),
            );
            // An object may name a key of its own.
            for ty in ["aws_s3_object", "aws_s3_bucket_object"] {
                let objects = ids.of_type(ty).iter().filter(|o| is_for_bucket(o, r));
                keys.extend(objects.filter_map(|o| o.attrs.text("kms_key_id")));
            }
            keys
        }
        "aws_dynamodb_table" => r
            .attrs
            .blocks("server_side_encryption")
            .into_iter()
            .filter_map(|b| b.text("kms_key_arn"))
            .collect(),
        "aws_secretsmanager_secret"
        | "aws_db_instance"
        | "aws_rds_cluster"
        | "aws_elasticache_replication_group" => r.attrs.text("kms_key_id").into_iter().collect(),
        // The data of an Aurora instance is its cluster's.
        "aws_rds_cluster_instance" => {
            let cluster = r.attrs.text("cluster_identifier");
            let clusters = ids.of_type("aws_rds_cluster").iter().filter(|c| {
                cluster.is_some() && [c.attrs.text("cluster_identifier"), c.id()].contains(&cluster)
            });
            clusters
                .filter_map(|c| c.attrs.text("kms_key_id"))
                .chain(r.attrs.text("kms_key_id"))
                .collect()
        }
        "aws_sqs_queue" => r.attrs.text("kms_master_key_id").into_iter().collect(),
        "aws_instance" => ["root_block_device", "ebs_block_device"]
            .iter()
            .flat_map(|b| r.attrs.blocks(b))
            .filter_map(|b| b.text("kms_key_id"))
            .collect(),
        _ => Vec::new(),
    };
    keys.retain(customer);
    let mut seen = std::collections::BTreeSet::new();
    keys.retain(|k| seen.insert(*k));
    keys
}

/// The keys of the state that `key`, an ARN, a key id, or an alias by its name or ARN, may be. An
/// alias name is one of its account and Region, so several of one name are each a key it may be.
fn keys_named<'a>(key: &str, ids: &Ids<'a>) -> Vec<&'a Resource> {
    let is = |k: &Resource, name: Option<&str>| {
        name.is_some_and(|n| {
            !n.is_empty() && [k.arn(), k.id(), k.attrs.text("key_id")].contains(&Some(n))
        })
    };
    let mut targets = vec![Some(key)];
    if key.starts_with("alias/") || key.contains(":alias/") {
        for a in ids.of_type("aws_kms_alias") {
            if [a.attrs.text("name"), a.arn(), a.id()].contains(&Some(key)) {
                targets.extend([
                    a.attrs.text("target_key_arn"),
                    a.attrs.text("target_key_id"),
                ]);
            }
        }
    }
    ids.of_type("aws_kms_key")
        .iter()
        .filter(|k| targets.iter().any(|t| is(k, *t)))
        .copied()
        .collect()
}

/// The key RDS encrypts the master password `secret` with, and the database it is of, when the secret
/// is one RDS manages.
fn managed_by<'a>(secret: &Resource, ids: &Ids<'a>) -> Option<(&'a Resource, Option<&'a str>)> {
    ids.of_types(&["aws_db_instance", "aws_rds_cluster"])
        .into_iter()
        .find_map(|db| {
            let of =
                |s: &&Attrs| s.text("secret_arn").is_some() && s.text("secret_arn") == secret.arn();
            let block = db.attrs.blocks("master_user_secret").into_iter().find(of);
            // One made for the database, whose ARN the state may not give.
            let made = secret.attrs.text(MADE_FOR) == Some(db.address.as_str());
            if block.is_none() && !made {
                return None;
            }
            let key = block
                .and_then(|b| b.text("kms_key_id"))
                .or_else(|| db.attrs.text("master_user_secret_kms_key_id"));
            Some((db, key.filter(customer)))
        })
}

/// The keys the data of an AWS component is under.
#[derive(Default)]
pub(super) struct Keys<'a> {
    /// Those the state declares, and whether a reader needs each.
    pub declared: Vec<(&'a Resource, KeyNeed)>,
    /// A reader may need one the state lacks.
    pub lacking: Option<Dropped>,
}

/// The declared keys the data of an AWS component is under, each with who uses it when the data is
/// read (Decision 7's table), and the notes that say what is not read of them.
pub(super) fn keys_of<'a>(r: &'a Resource, ids: &Ids<'a>, notes: &mut Notes) -> Keys<'a> {
    let mut out: Vec<(&'a Resource, KeyNeed)> = Vec::new();
    let mut named = named_keys(r, ids);
    let managed = (r.tf_type == "aws_secretsmanager_secret")
        .then(|| managed_by(r, ids))
        .flatten();
    if let Some((_, Some(key))) = managed {
        if !named.contains(&key) {
            named.push(key);
        }
    }
    let mut lacking = None;
    for key in named {
        let found = keys_named(key, ids);
        if found.is_empty() {
            // Where the service uses the key, its reader needs none.
            let by_service = matches!(
                r.tf_type.as_str(),
                "aws_db_instance"
                    | "aws_rds_cluster"
                    | "aws_rds_cluster_instance"
                    | "aws_elasticache_replication_group"
                    | "aws_instance"
            );
            let text = |reader: &str| {
                format!(
                    "it is encrypted with the key {key}, which is no aws_kms_key of the state; that \
                     whoever deletes the key deletes the data{reader} not read"
                )
            };
            if by_service {
                notes.less(&r.address, text(" is"));
            } else {
                let reader = ", and that a reader may need the key, are";
                lacking = Some(notes.denies(&r.address, text(reader)));
            }
        }
        for k in found {
            if !out.iter().any(|(x, _)| x.address == k.address) {
                out.push((k, KeyNeed::No));
            }
        }
    }
    if out.is_empty() {
        return Keys {
            declared: out,
            lacking,
        };
    }
    let keys = out
        .iter()
        .map(|(k, _)| k.address.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    // RDS: "you can't change the KMS key that is used to encrypt the secret", and whoever reads it
    // needs `kms:Decrypt`. The two resources must name one key.
    // A replica in another Region is under a key of that Region, and a key whose ARN the state does not
    // give is named by no statement the import reads.
    let one = lacking.is_none()
        && managed.is_some_and(|(_, key)| key.is_some())
        && r.attrs.blocks("replica").is_empty()
        && out.len() == 1
        && out[0].0.arn().is_some();
    if one {
        out[0].1 = KeyNeed::Caller;
        return Keys {
            declared: out,
            lacking,
        };
    }
    let why = match r.tf_type.as_str() {
        "aws_secretsmanager_secret" if managed.is_some() => {
            "its reader needs the key too, but the secret, its database and its replicas do not name \
             one key of the state whose ARN it gives"
        }
        "aws_secretsmanager_secret" => {
            "its reader needs the key too, but an older key may still open it, and the state does \
             not show one"
        }
        "aws_s3_bucket" => {
            "its reader needs the key too, object by object, but objects from before the setting, or \
             uploaded with another key, do not follow it"
        }
        "aws_dynamodb_table" => "the DynamoDB pages leave open whether its reader needs the key",
        "aws_sqs_queue" => {
            "its reader needs the key too, but messages from before the setting do not follow it"
        }
        // The service uses the key; its reader needs none.
        _ => {
            return Keys {
                declared: out,
                lacking,
            }
        }
    };
    let need = notes.key(
        &r.address,
        format!(
            "it is encrypted with {keys}: {why}, so a set that reads it is read as needing no key; \
             if it does, write `caller(...)` in an `override` of `encryptedWith`"
        ),
    );
    for (_, by) in &mut out {
        *by = need;
    }
    Keys {
        declared: out,
        lacking,
    }
}

/// The path of a Compute Engine link, from its project on.
fn link(text: &str) -> &str {
    text.find("projects/").map_or(text, |at| &text[at..])
}

/// Whether `named`, a link or a name, is `r` of Compute Engine.
fn is_linked(named: Option<&str>, r: &Resource) -> bool {
    let names = [r.id(), r.attrs.text("self_link"), r.attrs.text("name")];
    let is = |n: &str| names.iter().flatten().any(|x| link(x) == link(n));
    named.is_some_and(is)
}

/// The keys of the customer's that a component of Google Cloud names as the ones that encrypt its data,
/// as the state writes them, each once (docs/data-policies.md, Implemented (P50e)). A service agent uses
/// the key, so a reader needs no right on it.
fn google_keys<'a>(r: &'a Resource, ids: &Ids<'a>) -> Vec<&'a str> {
    let of = |r: &'a Resource, block: &str, key: &str| -> Vec<&'a str> {
        let blocks = r.attrs.blocks(block).into_iter();
        blocks.filter_map(|b| b.text(key)).collect()
    };
    let cmek = "customer_managed_encryption";
    let mut keys: Vec<&'a str> = match r.tf_type.as_str() {
        "google_storage_bucket" => {
            let mut keys = of(r, "encryption", "default_kms_key_name");
            // An object may name a key of its own.
            let objects = ids.of_type("google_storage_bucket_object").iter();
            let name = r.attrs.text("name");
            let mine = objects.filter(|o| name.is_some() && o.attrs.text("bucket") == name);
            keys.extend(mine.filter_map(|o| o.attrs.text("kms_key_name")));
            keys
        }
        "google_sql_database_instance" => r.attrs.text("encryption_key_name").into_iter().collect(),
        "google_pubsub_topic" | "google_cloudfunctions2_function" => {
            r.attrs.text("kms_key_name").into_iter().collect()
        }
        "google_secret_manager_regional_secret" => of(r, cmek, "kms_key_name"),
        "google_secret_manager_secret" => {
            let replications = r.attrs.blocks("replication").into_iter();
            replications
                .flat_map(|b| {
                    let replicas = b.blocks("user_managed").into_iter();
                    let replicas = replicas.flat_map(|u| u.blocks("replicas"));
                    b.blocks("auto").into_iter().chain(replicas)
                })
                .flat_map(|b| b.blocks(cmek))
                .filter_map(|b| b.text("kms_key_name"))
                .collect()
        }
        "google_redis_instance" => r.attrs.text("customer_managed_key").into_iter().collect(),
        alloydb::INSTANCE => {
            let cluster = alloydb::cluster_of(ids, r).into_iter();
            cluster
                .flat_map(|c| of(c, "encryption_config", "kms_key_name"))
                .collect()
        }
        "google_cloud_run_v2_service" => of(r, "template", "encryption_key"),
        "google_compute_instance" => {
            let mut keys = of(r, "instance_encryption_key", "kms_key_self_link");
            let mut sources: Vec<&str> = Vec::new();
            for block in ["boot_disk", "attached_disk"] {
                keys.extend(of(r, block, "kms_key_self_link"));
                sources.extend(of(r, block, "source"));
            }
            let joined = ids.of_type("google_compute_attached_disk").iter();
            let joined = joined.filter(|a| is_linked(a.attrs.text("instance"), r));
            sources.extend(joined.filter_map(|a| a.attrs.text("disk")));
            for d in ids.of_types(&["google_compute_disk", "google_compute_region_disk"]) {
                if sources.iter().any(|s| is_linked(Some(s), d)) {
                    keys.extend(of(d, "disk_encryption_key", "kms_key_self_link"));
                }
            }
            keys
        }
        _ => Vec::new(),
    };
    let mut seen = std::collections::BTreeSet::new();
    keys.retain(|k| seen.insert(*k));
    keys
}

/// The declared keys the data of a component of Google Cloud is under, with the notes on the ones the
/// state does not settle or does not have.
pub(super) fn google_keys_of<'a>(
    r: &'a Resource,
    ids: &Ids<'a>,
    notes: &mut Notes,
) -> Vec<&'a Resource> {
    let mut out: Vec<&'a Resource> = Vec::new();
    for named in google_keys(r, ids) {
        let name = [gcp_names::Name::read(gcp_names::Thing::Key, named)];
        let mut some = false;
        for k in ids.of_type(gcp_names::CRYPTO_KEY) {
            match gcp_names::same(ids, &name, &gcp_names::names_of(k)) {
                Same::No => continue,
                Same::Maybe => notes.beside(
                    &r.address,
                    format!(
                        "the key {named} it is encrypted with may be {}, which the state does not \
                         settle; read as it",
                        k.address
                    ),
                ),
                Same::Yes => {}
            }
            some = true;
            if !out.iter().any(|x| x.address == k.address) {
                out.push(k);
            }
        }
        if !some {
            notes.less(
                &r.address,
                format!(
                    "it is encrypted with the key {named}, which is no {} of the state; that whoever \
                     deletes the key deletes the data is not read",
                    gcp_names::CRYPTO_KEY
                ),
            );
        }
    }
    out
}

/// Who may change the policy of a component is read as doing any deed on it.
const NO_WRITE: &str =
    "no action writes a key, so a `cannot` that asks for \"write\" on it is met but \
                        for who may change its policy";

/// What the import does not read of the stores, so that no output looks complete when it is not.
pub(super) fn note_unread(ids: &Ids<'_>, prefix: &str, notes: &mut Notes) {
    for r in ids
        .resources()
        .iter()
        .filter(|r| r.tf_type.starts_with(prefix))
    {
        match r.tf_type.as_str() {
            // Where the sets are read, the secret is a component of its own.
            "aws_db_instance" | "aws_rds_cluster" => {
                for s in r.attrs.blocks("master_user_secret") {
                    let arn = s.text("secret_arn");
                    let secrets = ids.of_type("aws_secretsmanager_secret");
                    if arn.is_some() && !secrets.iter().any(|x| x.arn() == arn) {
                        notes.less(
                            &r.address,
                            format!(
                                "its master password is in the secret {}, and the state has no \
                                 permission set, so who reads the secret is not said",
                                arn.unwrap_or_default()
                            ),
                        );
                    }
                }
            }
            "aws_kms_key" => {
                notes.less(
                    &r.address,
                    NO_WRITE,
                );
                notes.less(
                    &r.address,
                    "the grants AWS services create on it, and an account it is shared with by AWS \
                     RAM, are not in a state; who reaches it only through them is not read",
                );
            }
            gcp_names::CRYPTO_KEY => {
                notes.less(
                    &r.address,
                    NO_WRITE,
                );
                notes.less(
                    &r.address,
                    "Google does not document what cloudkms.cryptoKeyVersions.trustedImportExport \
                     exports, so who holds it is not read",
                );
                if matches!(r.attrs.text("purpose"), Some("ASYMMETRIC_SIGN" | "MAC")) {
                    notes.less(
                        &r.address,
                        "it signs, and who may sign with it is not read",
                    );
                }
                match protection(r) {
                    Some("HSM_SINGLE_TENANT") => notes.less(
                        &r.address,
                        "whoever has its single-tenant HSM instance deleted deletes it; that takes a \
                         quorum of approvals, which is not read",
                    ),
                    Some(p) if p.starts_with("EXTERNAL") => notes.less(
                        &r.address,
                        "its key material is outside Google Cloud, and who may use or delete it there \
                         is not read",
                    ),
                    _ => {}
                }
            }
            super::images::ECR | super::images::DOCKER => {
                if let Some(note) = super::images::note_of(ids, r) {
                    notes.less(&r.address, note);
                }
            }
            "aws_s3_bucket" => notes.place(
                &r.address,
                "its ARN names no account, so it is read as in every account, and a guardrail over \
                 an account does not protect it; give it one with `override`",
            ),
            _ => {}
        }
    }
}
