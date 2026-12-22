//! The data stores that only the permission checks read (docs/data-policies.md, Decision 1): an S3
//! bucket, a DynamoDB table, a Secrets Manager secret, a KMS key and a Cloud Storage bucket. Each is
//! a plain `Component` with its `type`, its region and its address, and no figure: the state gives
//! no storage class of the objects and no replica, and nothing of the file requires it. Its
//! `account` is written with the permission sets, where the state names it.

use super::build::{BuildError, Ids, Pass};
use super::messaging::Notes;
use super::skeleton::{Field, Ty};
use super::state::Resource;

/// An S3 bucket, a DynamoDB table, a Secrets Manager secret or a KMS key, in the region its
/// `region` or its ARN names.
pub(super) fn aws(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let word = match r.tf_type.as_str() {
        "aws_s3_bucket" => "s3",
        "aws_dynamodb_table" => "dynamodb",
        "aws_secretsmanager_secret" => "secret",
        _ => "key",
    };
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
        .or_else(|| r.arn()?.split(':').nth(3).filter(|x| !x.is_empty()))
        .map(str::to_string);
    declare(r, p, word, region, "the state does not name its region");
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

/// The customer key a store names as the one that encrypts it, as the state writes it. A key AWS
/// manages (`alias/aws/s3`) is not one: nobody else can delete it or change who may use it.
fn key_of<'a>(r: &'a Resource, ids: &Ids<'a>) -> Option<&'a str> {
    let default_of = |r: &'a Resource| {
        r.attrs
            .blocks("rule")
            .into_iter()
            .flat_map(|b| b.blocks("apply_server_side_encryption_by_default"))
            .find_map(|b| b.text("kms_master_key_id"))
    };
    let key = match r.tf_type.as_str() {
        "aws_s3_bucket" => ids
            .of_type("aws_s3_bucket_server_side_encryption_configuration")
            .iter()
            .filter(|c| is_for_bucket(c, r))
            .find_map(|c| default_of(c)),
        "aws_dynamodb_table" => r
            .attrs
            .blocks("server_side_encryption")
            .into_iter()
            .find_map(|b| b.text("kms_key_arn")),
        // A database's data goes with its key too (Decision 7).
        "aws_secretsmanager_secret"
        | "aws_db_instance"
        | "aws_rds_cluster"
        | "aws_elasticache_replication_group" => r.attrs.text("kms_key_id"),
        "google_sql_database_instance" => r.attrs.text("encryption_key_name"),
        "google_storage_bucket" => r
            .attrs
            .blocks("encryption")
            .into_iter()
            .find_map(|b| b.text("default_kms_key_name")),
        _ => None,
    };
    key.filter(|k| !k.contains("alias/aws/"))
}

/// What the import does not read of the stores yet, so that no output looks complete when it is
/// not: the key that encrypts one (docs/data-policies.md, Decision 7), what a secret unlocks
/// (Decision 9) and whom a key's policy leaves out (Decision 6), which errs toward reachable.
pub(super) fn note_unread(ids: &Ids<'_>, prefix: &str, notes: &mut Notes) {
    for r in ids
        .resources()
        .iter()
        .filter(|r| r.tf_type.starts_with(prefix))
    {
        if let Some(key) = key_of(r, ids) {
            notes.add(
                &r.address,
                format!(
                    "it is encrypted with the key {key}; that a reader may need the key, and that \
                     deleting the key deletes what it encrypts, is not read yet"
                ),
            );
        }
        match r.tf_type.as_str() {
            "aws_secretsmanager_secret" => notes.add(
                &r.address,
                "what its value unlocks is not read yet: a set that reads it may log in elsewhere, \
                 and no statement says so",
            ),
            "aws_db_instance" | "aws_rds_cluster" => {
                for s in r.attrs.blocks("master_user_secret") {
                    notes.add(
                        &r.address,
                        format!(
                            "its master password is in the secret {}, which is not declared; that \
                             whoever reads the secret logs in here is not read yet",
                            s.text("secret_arn").unwrap_or("that RDS manages")
                        ),
                    );
                }
            }
            "aws_kms_key" => {
                notes.add(
                    &r.address,
                    "no action writes a key, so a `cannot` that asks for \"write\" on it is met \
                     whatever the state holds",
                );
                notes.add(
                    &r.address,
                    "a set whose own policies allow the key is read as reaching it, whether or not \
                     the key policy lets the account's policies count",
                );
                notes.add(
                    &r.address,
                    "the grants AWS services create on it, and an account it is shared with by AWS \
                     RAM, are not in a state",
                );
            }
            "aws_s3_bucket" => notes.add(
                &r.address,
                "its ARN names no account, so it is read as in every account, and a guardrail over \
                 an account does not protect it; give it one with `override`",
            ),
            _ => {}
        }
    }
}
