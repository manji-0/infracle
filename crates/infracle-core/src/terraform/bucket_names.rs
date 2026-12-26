//! Who takes the name of a bucket that holds code (docs/compute-roles.md, Implemented (P51h)). "After a bucket is
//! deleted, the name becomes available for reuse", also to another account (Amazon S3, General purpose bucket naming
//! rules), and Cloud Storage says the same of its names. Whoever empties the bucket and deletes it puts code of their
//! own behind the name, which the compute goes on to read: that writes the bucket. Another bucket stays as P50 reads
//! it, since what is lost with it is a `delete`.

use super::build::Ids;
use super::code::{is_bucket, Cloud, Is};
use super::compute_aws::{way_with, Ways};
use super::iam_actions::Target;
use super::state::{Address, Attrs, Resource};
use std::collections::{BTreeMap, BTreeSet};

const VERSIONING: &str = "aws_s3_bucket_versioning";
const LIFECYCLE: &str = "aws_s3_bucket_lifecycle_configuration";

/// What the caller needs beside the deletion of the bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Empties {
    /// Nothing: a rule of the bucket deletes its objects.
    Itself,
    /// A deletion of objects; that of a version where the bucket keeps them.
    Caller { versions: bool },
}

/// The ways of `s3:DeleteBucket` on each bucket of the state whose name in `named` something takes code by.
pub(super) fn ways<'a>(ids: &Ids<'a>, named: &BTreeSet<Address>) -> BTreeMap<&'a Address, Ways> {
    let all = of(ids, "aws_s3_bucket").filter(|b| named.contains(&b.address) && !is_regional(b));
    all.filter_map(|b| Some((&b.address, ways_of(ids, b, b.arn()?))))
        .collect()
}

fn ways_of(ids: &Ids<'_>, b: &Resource, arn: &str) -> Ways {
    let mut ways = Ways::new();
    let mut way = |also: Vec<(&'static str, String)>| {
        let (action, on) = ("s3:DeleteBucket", arn.to_string());
        way_with(&mut ways, action, Target::Bucket, on, also);
    };
    let objects = format!("{arn}/?*");
    match empties(ids, b) {
        Empties::Itself => way(Vec::new()),
        Empties::Caller { versions } => {
            if !versions {
                way(vec![("s3:DeleteObject", objects.clone())]);
            }
            way(vec![("s3:DeleteObjectVersion", objects)]);
            way(vec![("s3:PutLifecycleConfiguration", arn.to_string())]);
        }
    }
    ways
}

fn of<'a>(ids: &Ids<'a>, tf_type: &str) -> impl Iterator<Item = &'a Resource> {
    let all = ids.of_type(tf_type).to_vec();
    all.into_iter().filter(|r| !r.is_data())
}

/// Whether the name is one of the account and the Region: "New general purpose buckets created in your account regional
/// namespace are unique to your account and can never be re-created by another account" (Namespaces for general purpose
/// buckets). Whoever makes it again in the account needs a write of its own to put something there.
fn is_regional(b: &Resource) -> bool {
    if b.attrs.text("bucket_namespace") == Some("account-regional") {
        return true;
    }
    // `PREFIX-ACCOUNT-REGION-an`.
    let name = b.attrs.text("bucket").or(b.id()).unwrap_or_default();
    name.strip_suffix("-an").is_some_and(|front| {
        front.match_indices('-').any(|(at, _)| {
            let rest = &front[at + 1..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            let region = rest[digits..].strip_prefix('-').unwrap_or_default();
            digits == 12
                && region.split('-').count() >= 3
                && region.ends_with(|c: char| c.is_ascii_digit())
        })
    })
}

/// Who empties a bucket of S3. "All objects (including all object versions and delete markers) in the bucket must be
/// deleted before the bucket itself can be deleted" (DeleteBucket), and with versions "a simple DELETE cannot
/// permanently delete an object" (Deleting object versions), but a rule for the old ones then does. That a bucket of
/// code may be empty already is not read.
fn empties(ids: &Ids<'_>, b: &Resource) -> Empties {
    let is = |r: &&Resource| match r.attrs.text("bucket").or(r.id()) {
        Some(name) => is_bucket(b, "bucket", name.rsplit(':').next().unwrap_or(name)),
        None => Is::Maybe,
    };
    let lives: Vec<&Resource> = of(ids, LIFECYCLE).filter(|r| is(r) != Is::No).collect();
    let mut rules: Vec<&Attrs> = b.attrs.blocks("lifecycle_rule");
    rules.extend(lives.iter().flat_map(|l| l.attrs.blocks("rule")));
    rules.retain(|r| r.text("status") != Some("Disabled") && r.flag("enabled") != Some(false));
    // A configuration without a rule is none, so its rules are not given.
    let unread = |l: &&Resource| l.attrs.blocks("rule").is_empty() || l.attrs.is_partial("rule");
    let old = "noncurrent_version_expiration";
    let removes_old = rules.iter().any(|r| r.is_set(old) || r.is_partial(old));
    let on = |v: &Attrs| v.text("status") == Some("Enabled") || v.flag("enabled") == Some(true);
    let apart = of(ids, VERSIONING).filter(|r| is(r) == Is::Yes).any(|r| {
        r.attrs
            .blocks("versioning_configuration")
            .into_iter()
            .any(on)
    });
    let keeps = apart || b.attrs.blocks("versioning").into_iter().any(on);
    let versions = keeps && !removes_old;
    // Of a bucket with versions "Amazon S3 retains the current version as a noncurrent version".
    if lives.iter().any(unread) || (!versions && rules.iter().any(|r| expires(r))) {
        return Empties::Itself;
    }
    Empties::Caller { versions }
}

/// Whether a rule deletes objects, and not only the marks of those that are deleted. What it does not say, it may.
fn expires(rule: &Attrs) -> bool {
    let key = "expiration";
    rule.is_partial(key)
        || rule.blocks(key).into_iter().any(|e| {
            let days = e.int("days").is_some_and(|d| d != 0);
            days || e.text("date").is_some() || e.flag("expired_object_delete_marker") != Some(true)
        })
}

// ---- Cloud Storage --------------------------------------------------------------------------------------------

/// Whether whoever deletes the bucket of Google leaves its name to anyone. A name with a dot is a domain name, and only
/// who has proved that the domain is theirs makes such a bucket (Domain-named bucket verification).
pub(super) fn is_free(b: &Resource) -> bool {
    !b.attrs
        .text("name")
        .or(b.id())
        .is_some_and(|n| n.contains('.'))
}

/// Who empties a bucket of Google: it is only deleted without live and noncurrent objects (Buckets: delete), and one
/// permission deletes both.
pub(super) fn empties_google(b: &Resource) -> Empties {
    let key = "lifecycle_rule";
    let deletes = |rule: &Attrs| {
        let actions = rule.blocks("action");
        actions.is_empty()
            || actions
                .iter()
                .any(|a| matches!(a.text("type"), None | Some("Delete")))
    };
    match b.attrs.is_partial(key) || b.attrs.blocks(key).into_iter().any(deletes) {
        true => Empties::Itself,
        false => Empties::Caller { versions: false },
    }
}

// ---- notes ----------------------------------------------------------------------------------------------------

/// What a note says of each bucket of `named` that is not read by the plain rule.
pub(super) fn notes(ids: &Ids<'_>, named: &BTreeSet<Address>) -> Vec<(Address, String)> {
    let itself = |permission: &str| {
        format!(
            "it holds code, and a rule of its lifecycle deletes objects: who may delete it ({permission}) is read as \
             writing it, since anyone may take its name"
        )
    };
    let mut out = Vec::new();
    for b in of(ids, "aws_s3_bucket").filter(|b| named.contains(&b.address)) {
        if !is_regional(b) && empties(ids, b) == Empties::Itself {
            out.push((b.address.clone(), itself("s3:DeleteBucket")));
        }
    }
    let google = Cloud::Google.buckets().0;
    for b in of(ids, google).filter(|b| named.contains(&b.address)) {
        if !is_free(b) {
            let text = "it holds code, and its name is a domain: who may delete it and has proved to Google that the \
                        domain is theirs makes it again, which is not read";
            out.push((b.address.clone(), text.to_string()));
        } else if empties_google(b) == Empties::Itself {
            out.push((b.address.clone(), itself("storage.buckets.delete")));
        }
    }
    out
}
