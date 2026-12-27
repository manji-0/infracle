//! Whether a row of an action table does its deed by itself (docs/permission-questions.md, Decision 2).
//! `cannot` asks what an attacker gets out of an action, so a row may stand for more than the action does:
//! a copy that somebody else may read counts as `read`. `can` asks what somebody does at work, and goes by
//! this column. Each row says it where it is written, and `proves.tsv` holds the page and the sentence of
//! each that does.

use super::build::Ids;
use super::iam_aws::databases;
use super::pubsub::full_name;
use super::skeleton::Proof;
use super::state::Resource;
use super::stores;

/// What a row says for `can`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Proves {
    /// The action alone does the deed, on all of the component.
    Alone,
    /// The same, where the state shows this.
    When(Fact),
    /// It destroys what the component holds, one item a call, and leaves the component. Whether `delete` means that
    /// is open: [`ITEMS_ARE_A_DELETE`] says it for all of them. `Some`: only where the state shows this.
    Items(Option<Fact>),
    /// It takes more than the action, or does something else.
    No,
    /// `pass`, `grant` or `revoke`, which `can` never takes as a step (Decision 4).
    NoStep,
}

/// Whether somebody who may delete every item of a store may `delete` the store, for `can`.
pub(super) const ITEMS_ARE_A_DELETE: bool = false;

impl Proves {
    /// What the row says of `r`, as evidence for a right on it.
    pub(super) fn on(self, r: &Resource, ids: &Ids<'_>) -> Proof {
        Proof::when(match self {
            Proves::Alone | Proves::NoStep => true,
            Proves::When(fact) => fact.holds(r, ids),
            Proves::Items(fact) => ITEMS_ARE_A_DELETE && fact.is_none_or(|f| f.holds(r, ids)),
            Proves::No => false,
        })
    }

    /// Whether the row does the deed on something. A deny of any other row stops nobody at work.
    pub(super) fn ever(self) -> bool {
        match self {
            Proves::Alone | Proves::When(_) => true,
            Proves::Items(_) => ITEMS_ARE_A_DELETE,
            Proves::No | Proves::NoStep => false,
        }
    }
}

/// What the state has to show. An attribute that is not there shows nothing. One that is null does so only
/// where the provider writes null for "none".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fact {
    /// Whoever writes or describes it needs no key of the customer's: `kms:GenerateDataKey` is no row, and
    /// `encryptedWith` asks for a key for `read` of a store only.
    NoCustomerKey,
    /// What the objects of the bucket are encrypted with, so that `encryptedWith` holds each key.
    KeysShown,
    /// An RDS instance with no tenant database: `rds:DeleteTenantDatabase` is asked for as well where it has some.
    NoTenants,
    /// No replica of the secret in another Region, which would have to go first.
    NoSecretReplica,
    /// A key of one Region. A multi-Region key is not deleted while a replica of it is there.
    OneRegion,
    /// A key that decrypts, not one that signs.
    Decrypts,
    /// A key that decapsulates.
    Decapsulates,
    /// A replication group that is in no global datastore, which would have to let it go first.
    NoGlobalDatastore,
    /// No replica of the Cloud SQL instance, which would have to go first.
    NoSqlReplica,
    /// Each subscription of the topic, of which there is one, hands every message to who pulls.
    Subscription,
    /// Versioning was never on. In a bucket that has versions, a delete adds a marker.
    NeverVersioned,
    /// An S3 access grant names the caller. [`iam_aws::resource`](super::iam_aws::resource) reads them.
    NamedGrant,
}

impl Fact {
    pub(super) fn holds(self, r: &Resource, ids: &Ids<'_>) -> bool {
        let shown_empty = |name: &str| r.attrs.has(name) && !r.attrs.is_set(name);
        match self {
            Fact::NoCustomerKey => stores::keys_shown(r, ids) && !stores::has_customer_key(r, ids),
            Fact::KeysShown => stores::keys_shown(r, ids),
            Fact::NoTenants => r.tf_type == "aws_db_instance" && !databases::may_have_tenants(r),
            Fact::NoSecretReplica => shown_empty("replica"),
            Fact::OneRegion => r.attrs.flag("multi_region") == Some(false),
            Fact::Decrypts => {
                r.attrs.text("key_usage") == Some("ENCRYPT_DECRYPT")
                    || matches!(
                        r.attrs.text("purpose"),
                        Some("ENCRYPT_DECRYPT" | "ASYMMETRIC_DECRYPT" | "RAW_ENCRYPT_DECRYPT")
                    )
            }
            Fact::Decapsulates => r.attrs.text("purpose") == Some("KEY_ENCAPSULATION"),
            Fact::NoGlobalDatastore => {
                let id = "global_replication_group_id";
                r.tf_type == "aws_elasticache_replication_group"
                    && (r.attrs.is_null(id) || shown_empty(id))
            }
            Fact::NoSqlReplica => {
                let mut others = ids.of_type(&r.tf_type).iter();
                shown_empty("replica_names")
                    && !others.any(|o| {
                        let of = o.attrs.text("master_instance_name");
                        of.is_some() && [r.attrs.text("name"), r.id()].contains(&of)
                    })
            }
            Fact::Subscription => {
                let topic = |name: Option<&str>, by: &Resource| {
                    let project = by.attrs.text("project");
                    full_name(name.unwrap_or_default(), project, "topics")
                };
                let all = ids.of_type("google_pubsub_subscription").iter();
                let mut mine = all
                    .filter(|s| topic(s.attrs.text("topic"), s) == topic(r.attrs.text("name"), r))
                    .peekable();
                let pulls = |s: &&Resource| {
                    let pushes = ["push_config", "bigquery_config", "cloud_storage_config"];
                    s.attrs.text("project") == r.attrs.text("project")
                        && s.attrs.text("project").is_some()
                        && !pushes.iter().chain(&["filter"]).any(|a| s.attrs.is_set(a))
                };
                mine.peek().is_some() && mine.all(pulls)
            }
            Fact::NeverVersioned => {
                // "Disabled should only be used when creating or importing resources that correspond to unversioned
                // S3 buckets" (the AWS provider), and a bucket of Google whose versioning is off may have had it on.
                let of = ids.of_type("aws_s3_bucket_versioning").iter();
                of.filter(|v| stores::is_for_bucket(v, r)).any(|v| {
                    let blocks = v.attrs.blocks("versioning_configuration");
                    blocks.iter().any(|b| b.text("status") == Some("Disabled"))
                })
            }
            Fact::NamedGrant => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::iam_actions::ROWS;
    use super::super::iam_gcp;
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// A row that does its deed has the page and the sentence that say so in `proves.tsv`, and no line there is
    /// of a row that does not.
    #[test]
    fn each_row_that_proves_has_its_page() {
        let aws = ROWS.iter().map(|r| {
            let row = format!("aws\t{}\t{}\t{:?}", r.action, r.deed.word(), r.target);
            (row, r.proves)
        });
        let rows: BTreeSet<String> = aws
            .chain(iam_gcp::rows_written())
            .filter(|(_, p)| !matches!(p, Proves::No | Proves::NoStep))
            .map(|(row, _)| row)
            .collect();
        let mut pages: BTreeMap<String, usize> = BTreeMap::new();
        for line in include_str!("proves.tsv").lines() {
            if line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            let [provider, action, deed, target, page, quote] = fields[..] else {
                panic!("not six fields: {line}");
            };
            assert!(page.starts_with("https://docs."), "no page: {line}");
            assert!(quote.len() > 10, "no sentence: {line}");
            *pages
                .entry([provider, action, deed, target].join("\t"))
                .or_default() += 1;
        }
        let twice: Vec<&String> = pages.iter().filter(|(_, n)| **n > 1).map(|p| p.0).collect();
        assert!(twice.is_empty(), "twice in proves.tsv: {twice:?}");
        let written: BTreeSet<String> = pages.into_keys().collect();
        let without: Vec<&String> = rows.difference(&written).collect();
        assert!(without.is_empty(), "rows without a page: {without:?}");
        let extra: Vec<&String> = written.difference(&rows).collect();
        assert!(
            extra.is_empty(),
            "pages of rows that do not prove: {extra:?}"
        );
    }
}
