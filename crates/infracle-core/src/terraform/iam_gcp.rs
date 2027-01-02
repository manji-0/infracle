//! The permission sets of Google Cloud (docs/iam-import.md): a service account of the state is a
//! set whose statements are the grants that name it; a member outside the state (a person, a
//! group, another project's account, an account with no resource) is an identity. A grant's role
//! gives the deeds of the permissions it holds ([`gcp_roles`](super::gcp_roles)), on the
//! declarations under the resource it is on. Projects, folders and organizations are `Account`
//! declarations, nested by `partOf` (docs/grant-scope.md, Scope).

use super::alloydb::{cluster_named, INSTANCE as ALLOYDB};
use super::bucket_names::{self, Empties};
use super::build::{camel, Ids, Pass};
use super::compute_actions;
use super::compute_gcp::gke::{pool_of, project_of_pool, CLUSTER, NODES};
use super::compute_gcp::{self, Runs, DEFAULT_ACCOUNT};
use super::gcp_names::{self, Same, Thing, CRYPTO_KEY, FUNCTION, INSTANCE, JOB, SECRETS, SERVICE};
use super::gcp_roles;
use super::iam_sets::{identity_base, Draft, Item, Outside};
use super::images;
use super::messaging::Notes;
use super::proves::{Fact::*, Proves, Proves::*};
use super::pubsub::callees;
use super::pubsub::{first, full_name, google_managed, policy_bindings};
use super::skeleton::{Deed, Grantee, Hold, Identity, KeyNeed, Proof};
use super::state::{Address, Resource};
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

mod alloydb;
mod calls;
mod deny;
mod gke;
pub(super) mod holders;
mod marks;
mod reads;
mod repositories;
mod storage;

/// The kinds of declaration a GCP row applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Account,
    Topic,
    Run,
    Function,
    Instance,
    Sql,
    /// An instance of AlloyDB, by what acts on it or on its cluster.
    AlloyDb,
    /// A Cloud Storage bucket with its objects (docs/data-policies.md, Decision 11).
    Bucket,
    /// A secret of Secret Manager with its versions, global or regional (Decision 12).
    Secret,
    /// A crypto key of Cloud KMS with its versions (Decision 12).
    Key,
    /// A repository of images of Artifact Registry (docs/compute-roles.md, Implemented (P51g)).
    Repository,
    /// Every instance of the project the grant is on.
    ProjectInstances,
    /// The project, folder or organization the grant is on, as an `Account`: what its allow
    /// policy covers (docs/grant-scope.md, Grant on a set and on an account).
    Policy,
    /// The folders the grant is on or under.
    FolderPolicy,
    /// The organization the grant is on.
    OrganizationPolicy,
    /// Each set a custom role of the projects or the organization the grant covers is granted
    /// to, the role not deleted: adding a permission to the role adds it to every member
    /// (docs/managed-templates.md, Decisions 8 and 12).
    RoleMembers,
    /// The same, of a deleted custom role, which undeleting restores.
    DeletedRoleMembers,
    /// The Google APIs Service Agent of each project the grant covers (Decision 12).
    ApisAgent,
    /// The legacy Cloud Build service account of each project the grant covers (Decision 12).
    BuildAgent,
    /// The set of a signing key of each service account of the projects the grant covers
    /// (docs/data-policies.md, Decision 11).
    Signing,
    /// A managed instance group, by what acts on its manager (docs/compute-roles.md, Decision 4).
    Group,
    /// The same, by what acts on one of its machines, which the state does not hold.
    Machines,
    /// The same, for every group of the project the grant is on.
    ProjectMachines,
    /// Each service account that a new template puts on the machines of a group: those of the projects the
    /// grant covers that hold a group (Decision 12).
    Attached,
    /// A Cloud Run job.
    Job,
    /// A Composer environment.
    Composer,
    /// A GKE cluster (docs/compute-roles.md, Decision 5).
    Cluster,
    /// A node pool of its own resource.
    NodePool,
    /// Each of the two: a node pool runs as its cluster does.
    Kubernetes,
    /// The same, where whoever gets onto a node is in it.
    Nodes,
    /// The calls of a Cloud Run service or of a function: the channel of whoever may call it (docs/callers.md,
    /// Specification of P54d).
    Calls,
    /// Each identity of the workload pools of the projects the grant covers.
    Pools,
    /// The same, of those projects that hold a cluster.
    PoolsOfClusters,
}

impl Kind {
    /// A store that only the permission checks read: its project may not be in the state.
    fn is_store(self) -> bool {
        matches!(
            self,
            Kind::Bucket | Kind::Secret | Kind::Key | Kind::Repository
        )
    }
}

/// What the same member needs beside a permission of [`ROWS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    Nothing,
    /// `iam.serviceAccounts.actAs` on an account that the compute runs as, or may (docs/grant-scope.md,
    /// Decision 9).
    ActAs,
    /// One of [`TEMPLATES`], in any project of the state.
    Template,
    /// `iam.serviceAccounts.actAs` on some account: a new cluster has nodes.
    ActAsAny,
    /// One of these on the same cluster.
    Beside(&'static [&'static str]),
}

impl Need {
    fn of(permission: &str, deed: Deed, kind: Kind, r: Option<&Resource>) -> Need {
        match (deed, kind) {
            (
                Deed::Write,
                Kind::Run
                | Kind::Function
                | Kind::Instance
                | Kind::ProjectInstances
                | Kind::Machines
                | Kind::ProjectMachines,
            ) => Need::ActAs,
            (Deed::Write, Kind::Job) if permission == "run.jobs.update" => Need::ActAs,
            (Deed::Pass, Kind::Attached) => Need::Template,
            (Deed::Assume, Kind::Pools) => Need::ActAsAny,
            (Deed::Write, Kind::Kubernetes) => gke::beside(permission),
            (Deed::Write, Kind::Repository) => repositories::beside(permission, r),
            (Deed::Write, Kind::Bucket) if permission == DELETE_BUCKET => {
                match r.map(bucket_names::empties_google) {
                    Some(Empties::Itself) => Need::Nothing,
                    _ => Need::Beside(&EMPTY_BUCKET),
                }
            }
            (Deed::Write, Kind::Nodes) if permission != "compute.instanceGroupManagers.update" => {
                Need::ActAs
            }
            _ => Need::Nothing,
        }
    }
}

/// The permissions to write a template and to use one that exists, beside each of which
/// `compute.instanceGroupManagers.update` puts any account on the machines of a group (docs/compute-roles.md,
/// Decision 12). The state does not say which templates exist outside it.
const TEMPLATES: [&str; 2] = [
    "compute.instanceTemplates.create",
    "compute.instanceTemplates.useReadOnly",
];
const ACT_AS: &str = "iam.serviceAccounts.actAs";
const EDITOR: &str = "roles/editor";
const DELETE_BUCKET: &str = "storage.buckets.delete";
/// What empties a bucket of Google: its objects one by one, or a rule of its lifecycle.
const EMPTY_BUCKET: [&str; 2] = ["storage.objects.delete", "storage.buckets.update"];

/// `(permission, deed, kind, indirect, source)`: the GCP rows of the action table. An indirect row
/// is an action the seven do not name, written as the deed with its effect, with a note (Decision
/// D-indirect). A `setIamPolicy` on a project, folder or organization is `grant` of that
/// `Account` (docs/grant-scope.md, O1, O2). `iam.serviceAccounts.getOpenIdToken` gives nothing
/// (Decision 10) but the calls of the services that the account may call ([`Reading::by_id_token`]): an ID token is
/// "not directly accepted by most Google APIs". Each row says
/// whether a page states it or it is a reading (docs/managed-templates.md, Decision 10, the GCP
/// rows table); every permission is in the generated role data.
const ROWS: [(&str, Deed, Kind, bool, Source, Proves); 69] = [
    (
        "iam.serviceAccounts.actAs",
        Deed::Pass,
        Kind::Account,
        false,
        Source::Page,
        NoStep,
    ),
    (
        "iam.serviceAccounts.getAccessToken",
        Deed::Assume,
        Kind::Account,
        false,
        Source::Page,
        Alone,
    ),
    (
        "iam.serviceAccounts.implicitDelegation",
        Deed::Assume,
        Kind::Account,
        false,
        Source::Page,
        No,
    ),
    (
        "iam.serviceAccounts.signBlob",
        Deed::Assume,
        Kind::Account,
        false,
        Source::Page,
        No,
    ),
    (
        "iam.serviceAccounts.signJwt",
        Deed::Assume,
        Kind::Account,
        false,
        Source::Page,
        No,
    ),
    (
        "iam.serviceAccountKeys.create",
        Deed::Assume,
        Kind::Account,
        false,
        Source::Page,
        No,
    ),
    (
        "iam.serviceAccounts.setIamPolicy",
        Deed::Assume,
        Kind::Account,
        true,
        Source::Inference,
        No,
    ),
    (
        "resourcemanager.projects.setIamPolicy",
        Deed::Grant,
        Kind::Policy,
        false,
        Source::Page,
        NoStep,
    ),
    (
        "resourcemanager.folders.setIamPolicy",
        Deed::Grant,
        Kind::FolderPolicy,
        false,
        Source::Page,
        NoStep,
    ),
    (
        "resourcemanager.organizations.setIamPolicy",
        Deed::Grant,
        Kind::OrganizationPolicy,
        false,
        Source::Page,
        NoStep,
    ),
    (
        "pubsub.topics.publish",
        Deed::Write,
        Kind::Topic,
        false,
        Source::Page,
        Alone,
    ),
    (
        "pubsub.subscriptions.consume",
        Deed::Read,
        Kind::Topic,
        false,
        Source::Page,
        When(Subscription),
    ),
    (
        "pubsub.topics.delete",
        Deed::Delete,
        Kind::Topic,
        false,
        Source::Page,
        Alone,
    ),
    (
        "run.services.update",
        Deed::Write,
        Kind::Run,
        false,
        Source::Page,
        No,
    ),
    (
        "run.services.delete",
        Deed::Delete,
        Kind::Run,
        false,
        Source::Page,
        Alone,
    ),
    (
        "cloudfunctions.functions.update",
        Deed::Write,
        Kind::Function,
        false,
        Source::Page,
        No,
    ),
    (
        "cloudfunctions.functions.sourceCodeSet",
        Deed::Write,
        Kind::Function,
        false,
        Source::Inference,
        No,
    ),
    (
        "cloudfunctions.functions.delete",
        Deed::Delete,
        Kind::Function,
        false,
        Source::Page,
        Alone,
    ),
    (
        "compute.instances.setMetadata",
        Deed::Write,
        Kind::Instance,
        false,
        Source::Page,
        No,
    ),
    (
        "compute.instances.setServiceAccount",
        Deed::Write,
        Kind::Instance,
        false,
        Source::Inference,
        No,
    ),
    (
        "compute.projects.setCommonInstanceMetadata",
        Deed::Write,
        Kind::ProjectInstances,
        false,
        Source::Page,
        No,
    ),
    (
        "compute.instances.delete",
        Deed::Delete,
        Kind::Instance,
        false,
        Source::Inference,
        Alone,
    ),
    (
        "cloudsql.instances.export",
        Deed::Read,
        Kind::Sql,
        false,
        Source::Page,
        No,
    ),
    (
        "cloudsql.instances.import",
        Deed::Write,
        Kind::Sql,
        false,
        Source::Page,
        No,
    ),
    (
        "cloudsql.users.create",
        Deed::Read,
        Kind::Sql,
        false,
        Source::Inference,
        No,
    ),
    (
        "cloudsql.users.update",
        Deed::Write,
        Kind::Sql,
        false,
        Source::Inference,
        No,
    ),
    (
        "cloudsql.instances.delete",
        Deed::Delete,
        Kind::Sql,
        false,
        Source::Inference,
        When(NoSqlReplica),
    ),
    (
        "iam.roles.update",
        Deed::Grant,
        Kind::RoleMembers,
        false,
        Source::Page,
        NoStep,
    ),
    (
        "iam.roles.undelete",
        Deed::Grant,
        Kind::DeletedRoleMembers,
        false,
        Source::Inference,
        NoStep,
    ),
    (
        "cloudbuild.builds.create",
        Deed::Assume,
        Kind::BuildAgent,
        false,
        Source::Page,
        No,
    ),
    (
        "deploymentmanager.deployments.create",
        Deed::Assume,
        Kind::ApisAgent,
        false,
        Source::Page,
        No,
    ),
    (
        "deploymentmanager.deployments.update",
        Deed::Assume,
        Kind::ApisAgent,
        false,
        Source::Page,
        No,
    ),
    (
        "cloudsql.instances.login",
        Deed::Read,
        Kind::Sql,
        false,
        Source::Inference,
        No,
    ),
    (
        "storage.objects.get",
        Deed::Read,
        Kind::Bucket,
        false,
        Source::Page,
        Alone,
    ),
    (
        "storage.objects.create",
        Deed::Write,
        Kind::Bucket,
        false,
        Source::Page,
        No,
    ),
    (
        "storage.objects.delete",
        Deed::Delete,
        Kind::Bucket,
        false,
        Source::Page,
        No,
    ),
    // The lifecycle rules, which may delete every object, are bucket metadata.
    (
        "storage.buckets.update",
        Deed::Delete,
        Kind::Bucket,
        false,
        Source::Inference,
        No,
    ),
    // Of a bucket that holds code, with what empties it (bucket_names.rs).
    (
        DELETE_BUCKET,
        Deed::Write,
        Kind::Bucket,
        false,
        Source::Inference,
        No,
    ),
    (
        "storage.buckets.setIamPolicy",
        Deed::Grant,
        Kind::Bucket,
        false,
        Source::Page,
        NoStep,
    ),
    (
        "storage.managedFolders.setIamPolicy",
        Deed::Grant,
        Kind::Bucket,
        false,
        Source::Page,
        NoStep,
    ),
    // Only where lists are on ([`Reading::under`]).
    (
        "storage.objects.setIamPolicy",
        Deed::Grant,
        Kind::Bucket,
        false,
        Source::Page,
        NoStep,
    ),
    (
        "storage.hmacKeys.create",
        Deed::Assume,
        Kind::Signing,
        false,
        Source::Inference,
        No,
    ),
    // Secret Manager and Cloud KMS (docs/data-policies.md, Decision 12).
    (
        "secretmanager.versions.access",
        Deed::Read,
        Kind::Secret,
        false,
        Source::Page,
        Alone,
    ),
    (
        "secretmanager.versions.add",
        Deed::Write,
        Kind::Secret,
        false,
        Source::Page,
        Alone,
    ),
    (
        "secretmanager.secrets.delete",
        Deed::Delete,
        Kind::Secret,
        false,
        Source::Page,
        Alone,
    ),
    (
        "secretmanager.versions.destroy",
        Deed::Delete,
        Kind::Secret,
        false,
        Source::Inference,
        No,
    ),
    (
        "secretmanager.secrets.setIamPolicy",
        Deed::Grant,
        Kind::Secret,
        false,
        Source::Inference,
        NoStep,
    ),
    (
        "cloudkms.cryptoKeyVersions.useToDecrypt",
        Deed::Read,
        Kind::Key,
        false,
        Source::Page,
        When(Decrypts),
    ),
    (
        "cloudkms.cryptoKeyVersions.destroy",
        Deed::Delete,
        Kind::Key,
        false,
        Source::Page,
        No,
    ),
    (
        "cloudkms.cryptoKeys.setIamPolicy",
        Deed::Grant,
        Kind::Key,
        false,
        Source::Inference,
        NoStep,
    ),
    // Not from a grant on the key alone ([`Reading::under`]).
    (
        "cloudkms.keyRings.setIamPolicy",
        Deed::Grant,
        Kind::Key,
        false,
        Source::Inference,
        NoStep,
    ),
    // An expiry deletes the secret; an alias, which the update may move, says which version its readers
    // get (Implemented (P50e)).
    (
        "secretmanager.secrets.update",
        Deed::Delete,
        Kind::Secret,
        false,
        Source::Inference,
        No,
    ),
    // As RotateSecret of AWS: a rotation writes a version.
    (
        "secretmanager.secrets.rotate",
        Deed::Write,
        Kind::Secret,
        false,
        Source::Inference,
        No,
    ),
    // A backup holds every version, and a restore writes them to a secret of its own, perhaps in another
    // project. Each half is read as enough (Implemented (P50e)).
    (
        "secretmanager.secrets.backup",
        Deed::Read,
        Kind::Secret,
        false,
        Source::Inference,
        No,
    ),
    (
        "secretmanager.backups.restore",
        Deed::Read,
        Kind::Secret,
        false,
        Source::Inference,
        No,
    ),
    // No deny policy can name it, so none closes the read of a key.
    (
        "cloudkms.cryptoKeyVersions.useToDecryptViaDelegation",
        Deed::Read,
        Kind::Key,
        false,
        Source::Inference,
        No,
    ),
    // Only where the key may be for it ([`applies`]), as the next one.
    (
        "cloudkms.cryptoKeyVersions.useToDecapsulate",
        Deed::Read,
        Kind::Key,
        false,
        Source::Inference,
        When(Decapsulates),
    ),
    (
        "cloudkms.singleTenantHsmInstanceProposals.execute",
        Deed::Delete,
        Kind::Key,
        false,
        Source::Inference,
        No,
    ),
    // It adds a version with a new password of a Cloud SQL user.
    (
        "secretmanager.secrets.enableManagedRotation",
        Deed::Write,
        Kind::Secret,
        false,
        Source::Inference,
        No,
    ),
    // Managed instance groups, Cloud Run jobs and Composer (docs/compute-roles.md, Decision 4). Which of them
    // needs a second permission says [`Need::of`].
    (
        "compute.instanceGroupManagers.update",
        Deed::Write,
        Kind::Group,
        false,
        Source::Inference,
        No,
    ),
    (
        "compute.instanceGroupManagers.delete",
        Deed::Delete,
        Kind::Group,
        false,
        Source::Inference,
        No,
    ),
    (
        "run.jobs.runWithOverrides",
        Deed::Write,
        Kind::Job,
        false,
        Source::Page,
        No,
    ),
    (
        "run.jobs.update",
        Deed::Write,
        Kind::Job,
        false,
        Source::Page,
        No,
    ),
    (
        "run.jobs.delete",
        Deed::Delete,
        Kind::Job,
        false,
        Source::Page,
        Alone,
    ),
    // The caller gives itself the rows above.
    (
        "run.jobs.setIamPolicy",
        Deed::Write,
        Kind::Job,
        false,
        Source::Inference,
        No,
    ),
    (
        "run.services.setIamPolicy",
        Deed::Delete,
        Kind::Run,
        false,
        Source::Inference,
        No,
    ),
    (
        "composer.environments.executeAirflowCommand",
        Deed::Write,
        Kind::Composer,
        false,
        Source::Page,
        No,
    ),
    (
        "composer.environments.update",
        Deed::Write,
        Kind::Composer,
        false,
        Source::Inference,
        No,
    ),
    (
        "composer.environments.delete",
        Deed::Delete,
        Kind::Composer,
        false,
        Source::Inference,
        Alone,
    ),
];

/// A proposal is of an instance of a project, and not of a key ring.
const PROPOSALS: &str = "cloudkms.singleTenantHsmInstanceProposals.execute";

/// The permissions on what holds a secret or a key, or on a copy of it, which a grant on the secret or
/// the key itself does not give.
const ABOVE: [&str; 3] = [
    "cloudkms.keyRings.setIamPolicy",
    PROPOSALS,
    "secretmanager.backups.restore",
];

/// Whether a permission gives its deed on `r`: some do so only where `r` is set for it.
fn applies(permission: &str, r: &Resource) -> bool {
    match permission {
        "storage.objects.setIamPolicy" => !storage::is_uniform(r),
        "cloudkms.cryptoKeyVersions.useToDecapsulate" => {
            matches!(r.attrs.text("purpose"), None | Some("KEY_ENCAPSULATION"))
        }
        "cloudkms.singleTenantHsmInstanceProposals.execute" => {
            super::stores::protection(r).is_none_or(|p| p == "HSM_SINGLE_TENANT")
        }
        _ => true,
    }
}

/// Whether a page states a GCP row, as for the AWS rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Page,
    Inference,
}

/// The permission of an IAM database login (Decision 13).
const LOGIN: &str = "cloudsql.instances.login";

/// The permission that lets a member create a service account in a project (docs/grant-scope.md,
/// Created principals).
const CREATE: &str = "iam.serviceAccounts.create";

/// A row: the permission, its deed, the kind, whether it is indirect, and what it proves.
type RowOf = (&'static str, Deed, Kind, bool, Proves);

/// The rows as `proves.tsv` writes them.
#[cfg(test)]
pub(super) fn rows_written() -> impl Iterator<Item = (String, Proves)> {
    rows()
        .map(|(p, deed, kind, _, proves)| (format!("gcp\t{p}\t{}\t{kind:?}", deed.word()), proves))
}

/// A new database password reads and writes the instance: `cloudsql.users.create` and `.update`
/// each give both; an IAM database login reads and writes what its user may, as `rds-db:connect`
/// does (docs/managed-templates.md, Decision 13).
fn rows() -> impl Iterator<Item = RowOf> {
    let own = ROWS.iter().map(|(p, d, k, i, _, x)| (*p, *d, *k, *i, *x));
    let more = gke::rows().chain(reads::rows());
    let more = more.chain(repositories::rows()).chain(calls::rows());
    let more = more.chain(alloydb::rows());
    own.chain(more).chain([
        ("cloudsql.users.create", Deed::Write, Kind::Sql, false, No),
        ("cloudsql.users.update", Deed::Read, Kind::Sql, false, No),
        (
            "cloudsql.instances.login",
            Deed::Write,
            Kind::Sql,
            false,
            No,
        ),
        (
            "secretmanager.secrets.update",
            Deed::Write,
            Kind::Secret,
            false,
            No,
        ),
        // To no machine at all: "The number of running instances that the managed instance group should
        // maintain" (instanceGroupManagers.resize, which asks for `update`).
        (
            "compute.instanceGroupManagers.update",
            Deed::Delete,
            Kind::Group,
            false,
            No,
        ),
        (
            "compute.instanceGroupManagers.update",
            Deed::Pass,
            Kind::Attached,
            false,
            NoStep,
        ),
        // What writes an instance writes the machines of a group. One that is deleted is made again.
        (
            "compute.instances.setMetadata",
            Deed::Write,
            Kind::Machines,
            false,
            No,
        ),
        (
            "compute.instances.setServiceAccount",
            Deed::Write,
            Kind::Machines,
            false,
            No,
        ),
        (
            "compute.projects.setCommonInstanceMetadata",
            Deed::Write,
            Kind::ProjectMachines,
            false,
            No,
        ),
        ("run.jobs.setIamPolicy", Deed::Delete, Kind::Job, false, No),
        (
            "run.services.setIamPolicy",
            Deed::Write,
            Kind::Run,
            false,
            No,
        ),
    ])
}

/// Whether a row reads the permission on a kind of compute, by the key it has in
/// `compute_actions.tsv`. A new kind has to say which it is.
pub(super) fn reads(permission: &str, compute: &str) -> bool {
    rows().any(|(p, _, kind, _, _)| {
        let key = match kind {
            Kind::Run => Some("run"),
            Kind::Function => Some("cloud-function"),
            Kind::Instance | Kind::ProjectInstances => Some("compute-instance"),
            Kind::Group | Kind::Machines | Kind::ProjectMachines => Some("mig"),
            Kind::Job => Some("run-job"),
            Kind::Composer => Some("composer"),
            Kind::Cluster
            | Kind::NodePool
            | Kind::Kubernetes
            | Kind::Nodes
            | Kind::Pools
            | Kind::PoolsOfClusters => Some("gke"),
            Kind::Account
            | Kind::Topic
            | Kind::Calls
            | Kind::Sql
            | Kind::AlloyDb
            | Kind::Bucket
            | Kind::Secret
            | Kind::Key
            | Kind::Repository
            | Kind::Policy
            | Kind::FolderPolicy
            | Kind::OrganizationPolicy
            | Kind::RoleMembers
            | Kind::DeletedRoleMembers
            | Kind::ApisAgent
            | Kind::BuildAgent
            | Kind::Signing
            | Kind::Attached => None,
        };
        p == permission && key == Some(compute)
    })
}

/// The default account of App Engine: `<project>@appspot.gserviceaccount.com`.
const APP_ENGINE: &str = "@appspot.gserviceaccount.com";

/// The permission an ID token needs, which the table knows gives nothing.
const OPEN_ID_TOKEN: &str = "iam.serviceAccounts.getOpenIdToken";

/// The permissions the import reads of a role: those of the rows, the create, the one known to
/// give nothing, and the deny admin's (`deny.rs`). The projection of the role data holds these.
pub(super) fn read_permissions() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = rows().map(|(p, _, _, _, _)| p).collect();
    out.extend([CREATE, OPEN_ID_TOKEN]);
    out.extend(TEMPLATES);
    out.extend(gke::seconds());
    out.extend(repositories::seconds());
    out.extend(deny::DENY_ADMIN_PERMISSIONS);
    out.extend(calls::BESIDE);
    out.sort_unstable();
    out.dedup();
    out
}

/// The grant resource types the sets are read from.
pub(super) const GRANTS: [&str; 54] = [
    "google_project_iam_member",
    "google_project_iam_binding",
    "google_project_iam_policy",
    "google_folder_iam_member",
    "google_folder_iam_binding",
    "google_folder_iam_policy",
    "google_organization_iam_member",
    "google_organization_iam_binding",
    "google_organization_iam_policy",
    "google_service_account_iam_member",
    "google_service_account_iam_binding",
    "google_service_account_iam_policy",
    "google_pubsub_topic_iam_member",
    "google_pubsub_topic_iam_binding",
    "google_pubsub_topic_iam_policy",
    "google_pubsub_subscription_iam_member",
    "google_pubsub_subscription_iam_binding",
    "google_pubsub_subscription_iam_policy",
    "google_cloud_run_v2_service_iam_member",
    "google_cloud_run_v2_service_iam_binding",
    "google_cloud_run_v2_service_iam_policy",
    "google_cloud_run_service_iam_member",
    "google_cloud_run_service_iam_binding",
    "google_cloud_run_service_iam_policy",
    "google_cloud_run_v2_job_iam_member",
    "google_cloud_run_v2_job_iam_binding",
    "google_cloud_run_v2_job_iam_policy",
    "google_cloudfunctions2_function_iam_member",
    "google_cloudfunctions2_function_iam_binding",
    "google_cloudfunctions2_function_iam_policy",
    "google_compute_instance_iam_member",
    "google_compute_instance_iam_binding",
    "google_compute_instance_iam_policy",
    "google_storage_bucket_iam_member",
    "google_storage_bucket_iam_binding",
    "google_storage_bucket_iam_policy",
    "google_storage_managed_folder_iam_member",
    "google_storage_managed_folder_iam_binding",
    "google_storage_managed_folder_iam_policy",
    "google_secret_manager_secret_iam_member",
    "google_secret_manager_secret_iam_binding",
    "google_secret_manager_secret_iam_policy",
    "google_secret_manager_regional_secret_iam_member",
    "google_secret_manager_regional_secret_iam_binding",
    "google_secret_manager_regional_secret_iam_policy",
    "google_kms_crypto_key_iam_member",
    "google_kms_crypto_key_iam_binding",
    "google_kms_crypto_key_iam_policy",
    "google_artifact_registry_repository_iam_member",
    "google_artifact_registry_repository_iam_binding",
    "google_artifact_registry_repository_iam_policy",
    "google_kms_key_ring_iam_member",
    "google_kms_key_ring_iam_binding",
    "google_kms_key_ring_iam_policy",
];

pub(super) fn has_iam(ids: &Ids<'_>) -> bool {
    // A bucket's lists say who reaches it, with or without a grant in the state.
    !ids.of_type("google_service_account").is_empty()
        || !ids.of_type("google_storage_bucket").is_empty()
        || !ids.of_types(&GRANTS).is_empty()
        // A default account may hold Editor with no grant in the state.
        || ids.resources().iter().any(compute_gcp::may_run_by_default)
}

/// What a member names, read one way by the permission sets and by S3c (Decision 15).
pub(super) enum Member<'m> {
    /// `allUsers` or `allAuthenticatedUsers`: every attacker.
    Anyone,
    /// A service account, by email, that Google does not manage.
    ServiceAccount(&'m str),
    /// An account Google manages for its services: the platform itself.
    Managed,
    /// A person, a group, a domain, or a workload or workforce federation member (P46, O9).
    Outside,
    /// A member form that is not read.
    Unread,
}

/// What `member` names.
pub(super) fn member(member: &str) -> Member<'_> {
    if matches!(member, "allUsers" | "allAuthenticatedUsers") {
        return Member::Anyone;
    }
    if member.starts_with("principal://") || member.starts_with("principalSet://") {
        return Member::Outside;
    }
    let Some((kind, who)) = member.split_once(':') else {
        return Member::Unread;
    };
    match kind {
        "serviceAccount" if google_managed(who) => Member::Managed,
        "serviceAccount" => Member::ServiceAccount(who),
        "user" | "group" | "domain" => Member::Outside,
        _ => Member::Unread,
    }
}

/// An account that Google makes for one of its services, beside those that S3c knows by their domain:
/// `service-<number>@<service>.iam.gserviceaccount.com`, and one of a domain of Google that is of no project.
pub(super) fn is_agent(email: &str) -> bool {
    let (local, domain) = email.rsplit_once('@').unwrap_or_default();
    // Any other domain of Google is of accounts that Google makes, as that of App Engine.
    if domain.ends_with("gserviceaccount.com") && !domain.ends_with(".iam.gserviceaccount.com") {
        return true;
    }
    let is_number = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let of_service = local.strip_prefix("service-").is_some_and(is_number);
    of_service
}

/// The members that the grants of the state name, in the order found.
pub(super) fn members_named(ids: &Ids<'_>) -> Vec<String> {
    let of = |r: &Resource| {
        let a = &r.attrs;
        let mut m: Vec<String> = a.texts("members").into_iter().map(String::from).collect();
        m.extend(a.text("member").map(String::from));
        for (_, members, _) in policy_bindings(a.text("policy_data")) {
            m.extend(members);
        }
        m
    };
    ids.of_types(&GRANTS).into_iter().flat_map(of).collect()
}

/// The projects of the state, in the order found: the `project` of every resource, and the
/// project a service account's email names.
pub(super) fn state_projects<'a>(ids: &Ids<'a>) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for r in ids.resources() {
        let p = if r.tf_type == "google_project" {
            r.attrs.text("project_id")
        } else {
            project_in(ids, r)
        };
        if let Some(p) = p.filter(|p| !p.is_empty()) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// The projects a project grant's `project` names (P46), read one way by the permission sets and
/// by S3c (Decision 15). A project id starts with a letter, so one of digits only is a project
/// number: the `google_project` of the state with that `number`. With none, the grant may be on
/// any project of the state whose number the state does not give (toward reachable), and the
/// second value is the note that says so.
pub(super) fn projects_named(ids: &Ids<'_>, project: &str) -> (Vec<String>, Option<String>) {
    let number = project.strip_prefix("projects/").unwrap_or(project);
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return (vec![number.to_string()], None);
    }
    let known: Vec<(&str, Option<&str>)> = ids
        .of_type("google_project")
        .iter()
        .filter_map(|r| {
            let id = r.attrs.text("project_id")?;
            Some((id, r.attrs.text("number").filter(|n| !n.is_empty())))
        })
        .collect();
    if let Some((id, _)) = known.iter().find(|(_, n)| *n == Some(number)) {
        return (vec![id.to_string()], None);
    }
    let numbered: BTreeSet<&str> = known
        .iter()
        .filter(|(_, n)| n.is_some())
        .map(|(id, _)| *id)
        .collect();
    let candidates: BTreeSet<String> = state_projects(ids)
        .into_iter()
        .filter(|p| !numbered.contains(p))
        .map(str::to_string)
        .collect();
    let reading = if candidates.is_empty() {
        "the grant reaches nothing".to_string()
    } else {
        format!(
            "read as on every project of the state whose number it does not give: {}",
            candidates.iter().cloned().collect::<Vec<_>>().join(", ")
        )
    };
    let note = format!(
        "the project {number} is named by its number, and no google_project of the state has \
         that number; {reading}"
    );
    (candidates.into_iter().collect(), Some(note))
}

/// The name of a bucket as its grants give it: `data` or `b/data`.
fn bucket_name(value: &str) -> &str {
    value.strip_prefix("b/").unwrap_or(value)
}

/// The id of a folder (`folders/123` or `123`) or an organization (`organizations/999`).
fn bare_id(value: &str) -> &str {
    value.rsplit('/').next().unwrap_or(value)
}

/// Where a grant applies.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope<'a> {
    /// The projects, by id: one, or for a project named by a number no `google_project` of the
    /// state has, every project whose number is not known (P46).
    Projects(Vec<String>),
    /// A folder, by id.
    Folder(String),
    /// An organization, by id.
    Organization(String),
    /// A service account, a topic, a service, a function or an instance of the state.
    Resource(&'a Address),
    /// A subscription, which folds into its topic: only consuming applies.
    Subscription {
        topic: Option<&'a Address>,
        of: &'a Address,
    },
    /// The services of Cloud Run that a name is, or may be, of. A function among them is named by the service below it.
    Services(Vec<&'a Address>),
    /// The secrets, keys, services, functions or instances a name may stand for, where the state does not settle which.
    Each(Vec<&'a Address>),
    /// A key ring, by its keys.
    Ring(Vec<&'a Address>),
    /// A service account that is not in the state, by its label, and that something of the state runs as.
    Outside(String),
}

impl Scope<'_> {
    /// It is on resources, and not on the projects that hold them.
    fn is_on_resource(&self) -> bool {
        matches!(
            self,
            Scope::Resource(_)
                | Scope::Subscription { .. }
                | Scope::Services(_)
                | Scope::Each(_)
                | Scope::Ring(_)
                | Scope::Outside(_)
        )
    }
}

#[derive(Clone)]
struct Grant<'a> {
    scope: Scope<'a>,
    role: String,
    member: String,
    condition: Option<String>,
    /// The resource the grant comes from, whose notes name it; an agent's default grant has
    /// none, and its notes name the agent.
    owner: Cow<'a, Address>,
    /// Whether the state proves that it is there, on all of what `scope` names.
    proof: Proof,
}

/// What one grant lets its member do: the item, the permission, and what else the member needs.
type Gave = (Item, &'static str, Need);

/// For one (member, component) takeover dropped for want of `actAs`: the permissions that would
/// have taken it over, and the accounts the component runs as, none of which the member can act as.
type Lacking = (BTreeSet<&'static str>, Vec<Identity>);

pub(super) struct Reading<'p, 'a> {
    p: &'p Pass<'a>,
    ids: &'a Ids<'a>,
    notes: &'p mut Notes,
    outside: &'p mut Outside,
    accounts: Vec<&'a Resource>,
    /// What the compute of the state runs as.
    runs: Vec<(&'a Resource, Vec<Runs<'a>>)>,
    /// The accounts that it may run as and that are not in the state.
    runtime: Vec<RuntimeAccount>,
    by_email: HashMap<&'a str, &'a Resource>,
    /// The declarations a row may name, with their kind and project.
    declared: Vec<(&'a Address, Kind, Option<&'a str>)>,
    /// The projects in which each member may create a service account (Decision 8).
    creates: BTreeMap<Identity, BTreeSet<String>>,
    /// The calls that each service account may make.
    calls_of: BTreeMap<Identity, BTreeSet<Identity>>,
    /// Each custom role a grant names, by id, and the sets it is granted to
    /// (docs/managed-templates.md, Decisions 8 and 12).
    role_members: Vec<(String, Identity)>,
    /// The accounts Google creates and grants by itself that a row acts as (Decision 12).
    agents: Vec<Agent>,
    /// The sets of signing keys that were written, once they are: a rule names no other.
    signing: Option<Vec<Identity>>,
    /// The members of the policies that are of the workload identity pool of a GKE cluster.
    pools: Vec<String>,
    /// The projects and folders the state does not place, each with a folder or an organization that a
    /// grant is on and that may be above it.
    assumed: BTreeSet<(Identity, Identity)>,
    /// The members that the grants name.
    named: BTreeSet<String>,
    /// [`Self::foreign`], once it is asked for.
    foreign: OnceCell<Vec<String>>,
    /// The calls of what anyone may call but for its ingress, which some permissions open.
    opens: BTreeSet<Address>,
}

/// The Google APIs Service Agent or the legacy Cloud Build service account of a project
/// (docs/managed-templates.md, Decision 12).
#[derive(Clone)]
struct Agent {
    kind: Kind,
    project: String,
    /// Its email, when the state gives the project's number.
    email: Option<String>,
    identity: Identity,
}

impl Agent {
    /// The role Google grants it on its project by default, as the pages say.
    fn default_role(&self) -> &'static str {
        if self.kind == Kind::ApisAgent {
            "roles/editor"
        } else {
            "roles/cloudbuild.builds.builder"
        }
    }

    /// The member a grant names it by: its email, or its label when the email is not known.
    fn member(&self) -> String {
        match (&self.email, &self.identity) {
            (Some(e), _) => format!("serviceAccount:{e}"),
            (None, Identity::Credential(label)) => label.clone(),
            _ => unreachable!("an agent is an identity"),
        }
    }
}

/// The two kinds of agent, the permissions whose rows act as each, and how each is named.
const AGENT_KINDS: [(Kind, &str, &str, &str); 2] = [
    (
        Kind::ApisAgent,
        "the Google APIs Service Agent",
        "Cloudservices",
        "cloudservices.gserviceaccount.com",
    ),
    (
        Kind::BuildAgent,
        "the legacy Cloud Build service account",
        "Cloudbuild",
        "cloudbuild.gserviceaccount.com",
    ),
];

/// A service account that some compute of the state runs as, or may, and that is not in the state
/// (docs/compute-roles.md, Implemented (P51c)). The Compute Engine default service account of a project is
/// one: Google creates it and may grant it Editor (Decision 11).
#[derive(Clone)]
struct RuntimeAccount {
    /// `serviceAccount:` and its email, or what it is where the state does not give the number of its
    /// project.
    label: String,
    base: String,
    /// The projects it may be of. `sure`: there is one.
    projects: Vec<String>,
    sure: bool,
    /// It is written as a set. One that the state only names as what something runs as is not.
    written: bool,
}

impl RuntimeAccount {
    fn is_default(&self) -> bool {
        self.label.ends_with(DEFAULT_ACCOUNT) || !self.label.starts_with("serviceAccount:")
    }

    fn may_be_of(&self, projects: &[String]) -> bool {
        self.projects.iter().any(|p| projects.contains(p))
    }
}

/// The projects a resource may be of: `None` for any. `sure`: the state settles it.
struct Homes {
    projects: Option<Vec<String>>,
    sure: bool,
}

impl Homes {
    fn may_be_of(&self, projects: &[String]) -> bool {
        let Some(own) = &self.projects else {
            return true;
        };
        own.iter().any(|p| projects.contains(p))
    }
}

impl<'p, 'a> Reading<'p, 'a> {
    pub(super) fn new(p: &'p Pass<'a>, notes: &'p mut Notes, outside: &'p mut Outside) -> Self {
        Self::when(p, notes, outside, false)
    }

    /// `early`: before the topics, the services and the functions are declared, and with them the calls of each that
    /// somebody makes. All but those calls are declared later whatever is read.
    fn when(p: &'p Pass<'a>, notes: &'p mut Notes, outside: &'p mut Outside, early: bool) -> Self {
        let ids: &'a Ids<'a> = p.ids;
        let accounts: Vec<&'a Resource> = ids.of_type("google_service_account").to_vec();
        let kinds = [
            ("google_service_account", Kind::Account),
            ("google_pubsub_topic", Kind::Topic),
            ("google_cloud_run_v2_service", Kind::Run),
            ("google_cloudfunctions2_function", Kind::Function),
            ("google_compute_instance", Kind::Instance),
            (compute_gcp::GROUPS[0], Kind::Group),
            (compute_gcp::GROUPS[1], Kind::Group),
            (JOB, Kind::Job),
            (compute_gcp::COMPOSER, Kind::Composer),
            (CLUSTER, Kind::Cluster),
            (NODES, Kind::NodePool),
            ("google_sql_database_instance", Kind::Sql),
            (ALLOYDB, Kind::AlloyDb),
            ("google_storage_bucket", Kind::Bucket),
            (SECRETS[0], Kind::Secret),
            (SECRETS[1], Kind::Secret),
            (CRYPTO_KEY, Kind::Key),
            (images::DOCKER, Kind::Repository),
            (callees::CALLS[0], Kind::Calls),
            (callees::CALLS[1], Kind::Calls),
        ];
        let types: Vec<&str> = kinds.iter().map(|(t, _)| *t).collect();
        let declared = ids
            .of_types(&types)
            .into_iter()
            .filter(|r| {
                r.tf_type == "google_service_account"
                    || is_there(p, r)
                    || (early && callees::CALLS.contains(&r.tf_type.as_str()))
            })
            .map(|r| {
                let kind = kinds.iter().find(|(t, _)| *t == r.tf_type).unwrap().1;
                (&r.address, kind, project_in(ids, r))
            })
            .collect();
        Reading {
            p,
            ids,
            notes,
            outside,
            by_email: accounts
                .iter()
                .filter_map(|r| Some((r.attrs.text("email")?, *r)))
                .collect(),
            accounts,
            runs: runs_of(p),
            runtime: Vec::new(),
            declared,
            creates: BTreeMap::new(),
            calls_of: BTreeMap::new(),
            role_members: Vec::new(),
            agents: Vec::new(),
            signing: None,
            pools: Vec::new(),
            assumed: BTreeSet::new(),
            named: members_named(ids).into_iter().collect(),
            foreign: OnceCell::new(),
            opens: match early {
                true => {
                    let all = ids.of_types(&callees::CALLS).into_iter();
                    all.map(|r| r.address.clone()).collect()
                }
                false => p.opens().clone(),
            },
        }
    }

    /// The `Account` of a project (Decision 4), labelled with its id.
    fn project(&mut self, id: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-project:{id}"),
            || format!("GcpProject{}", camel(id)),
            id,
        )
    }

    fn folder(&mut self, id: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-folder:{id}"),
            || format!("GcpFolder{}", camel(id)),
            &format!("folders/{id}"),
        )
    }

    fn organization(&mut self, id: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-organization:{id}"),
            || format!("GcpOrganization{}", camel(id)),
            &format!("organizations/{id}"),
        )
    }

    /// The account of a folder or an organization a `parent`, `folder_id` or `org_id` names.
    fn parent_named(&mut self, value: &str, folder: bool) -> Identity {
        let id = bare_id(value);
        if folder || value.starts_with("folders/") {
            self.folder(id)
        } else {
            self.organization(id)
        }
    }

    /// The projects of the state as accounts, and the ancestry `google_project` and
    /// `google_folder` give (O2).
    fn read_ancestry(&mut self) {
        for p in state_projects(self.ids) {
            self.project(p);
        }
        for f in self.ids.of_type("google_folder") {
            let Some(id) = f
                .attrs
                .text("folder_id")
                .or_else(|| f.attrs.text("name"))
                .map(bare_id)
            else {
                continue;
            };
            let child = self.folder(id);
            if let Some(parent) = f.attrs.text("parent") {
                let parent = self.parent_named(parent, false);
                self.outside.accounts.set_parent(&child, parent);
            }
        }
        for r in self.ids.of_type("google_project") {
            let Some(id) = r.attrs.text("project_id") else {
                continue;
            };
            let child = self.project(id);
            let parent = match (
                r.attrs.text("folder_id").filter(|v| !v.is_empty()),
                r.attrs.text("org_id").filter(|v| !v.is_empty()),
            ) {
                (Some(f), _) => Some(self.parent_named(f, true)),
                (None, Some(o)) => Some(self.organization(bare_id(o))),
                _ => None,
            };
            if let Some(parent) = parent {
                self.outside.accounts.set_parent(&child, parent);
            }
        }
    }

    /// Where a grant is on a folder or an organization, and the state does not say what lies above a
    /// project or its folder, the project may lie in it (toward reachable), with a note (O2, the
    /// fallback). No `partOf` says so, which would let a deny policy of the folder close what may lie
    /// elsewhere.
    fn assume_places(&mut self, grants: &[Grant<'a>]) {
        for g in grants {
            self.assume_place(&g.scope, &g.owner);
        }
    }

    fn assume_place(&mut self, scope: &Scope<'a>, owner: &Address) {
        let (above, word) = match scope {
            Scope::Folder(id) => (self.folder(id), format!("folders/{id}")),
            Scope::Organization(id) => (self.organization(id), format!("organizations/{id}")),
            _ => return,
        };
        for p in [self.unplaced(&above), self.foreign().to_vec()].concat() {
            let project = self.project(&p);
            let top = self.outside.accounts.top(&project);
            let what = match &top {
                _ if top == project => {
                    format!("no google_project of the state gives where the project {p} lies")
                }
                Identity::Scope(k) => {
                    let Some(folder) = k.strip_prefix("gcp-folder:") else {
                        continue;
                    };
                    format!("no google_folder of the state gives where folders/{folder} lies")
                }
                _ => continue,
            };
            if self.assumed.insert((top, above.clone())) {
                let note = format!("{what}; {word} is read as above it");
                // What such a grant reaches is marked ([`Self::proof`]).
                self.notes.gave(owner, note);
            }
        }
    }

    /// Every grant that is read, in the order of the state, those that the import assumes after them: the default role of
    /// each default account of Compute Engine and of each agent that a row acts as.
    fn read_grants(&mut self) -> Vec<Grant<'a>> {
        let types = self.ids.of_types(&GRANTS).into_iter();
        let mut grants: Vec<Grant<'a>> = types.flat_map(|r| self.grants_of(r)).collect();
        grants.extend(self.list_grants());
        self.assume_places(&grants);
        self.find_pools(&grants);
        self.find_runtime(&grants);
        grants.extend(self.editor_grants());
        // The accounts Google creates and grants by itself that the rows act as, with the role
        // each holds by default (Decision 12).
        self.find_agents(&grants);
        grants.extend(self.agent_grants());
        grants
    }

    /// The sets of the service accounts, in state order, then the sets the members may create;
    /// the identities go to `outside`.
    pub(super) fn sets(&mut self) -> Vec<Draft> {
        self.read_ancestry();
        let mut drafts: Vec<Draft> = Vec::new();
        for r in self.accounts.clone() {
            let mut d = Draft::new(
                Identity::Resource(r.address.clone()),
                super::build::base_name(r),
                r.address.to_string(),
                None,
            );
            d.account = project_of_resource(r).map(|p| self.project(p));
            d.deny = self.doubt_account(r);
            drafts.push(d);
        }
        let grants = self.read_grants();
        self.note_invokers(&grants);
        let projects = self.covered(&grants);
        let grants = self.with_convenience(grants, &projects);
        // The members of each custom role (Decisions 8 and 12).
        for g in &grants {
            if g.role.starts_with("projects/") || g.role.starts_with("organizations/") {
                if let Some(holder) = self.holder(&g.member, &g.owner) {
                    if !self
                        .role_members
                        .contains(&(g.role.clone(), holder.clone()))
                    {
                        self.role_members.push((g.role.clone(), holder));
                    }
                }
            }
        }
        // Who may create a service account where (Decision 8): a grant of a role that holds the
        // create on a project, or a folder or organization above it.
        for g in &grants {
            if !self.permissions(&g.role, &g.owner).contains(&CREATE) {
                continue;
            }
            let Some(holder) = self.holder(&g.member, &g.owner) else {
                continue;
            };
            let projects = self.projects_under(&g.scope);
            self.creates.entry(holder).or_default().extend(projects);
        }
        self.note_compute_actions(&grants);
        if self.declared.iter().any(|(_, k, _)| *k == Kind::Calls) {
            self.find_calls_of_accounts(&grants);
        }
        // The roles that hold no permission of the table, by the set they are granted to: the
        // set's address, or an identity's label (P46, the GCP twin of O3).
        let mut silent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut gave: Vec<(Identity, String, Vec<Gave>)> = Vec::new();
        for g in &grants {
            let holder = if self.anyone_on_bucket(g) {
                Some(Identity::Credential("*".to_string()))
            } else {
                self.holder(&g.member, &g.owner)
            };
            let Some(holder) = holder else {
                continue;
            };
            let (items, none) = self.items(g, &holder);
            if let Some(title) = &g.condition {
                // Each item of it is marked ([`Self::proof`]).
                self.notes.gave(
                    &g.owner,
                    format!(
                        "the condition {title} is not read; read as granting {} to {}",
                        g.role, g.member
                    ),
                );
            }
            let key = match &holder {
                Identity::Resource(a) => a.to_string(),
                Identity::Credential(label) => label.clone(),
                _ => continue,
            };
            // A basic role gives through the convenience values of a bucket what its own permissions
            // do not (`storage.rs`).
            let through_bucket = gcp_roles::LEGACY_BASIC.contains(&g.role.as_str())
                && grants.iter().any(|x| {
                    x.owner == g.owner && x.member == g.member && self.is_bucket_scope(&x.scope)
                });
            if none && !through_bucket {
                silent
                    .entry(key.clone())
                    .or_default()
                    .insert(g.role.clone());
            }
            if gcp_roles::LEGACY_BASIC.contains(&g.role.as_str()) {
                self.notes.less(
                    &key,
                    format!(
                        "{} is a legacy basic role: its members also get what BigQuery special \
                         group membership gives, which the import does not model",
                        g.role
                    ),
                );
            }
            gave.push((holder, g.member.clone(), items));
        }
        // A takeover of compute needs `actAs` on an account it runs as, held by the same member across all
        // its grants (Decision 9), and a new template the permission to write one.
        let mut passes: BTreeMap<Identity, BTreeSet<Identity>> = BTreeMap::new();
        for (holder, _, items) in &gave {
            for (item, permission, _) in items {
                if let (&ACT_AS, Grantee::Decl(t)) = (permission, &item.target) {
                    passes.entry(holder.clone()).or_default().insert(t.clone());
                }
            }
        }
        let mut templates: BTreeSet<Identity> = BTreeSet::new();
        for g in &grants {
            let held = self.permissions(&g.role, &g.owner);
            if !g.scope.is_on_resource() && TEMPLATES.iter().any(|p| held.contains(p)) {
                templates.extend(self.holder(&g.member, &g.owner));
            }
        }
        let seconds = self.seconds_held(&grants);
        let unwritten: BTreeSet<Identity> = self
            .runtime
            .iter()
            .filter(|x| !x.written)
            .map(|x| Identity::Credential(x.label.clone()))
            .collect();
        let mut lacking: BTreeMap<(String, Address), Lacking> = BTreeMap::new();
        let mut halves: BTreeSet<(Address, String)> = BTreeSet::new();
        let mut taken: BTreeSet<String> = BTreeSet::new();
        for (holder, member, items) in gave {
            let held = passes.get(&holder);
            let mut kept: Vec<Item> = Vec::new();
            for (item, permission, need) in items {
                let Grantee::Decl(target) = &item.target else {
                    continue;
                };
                if unwritten.contains(target)
                    || (need == Need::Template && !templates.contains(&holder))
                    || (need == Need::ActAsAny && held.is_none())
                {
                    continue;
                }
                if let (Need::Beside(one_of), Identity::Resource(on)) = (need, target) {
                    let has =
                        |p: &&'static str| seconds.contains(&(holder.clone(), *p, target.clone()));
                    if !one_of.iter().any(has) {
                        let text = format!(
                            "{member} holds {permission} but not {}; read as not writing it",
                            one_of.join(" or ")
                        );
                        halves.insert((on.clone(), text));
                        continue;
                    }
                }
                if let (Need::ActAs, Identity::Resource(component)) = (need, target) {
                    let missing = self.runtime_of(component);
                    let may = missing.is_empty()
                        || held.is_some_and(|h| missing.iter().any(|a| h.contains(a)));
                    if !may {
                        let e = lacking
                            .entry((member.clone(), component.clone()))
                            .or_insert_with(|| (BTreeSet::new(), missing));
                        e.0.insert(permission);
                        continue;
                    }
                }
                if let (Deed::Assume, Identity::Credential(label)) = (item.deed, target) {
                    if self.pools.contains(label) {
                        taken.insert(label.clone());
                    }
                }
                kept.push(item);
            }
            match &holder {
                Identity::Resource(a) => {
                    if let Some(d) = drafts
                        .iter_mut()
                        .find(|d| d.identity == Identity::Resource(a.clone()))
                    {
                        d.allow.extend(kept);
                    }
                }
                Identity::Credential(label) => {
                    let base = if label == "*" {
                        "IdentityAnyone".to_string()
                    } else {
                        member_base(label)
                    };
                    self.outside.get(label, || base).allow.extend(kept);
                }
                _ => {}
            }
        }
        // Who may act as a workload identity says the right on the clusters of its project.
        for label in taken {
            let base = member_base(&label);
            self.outside.get(&label, || base).trusts = None;
        }
        for ((member, component), (permissions, missing)) in lacking {
            let names: Vec<String> = missing.iter().map(|i| self.name_of(i)).collect();
            self.notes.less(
                &component,
                format!(
                    "{member} holds {} but not iam.serviceAccounts.actAs on {}; read as not \
                     taking it over",
                    permissions.into_iter().collect::<Vec<_>>().join(", "),
                    names.join(", ")
                ),
            );
        }
        for (on, text) in halves {
            self.notes.less(&on, text);
        }
        for (owner, roles) in silent {
            let roles: Vec<String> = roles.into_iter().collect();
            self.notes.less(
                owner,
                format!(
                    "{} {} no permission of the action table; read as giving nothing",
                    roles.join(", "),
                    if roles.len() == 1 { "holds" } else { "hold" }
                ),
            );
        }
        // The sets the members may create, one per project (Decision 8). Created in the project,
        // so no pattern matches it, and held by its creators by the rows they hold on the
        // project's accounts.
        let mut made: BTreeMap<String, Vec<Identity>> = BTreeMap::new();
        for (holder, projects) in &self.creates {
            for p in projects {
                made.entry(p.clone()).or_default().push(holder.clone());
            }
        }
        for (project, creators) in made {
            let mut d = Draft::new(
                Identity::Created(format!("serviceAccount:{project}")),
                format!("ServiceAccountCreated{}", camel(&project)),
                format!("a service account created in {project}"),
                None,
            );
            d.account = Some(self.project(&project));
            d.created_by = creators;
            drafts.push(d);
        }
        self.read_public(&grants, &mut drafts);
        self.write_signing(&mut drafts);
        for (a, _, _) in self.declared.iter().filter(|(_, k, _)| k.is_store()) {
            self.outside
                .shareable
                .push(Identity::Resource((*a).clone()));
        }
        self.read_deny_policies(&grants, &mut drafts);
        self.doubt_guardrails();
        self.place();
        drafts
    }

    /// What the import does not read of the permissions on compute that each set holds
    /// (docs/compute-roles.md, Implemented (P51a)). A condition of the grant is not read.
    fn note_compute_actions(&mut self, grants: &[Grant<'a>]) {
        // A cluster the state does not hold, by a member of its workload identity pool.
        let pools: Vec<(String, String)> = self
            .pools
            .iter()
            .filter_map(|m| Some((project_of_pool(pool_of(m)?).to_string(), m.clone())))
            .collect();
        let permissions = compute_actions::permissions();
        let mut held: BTreeMap<String, compute_actions::Held<'a>> = BTreeMap::new();
        for g in grants {
            let key = match self.holder(&g.member, &g.owner) {
                Some(Identity::Resource(a)) => a.to_string(),
                Some(Identity::Credential(label)) => label,
                _ => continue,
            };
            let (has, via) = match role_holds(self.ids, &g.role, &permissions) {
                RoleContent::Inactive(_) => continue,
                RoleContent::Unknown(_) => (
                    permissions.clone(),
                    compute_actions::Via::Wide(g.role.clone()),
                ),
                RoleContent::Held(h) if gcp_roles::LEGACY_BASIC.contains(&g.role.as_str()) => {
                    (h, compute_actions::Via::Wide(g.role.clone()))
                }
                RoleContent::Held(h) if g.role.starts_with("roles/") => {
                    (h, compute_actions::Via::Pattern(g.role.clone()))
                }
                RoleContent::Held(h) => (h, compute_actions::Via::Named),
            };
            if has.is_empty() {
                continue;
            }
            let on_resource = g.scope.is_on_resource();
            let projects = if on_resource {
                Vec::new()
            } else {
                self.projects_under(&g.scope)
            };
            let covers = |r: &Resource| match &g.scope {
                Scope::Resource(a) => **a == r.address,
                Scope::Each(those) => those.contains(&&r.address),
                // What the service below a function gives on it says its row.
                Scope::Services(those) => those.contains(&&r.address) && r.tf_type == SERVICE,
                _ if on_resource => false,
                _ => project_of_resource(r).is_none_or(|p| projects.iter().any(|x| x == p)),
            };
            let pool = pools
                .iter()
                .find(|(p, _)| projects.iter().any(|x| x == p))
                .map(|(_, m)| m.as_str());
            let e = held.entry(key).or_default();
            compute_actions::add_google(e, self.ids, &has, &via, &covers, pool);
        }
        for (set, held) in held {
            held.write(&set, self.ids, self.notes);
        }
    }

    /// The agents of the projects (Decision 12): one of a kind for each project where a member
    /// holds a permission whose row acts as it, or a grant of the state names its email, and so on
    /// through the agents' own default roles until none is added.
    fn find_agents(&mut self, grants: &[Grant<'a>]) {
        let mut wanted: BTreeSet<(usize, String)> = BTreeSet::new();
        for p in state_projects(self.ids) {
            for (k, kind) in AGENT_KINDS.iter().enumerate() {
                if let Some(email) = self.agent_email(kind.0, p) {
                    let m = format!("serviceAccount:{email}");
                    if grants.iter().any(|g| g.member == m) {
                        wanted.insert((k, p.to_string()));
                    }
                }
            }
        }
        loop {
            let agents: Vec<(usize, String)> = wanted.iter().cloned().collect();
            let emails: Vec<String> = agents
                .iter()
                .filter_map(|(k, p)| self.agent_email(AGENT_KINDS[*k].0, p))
                .map(|e| format!("serviceAccount:{e}"))
                .collect();
            let mut held: Vec<(String, Scope<'a>)> = grants
                .iter()
                .filter(|g| {
                    emails.contains(&g.member)
                        || self.runtime.iter().any(|x| x.label == g.member)
                        || !matches!(member(&g.member), Member::Managed | Member::Unread)
                })
                .map(|g| (g.role.clone(), g.scope.clone()))
                .collect();
            for (k, p) in &agents {
                let agent = self.make_agent(*k, p);
                if !self.default_removed(&agent) {
                    held.push((
                        agent.default_role().to_string(),
                        Scope::Projects(vec![p.clone()]),
                    ));
                }
            }
            let before = wanted.len();
            for (role, scope) in held {
                let perms = match role_content(self.ids, &role) {
                    RoleContent::Held(h) => h,
                    RoleContent::Inactive(_) => Vec::new(),
                    RoleContent::Unknown(_) => read_permissions(),
                };
                for (permission, _, kind, _, _) in rows() {
                    let Some(k) = AGENT_KINDS.iter().position(|a| a.0 == kind) else {
                        continue;
                    };
                    if perms.contains(&permission) {
                        for p in self.projects_under(&scope) {
                            wanted.insert((k, p));
                        }
                    }
                }
            }
            if wanted.len() == before {
                break;
            }
        }
        for (k, p) in wanted {
            let agent = self.make_agent(k, &p);
            let Identity::Credential(label) = &agent.identity else {
                continue;
            };
            let (_, _, word, _) = AGENT_KINDS[k];
            let mut d = Draft::new(
                agent.identity.clone(),
                format!("Identity{word}{}", camel(&p)),
                label.clone(),
                None,
            );
            d.account = Some(self.project(&p));
            self.outside.drafts.push(d);
            if agent.email.is_none() {
                let default = if self.default_removed(&agent) {
                    format!(
                        "an authoritative binding of {} on the project leaves it out",
                        agent.default_role()
                    )
                } else {
                    match agent.kind {
                        Kind::ApisAgent => format!("it is read with {}", agent.default_role()),
                        _ => format!(
                            "it is read with {}, which Google grants it by default",
                            agent.default_role()
                        ),
                    }
                };
                // The default role of an agent is marked ([`Self::agent_grants`]).
                self.notes.gave(
                    label,
                    format!(
                        "its email needs the number of {p}, which no google_project of the state \
                         gives, so no grant of the state is read as naming it; {default}"
                    ),
                );
            }
            if agent.kind == Kind::ApisAgent && !self.default_removed(&agent) {
                self.notes.gave(
                    label,
                    format!(
                        "Google grants it {} where the project was created before April 2026 or has the \
                         Cloud Deployment Manager API enabled, which the state does not say; it is read as \
                         holding it",
                        agent.default_role()
                    ),
                );
            }
            self.agents.push(agent);
        }
    }

    fn make_agent(&self, k: usize, project: &str) -> Agent {
        let (kind, what, _, _) = AGENT_KINDS[k];
        Agent {
            kind,
            project: project.to_string(),
            email: self.agent_email(kind, project),
            identity: Identity::Credential(format!("{what} of {project}")),
        }
    }

    /// The email of an agent of the project: its number at the agent's domain.
    fn agent_email(&self, kind: Kind, project: &str) -> Option<String> {
        let (_, _, _, domain) = AGENT_KINDS.iter().find(|a| a.0 == kind)?;
        let number = self
            .ids
            .of_type("google_project")
            .iter()
            .find(|r| r.attrs.text("project_id") == Some(project))?
            .attrs
            .text("number")
            .filter(|n| !n.is_empty())?;
        Some(format!("{number}@{domain}"))
    }

    /// Whether the state shows that the agent's default role was taken away: an authoritative
    /// binding of that role on its project (`google_project_iam_binding`, or a binding of
    /// `google_project_iam_policy`) with no condition that does not name it. Without its email,
    /// a binding that names any account of the agent's domain may name it.
    fn default_removed(&self, agent: &Agent) -> bool {
        let role = agent.default_role();
        let (_, _, _, domain) = AGENT_KINDS
            .iter()
            .find(|a| a.0 == agent.kind)
            .expect("an agent kind");
        let names = |members: &[String]| match &agent.email {
            Some(e) => members.contains(&format!("serviceAccount:{e}")),
            None => members.iter().any(|m| m.ends_with(&format!("@{domain}"))),
        };
        let on = |r: &Resource| {
            r.attrs
                .text("project")
                .is_some_and(|p| projects_named(self.ids, p).0.contains(&agent.project))
        };
        for r in self.ids.of_type("google_project_iam_binding") {
            let conditioned = first(&r.attrs, "condition").is_some_and(|c| !c.is_empty());
            let members: Vec<String> = r
                .attrs
                .texts("members")
                .into_iter()
                .map(String::from)
                .collect();
            if on(r) && !conditioned && r.attrs.text("role") == Some(role) && !names(&members) {
                return true;
            }
        }
        for r in self.ids.of_type("google_project_iam_policy") {
            if !on(r) {
                continue;
            }
            for (brole, members, condition) in policy_bindings(r.attrs.text("policy_data")) {
                if brole == role && condition.is_none() && !names(&members) {
                    return true;
                }
            }
        }
        false
    }

    /// The grant of each agent's default role on its project, unless the state shows it was taken
    /// away (Decision 12).
    fn agent_grants(&self) -> Vec<Grant<'a>> {
        let mut out = Vec::new();
        for agent in &self.agents {
            if self.default_removed(agent) {
                continue;
            }
            let Identity::Credential(label) = &agent.identity else {
                continue;
            };
            out.push(Grant {
                scope: Scope::Projects(vec![agent.project.clone()]),
                role: agent.default_role().to_string(),
                member: agent.member(),
                condition: None,
                proof: Proof::Assumed,
                owner: Cow::Owned(Address::new(label.clone())),
            });
        }
        out
    }

    /// The members of the custom roles of the projects or the organization a scope covers, the
    /// roles deleted or not (Decisions 8 and 12).
    fn role_members_under(&mut self, scope: &Scope<'a>, deleted: bool) -> Vec<Identity> {
        let projects = self.projects_under(scope);
        let org = match scope {
            Scope::Organization(id) => Some(id.clone()),
            _ => None,
        };
        let roles = custom_roles(self.ids);
        let mut out: Vec<Identity> = Vec::new();
        for (role, holder) in &self.role_members {
            let parts: Vec<&str> = role.split('/').collect();
            let under = match parts.as_slice() {
                ["projects", p, "roles", _] => projects.iter().any(|x| x == p),
                ["organizations", o, "roles", _] => org.as_deref() == Some(*o),
                _ => false,
            };
            let is_deleted = roles.iter().any(|r| {
                (r.id() == Some(role.as_str()) || r.attrs.text("name") == Some(role.as_str()))
                    && r.attrs.flag("deleted") == Some(true)
            });
            if under && is_deleted == deleted && !out.contains(holder) {
                out.push(holder.clone());
            }
        }
        out
    }

    /// Whether an IAM database login to the instance at `instance` gives `member` anything: the
    /// state lists no IAM user of the instance, or one is the member or a group, whose members the
    /// state does not give (Decision 13). A member that is not one person or one service account
    /// (a group, a domain, a principal set) may hold a listed user, so it is admitted too.
    fn iam_users_admit(&self, instance: &Address, member: &str) -> bool {
        let Some(email) = member
            .strip_prefix("user:")
            .or_else(|| member.strip_prefix("serviceAccount:"))
        else {
            return true;
        };
        let Some(r) = self.ids.resources().iter().find(|r| &r.address == instance) else {
            return true;
        };
        let name = r.attrs.text("name");
        let project = project_of_resource(r);
        let users: Vec<&Resource> = self
            .ids
            .of_type("google_sql_user")
            .iter()
            .copied()
            .filter(|u| u.attrs.text("instance").is_some() && u.attrs.text("instance") == name)
            .filter(|u| u.attrs.text("project").is_none() || u.attrs.text("project") == project)
            .filter(|u| {
                matches!(
                    u.attrs.text("type"),
                    Some("CLOUD_IAM_USER" | "CLOUD_IAM_SERVICE_ACCOUNT" | "CLOUD_IAM_GROUP")
                )
            })
            .collect();
        if users.is_empty()
            || users
                .iter()
                .any(|u| u.attrs.text("type") == Some("CLOUD_IAM_GROUP"))
        {
            return true;
        }
        // A service account's database user is its email without `.gserviceaccount.com`
        // (PostgreSQL) or the part before `@` (MySQL).
        users.iter().any(|u| {
            u.attrs.text("name").is_some_and(|n| {
                n == email
                    || Some(n) == email.strip_suffix(".gserviceaccount.com")
                    || (member.starts_with("serviceAccount:") && email.split('@').next() == Some(n))
            })
        })
    }

    /// The text a note names a set by: its address or its label.
    fn name_of(&self, identity: &Identity) -> String {
        match identity {
            Identity::Resource(a) => a.to_string(),
            Identity::Credential(label) => label.clone(),
            other => format!("{other:?}"),
        }
    }

    /// The projects outside a folder or an organization that the state does not prove to be: it does
    /// not say what lies above them, or above the folder they are in. A folder below that one is not
    /// above it.
    fn unplaced(&self, above: &Identity) -> Vec<String> {
        let is_kind =
            |i: &Identity, kind: &str| matches!(i, Identity::Scope(k) if k.starts_with(kind));
        if is_kind(above, "gcp-project:") {
            return Vec::new();
        }
        let resources = self.ids.of_type("google_project").iter();
        let placed: BTreeSet<Identity> = resources
            .filter_map(|r| r.attrs.text("project_id"))
            .map(|p| Identity::Scope(format!("gcp-project:{p}")))
            .collect();
        let accounts = &self.outside.accounts;
        self.projects_where(|p| {
            let top = accounts.top(p);
            let known = placed.contains(&top) || is_kind(&top, "gcp-organization:");
            !known && !accounts.within(p, above) && !accounts.within(above, &top)
        })
    }

    /// The projects a grant on a scope may reach: its own, or those that lie in a folder or an
    /// organization or may ([`Self::assume_places`]).
    fn projects_under(&mut self, scope: &Scope<'a>) -> Vec<String> {
        let mut out = self.projects_in(scope);
        out.extend(self.projects_assumed(scope));
        out
    }

    /// The projects that the state shows by nothing but the accounts that its grants name.
    fn foreign(&self) -> &[String] {
        self.foreign.get_or_init(|| self.find_foreign())
    }

    fn find_foreign(&self) -> Vec<String> {
        let own = state_projects(self.ids);
        let mut out: BTreeSet<String> = BTreeSet::new();
        for label in &self.named {
            // An agent of Google lies in a project of Google. That of App Engine lies in the project it is named by.
            let Member::ServiceAccount(email) = member(label) else {
                continue;
            };
            if is_agent(email) && !email.ends_with(APP_ENGINE) {
                continue;
            }
            if let (projects, true) = self.homes_of_member(label) {
                out.extend(projects);
            }
        }
        out.retain(|p| !own.contains(&p.as_str()));
        out.into_iter().collect()
    }

    /// Those of [`Self::foreign`] that may lie in a folder or an organization, as a project of the state whose place it
    /// does not give.
    fn foreign_under(&mut self, scope: &Scope<'a>) -> Vec<String> {
        let Some(above) = self.account_of(scope) else {
            return Vec::new();
        };
        let mut out = self.foreign().to_vec();
        let of = |p: &String| Identity::Scope(format!("gcp-project:{p}"));
        out.retain(|p| self.assumed.contains(&(of(p), above.clone())));
        out
    }

    /// The projects the state proves to lie in a scope.
    fn projects_in(&mut self, scope: &Scope<'a>) -> Vec<String> {
        if let Scope::Projects(ps) = scope {
            return ps.clone();
        }
        let Some(above) = self.account_of(scope) else {
            return Vec::new();
        };
        let accounts = &self.outside.accounts;
        self.projects_where(|p| accounts.within(p, &above))
    }

    /// The projects that only may lie in a scope, with those that the state shows by an account alone.
    fn may_lie_in(&mut self, scope: &Scope<'a>) -> Vec<String> {
        let mut out = self.projects_assumed(scope);
        out.extend(self.foreign_under(scope));
        out
    }

    /// The projects that only may lie in a scope.
    fn projects_assumed(&mut self, scope: &Scope<'a>) -> Vec<String> {
        let Some(above) = self.account_of(scope) else {
            return Vec::new();
        };
        let accounts = &self.outside.accounts;
        let assumed = |p: &Identity| self.assumed.contains(&(accounts.top(p), above.clone()));
        self.projects_where(assumed)
    }

    fn projects_where(&self, is: impl Fn(&Identity) -> bool) -> Vec<String> {
        let projects = state_projects(self.ids).into_iter();
        projects
            .filter(|p| is(&Identity::Scope(format!("gcp-project:{p}"))))
            .map(str::to_string)
            .collect()
    }

    /// The account of a folder or an organization.
    fn account_of(&mut self, scope: &Scope<'a>) -> Option<Identity> {
        match scope {
            Scope::Folder(id) => Some(self.folder(id)),
            Scope::Organization(id) => Some(self.organization(id)),
            _ => None,
        }
    }

    /// The accounts of the components and of the identities (Decision 4, Decision 7): a
    /// component lives in its project; a person or a group in the account of its domain; another
    /// project's service account in that project; a federation member in its pool.
    fn place(&mut self) {
        self.place_components();
        self.place_members();
    }

    /// The accounts of a state with no service account and no grant: the projects of the state
    /// with the ancestry `google_project` and `google_folder` give, and each declared component
    /// in its project, as in a state with IAM.
    pub(super) fn place_only(&mut self) {
        self.read_ancestry();
        self.place_components();
        for ty in storage::LISTS {
            for r in self.ids.of_type(ty) {
                self.outside.unmodeled.push(r.address.clone());
            }
        }
    }

    /// Each declared component in its project, and every other component in the project its own
    /// resource names: a forwarding rule, a Cloud NAT, and a part of a role (the primary of a
    /// Cloud SQL instance) by the role's resource. A declared target that is a role is placed
    /// too, for the scope of its name; its parts carry the `account`.
    fn place_components(&mut self) {
        // A policy says who calls and who publishes.
        let channels = self.declared.iter();
        for (a, ..) in channels.filter(|(_, k, _)| matches!(k, Kind::Topic | Kind::Calls)) {
            let channel = Identity::Resource((*a).clone());
            self.outside.shareable.push(channel);
        }
        let resources = self.ids.resources();
        let find = |a: &Address| resources.iter().find(|r| &r.address == a);
        let mut placed: Vec<(Identity, String)> = self
            .declared
            .iter()
            .filter(|(_, k, _)| *k != Kind::Account)
            .filter_map(|(a, _, _)| {
                Some((
                    Identity::Resource((*a).clone()),
                    own_project(self.ids, find(a)?)?.to_string(),
                ))
            })
            .collect();
        for (key, address) in self.p.component_sources() {
            let Some(r) = find(&address).filter(|r| r.tf_type.starts_with("google_")) else {
                continue;
            };
            if let Some(project) = own_project(self.ids, r) {
                if !placed.iter().any(|(k, _)| k == &key) {
                    placed.push((key, project.to_string()));
                }
            }
        }
        super::stores::note_unread(self.ids, "google_", self.notes);
        self.find_encryption();
        let mut stores = vec!["google_storage_bucket", CRYPTO_KEY, images::DOCKER];
        stores.extend(SECRETS);
        for r in self.ids.of_types(&stores) {
            if own_project(self.ids, r).is_none() {
                // A grant on a project does not surely reach it, and a component with no `account` is marked by that.
                self.notes.place(
                    &r.address,
                    "the state does not give its project, so it is read as in every project",
                );
            }
        }
        for (component, project) in placed {
            let account = self.project(&project);
            if !self.outside.placed.iter().any(|(c, _)| c == &component) {
                self.outside.placed.push((component, account));
            }
        }
    }

    /// The keys of every component (docs/data-policies.md, Decision 7). A service agent uses the key,
    /// so a reader is asked for none.
    fn find_encryption(&mut self) {
        for (identity, address) in self.p.component_sources() {
            let resources = self.ids.resources();
            let Some(r) = resources.iter().find(|r| r.address == address) else {
                continue;
            };
            let keys = super::stores::google_keys_of(r, self.ids, self.notes);
            if !keys.is_empty() {
                let keys = keys
                    .iter()
                    .map(|k| (Identity::Resource(k.address.clone()), KeyNeed::No));
                self.outside.encrypted.push((identity, keys.collect()));
            }
        }
    }

    /// The account of each identity of a member that has none yet.
    fn place_members(&mut self) {
        let labels: Vec<String> = self
            .outside
            .drafts
            .iter()
            .filter(|d| d.account.is_none())
            .map(|d| d.label.clone())
            .collect();
        for label in labels {
            let Some(account) = self.member_account(&label) else {
                continue;
            };
            if let Some(d) = self.outside.drafts.iter_mut().find(|d| d.label == label) {
                d.account = Some(account);
            }
        }
    }

    /// The account a member outside the state lives in. None for the anonymous members, and for
    /// a Compute Engine default account whose project number the state does not give.
    fn member_account(&mut self, label: &str) -> Option<Identity> {
        if let Some(path) = label
            .strip_prefix("principal://")
            .or_else(|| label.strip_prefix("principalSet://"))
        {
            let segments: Vec<&str> = path.split('/').collect();
            let at = segments
                .iter()
                .position(|s| *s == "workloadIdentityPools" || *s == "workforcePools")?;
            let pool = segments.get(at + 1)?;
            let key = segments[1..at + 2].join("/");
            let kind = if segments[at] == "workforcePools" {
                "Workforce"
            } else {
                "Workload"
            };
            return Some(self.outside.accounts.get(
                &format!("gcp-pool:{key}"),
                || format!("Gcp{kind}Pool{}", camel(pool)),
                &key,
            ));
        }
        let (kind, who) = label.split_once(':')?;
        match kind {
            "user" | "group" => {
                let domain = who.rsplit_once('@')?.1;
                Some(self.domain(domain))
            }
            "domain" => Some(self.domain(who)),
            "serviceAccount" => {
                let (local, domain) = who.rsplit_once('@')?;
                if let Some(p) = domain.strip_suffix(".iam.gserviceaccount.com") {
                    return Some(self.project(p));
                }
                let number = local.strip_suffix("-compute")?;
                let (ps, note) = projects_named(self.ids, number);
                match (ps.as_slice(), note) {
                    ([p], None) => Some(self.project(&p.clone())),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The projects a service account member outside the state may belong to, and whether the state settles
    /// it: the one its email names, or for a Compute Engine default account, the project of its number as P46
    /// reads it.
    fn homes_of_member(&self, label: &str) -> (Vec<String>, bool) {
        let who = label.strip_prefix("serviceAccount:");
        let Some((local, domain)) = who.and_then(|w| w.rsplit_once('@')) else {
            return (Vec::new(), false);
        };
        if let Some(p) = domain.strip_suffix(".iam.gserviceaccount.com") {
            return (vec![p.to_string()], true);
        }
        // "PROJECT_ID@appspot.gserviceaccount.com", the default account of App Engine.
        if who.is_some_and(|w| w.ends_with(APP_ENGINE)) {
            return (vec![local.to_string()], true);
        }
        match local.strip_suffix("-compute") {
            Some(number) if domain == "developer.gserviceaccount.com" => {
                let (projects, note) = projects_named(self.ids, number);
                (projects, note.is_none())
            }
            _ => (Vec::new(), false),
        }
    }

    fn domain(&mut self, domain: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-domain:{domain}"),
            || format!("GcpDomain{}", camel(domain)),
            domain,
        )
    }

    /// The external components of S3c that stand for a member outside the state run as that
    /// member's set and live in its account (docs/grant-scope.md, Outsiders: joined with S3c).
    pub(super) fn join_principals(&mut self) {
        let members = members_named(self.ids);
        let mut seen = BTreeSet::new();
        for m in members {
            if !seen.insert(m.clone()) {
                continue;
            }
            let external = Identity::Principal(m.clone());
            if !self.p.has_identity(&external) {
                continue;
            }
            let base = member_base(&m);
            let set = self.outside.get(&m, || base).identity.clone();
            self.outside.joins.push((external.clone(), set));
            if let Some(account) = self.member_account(&m) {
                self.outside.placed.push((external, account));
            }
        }
    }

    /// The set a member stands for: a service account of the state, or an identity. None for
    /// the platform's own accounts and for a member that is not read.
    fn holder(&mut self, m: &str, owner: &Address) -> Option<Identity> {
        if let Some(agent) = self.agents.iter().find(|a| a.member() == m) {
            return Some(agent.identity.clone());
        }
        if self.runtime.iter().any(|x| x.label == m) {
            return Some(Identity::Credential(m.to_string()));
        }
        match member(m) {
            Member::Anyone | Member::Outside => Some(Identity::Credential(m.to_string())),
            Member::ServiceAccount(who) => Some(match self.by_email.get(who) {
                Some(r) => Identity::Resource(r.address.clone()),
                None => Identity::Credential(m.to_string()),
            }),
            Member::Managed => None,
            Member::Unread => {
                self.notes
                    .less(owner, format!("the member {m} is not read"));
                None
            }
        }
    }

    /// The permissions of the table a role holds ([`role_content`]), with the notes of a role the
    /// import cannot read and of an inactive one; the second value is `false` for an inactive
    /// role, which gives nothing whatever it holds.
    fn permissions_of(&mut self, role: &str, owner: &Address) -> (Vec<&'static str>, bool) {
        match role_content(self.ids, role) {
            RoleContent::Held(held) => (held, true),
            RoleContent::Inactive(why) => {
                self.notes.less(
                    owner,
                    format!("{role} is {why}: its bindings have no effect; read as giving nothing"),
                );
                (Vec::new(), false)
            }
            RoleContent::Unknown(note) => {
                // What it gives is marked ([`Self::proof`]).
                self.notes.gave(owner, note);
                (read_permissions(), true)
            }
        }
    }

    fn permissions(&mut self, role: &str, owner: &Address) -> Vec<&'static str> {
        self.permissions_of(role, owner).0
    }

    /// What one grant lets its member do, and whether its role holds no permission of the table.
    fn items(&mut self, g: &Grant<'a>, holder: &Identity) -> (Vec<Gave>, bool) {
        let (held, active) = self.permissions_of(&g.role, &g.owner);
        let mut items = Vec::new();
        for (permission, deed, kind, indirect, proves) in rows() {
            if !held.contains(&permission) {
                continue;
            }
            for target in self.under(&g.scope, kind, permission) {
                if permission == LOGIN {
                    if let Identity::Resource(a) = &target {
                        if !self.iam_users_admit(a, &g.member) {
                            continue;
                        }
                    }
                }
                if let (Kind::AlloyDb, Identity::Resource(a)) = (kind, &target) {
                    let r = self.ids.resources().iter().find(|r| &r.address == a);
                    if r.is_some_and(|r| !alloydb::admits(self.ids, permission, r, &g.member)) {
                        continue;
                    }
                }
                let mut proof = self.proof(g, proves, &target);
                if Self::is_on_function(&g.scope, permission) && kind == Kind::Calls {
                    proof = Proof::Assumed;
                }
                if indirect {
                    proof = self.notes.gives(
                        &g.owner,
                        format!(
                            "{permission} on {} is read as {}",
                            self.name_of(&target),
                            deed.word()
                        ),
                    );
                }
                let on = match &target {
                    Identity::Resource(a) if matches!(kind, Kind::Repository | Kind::Bucket) => {
                        self.ids.resources().iter().find(|r| &r.address == a)
                    }
                    _ => None,
                };
                if kind == Kind::Repository
                    && on.is_some_and(|r| !repositories::applies(permission, deed, r))
                {
                    continue;
                }
                let need = Need::of(permission, deed, kind, on);
                items.push((
                    Item {
                        deed,
                        target: Grantee::Decl(target),
                        conditions: Vec::new(),
                        proof,
                    },
                    permission,
                    need,
                ));
            }
            // The member's own created service accounts in the projects this grant covers: the
            // rows on a project's accounts reach them by name (Decision 8).
            if kind == Kind::Account && !g.scope.is_on_resource() {
                let mine = self.creates.get(holder).cloned().unwrap_or_default();
                for p in self.projects_under(&g.scope) {
                    if mine.contains(&p) {
                        items.push((
                            Item {
                                deed,
                                target: Grantee::Decl(Identity::Created(format!(
                                    "serviceAccount:{p}"
                                ))),
                                conditions: Vec::new(),
                                // Nobody at work goes through an account that is made on the way.
                                proof: Proof::Proven,
                            },
                            permission,
                            Need::Nothing,
                        ));
                    }
                }
            }
        }
        items.extend(self.by_id_token(g, holder));
        (items, active && held.iter().all(|p| self.is_idle(p)))
    }

    /// The declarations or accounts of `kind` under `scope`.
    fn under(&mut self, scope: &Scope<'a>, kind: Kind, permission: &str) -> Vec<Identity> {
        let resource = |a: &Address| Identity::Resource(a.clone());
        match kind {
            Kind::Policy => {
                if let Scope::Projects(ps) = scope {
                    return ps.clone().iter().map(|p| self.project(p)).collect();
                }
                // Who sets the policy of what lies above sets it for each project that may lie there.
                let mut out: Vec<Identity> = self.account_of(scope).into_iter().collect();
                for p in self.may_lie_in(scope) {
                    out.push(self.project(&p));
                }
                return out;
            }
            Kind::FolderPolicy => {
                let mut out: Vec<Identity> = match scope {
                    Scope::Folder(id) => vec![self.folder(id)],
                    Scope::Organization(id) => {
                        let org = self.organization(id);
                        let accounts = &self.outside.accounts;
                        accounts
                            .list
                            .iter()
                            .map(|a| a.identity.clone())
                            .filter(|i| {
                                matches!(i, Identity::Scope(k) if k.starts_with("gcp-folder:"))
                                    && (accounts.within(i, &org)
                                        || self.assumed.contains(&(accounts.top(i), org.clone())))
                            })
                            .collect()
                    }
                    _ => return Vec::new(),
                };
                // A project that may lie there may lie in a folder. One that the state proves to be right below the
                // organization does not.
                for p in self.may_lie_in(scope) {
                    out.push(self.project(&p));
                }
                return out;
            }
            Kind::OrganizationPolicy => {
                let Scope::Organization(id) = scope else {
                    return Vec::new();
                };
                let mut out = vec![self.organization(id)];
                for p in self.may_lie_in(scope) {
                    out.push(self.project(&p));
                }
                return out;
            }
            Kind::RoleMembers | Kind::DeletedRoleMembers => {
                return self.role_members_under(scope, kind == Kind::DeletedRoleMembers);
            }
            Kind::ApisAgent | Kind::BuildAgent => {
                let projects = self.projects_under(scope);
                return self
                    .agents
                    .iter()
                    .filter(|a| a.kind == kind && projects.contains(&a.project))
                    .map(|a| a.identity.clone())
                    .collect();
            }
            Kind::Calls => return self.calls_under(scope, permission),
            Kind::Topic if permission == calls::UPDATE_SUBSCRIPTION => {
                return self.topics_subscribed(scope);
            }
            Kind::Signing => {
                let projects = self.projects_under(scope);
                return self
                    .accounts
                    .iter()
                    .filter(|r| {
                        project_of_resource(r).is_some_and(|p| projects.iter().any(|x| x == p))
                    })
                    .map(|r| Self::signing(&r.address))
                    .filter(|i| self.signing.as_ref().is_none_or(|w| w.contains(i)))
                    .collect();
            }
            // What the new machines of a group of these projects may run as.
            Kind::Attached => {
                if scope.is_on_resource() {
                    return Vec::new();
                }
                let mut projects = self.projects_under(scope);
                projects.retain(|p| {
                    let one = std::slice::from_ref(p);
                    let kinds = [Kind::Group, Kind::Nodes];
                    kinds
                        .iter()
                        .any(|k| !self.compute_under(*k, one).is_empty())
                });
                return self.accounts_in(|x| x.iter().any(|p| projects.contains(p)));
            }
            Kind::Pools | Kind::PoolsOfClusters => {
                if scope.is_on_resource() {
                    return Vec::new();
                }
                let mut projects = self.projects_under(scope);
                if kind == Kind::PoolsOfClusters {
                    projects.retain(|p| {
                        let one = std::slice::from_ref(p);
                        !self.compute_under(Kind::Kubernetes, one).is_empty()
                    });
                }
                return self.of_pools_in(&projects);
            }
            // No policy is on a cluster, of GKE or of AlloyDB.
            Kind::Cluster | Kind::NodePool | Kind::Kubernetes | Kind::Nodes | Kind::AlloyDb
                if scope.is_on_resource() =>
            {
                return Vec::new();
            }
            Kind::Group
            | Kind::Machines
            | Kind::ProjectMachines
            | Kind::Job
            | Kind::Composer
            | Kind::Cluster
            | Kind::NodePool
            | Kind::Kubernetes
            | Kind::Nodes
            | Kind::AlloyDb
                if !scope.is_on_resource() =>
            {
                let kind = match kind {
                    Kind::Machines | Kind::ProjectMachines => Kind::Group,
                    k => k,
                };
                let projects = self.projects_under(scope);
                let mut found = self.compute_under(kind, &projects);
                found.retain(|i| match i {
                    Identity::Resource(a) => {
                        let mut resources = self.ids.resources().iter();
                        let r = resources.find(|r| r.address == *a);
                        r.is_none_or(|r| reads::shows(self.ids, permission, r))
                    }
                    _ => true,
                });
                return found;
            }
            Kind::Account => match scope {
                Scope::Outside(label) => return vec![Identity::Credential(label.clone())],
                Scope::Projects(_) | Scope::Folder(_) | Scope::Organization(_) => {
                    let mut projects = self.projects_under(scope);
                    projects.extend(self.foreign_under(scope));
                    return self.accounts_in(|x| x.iter().any(|p| projects.contains(p)));
                }
                _ => {}
            },
            _ => {}
        }
        let k = match kind {
            Kind::ProjectInstances => Kind::Instance,
            k => k,
        };
        let of_kind: Vec<(&'a Address, Option<&'a str>)> = self
            .declared
            .iter()
            .filter(|(_, dk, _)| *dk == k)
            .map(|(a, _, p)| (*a, *p))
            .filter(|(a, _)| {
                let mut resources = self.ids.resources().iter();
                resources.find(|r| &r.address == *a).is_none_or(|r| {
                    applies(permission, r)
                        && reads::shows(self.ids, permission, r)
                        && (permission != DELETE_BUCKET
                            || (self.p.is_named_for_code(&r.address) && bucket_names::is_free(r)))
                })
            })
            .collect();
        // A permission on another resource than the one granted on gives nothing.
        let above = match scope {
            Scope::Resource(_) | Scope::Each(_) | Scope::Services(_) => {
                ABOVE.contains(&permission) || reads::LISTS.contains(&permission)
            }
            Scope::Ring(_) => permission == PROPOSALS,
            _ => false,
        };
        if above {
            return Vec::new();
        }
        match scope {
            Scope::Projects(_) | Scope::Folder(_) | Scope::Organization(_) => {
                let projects = self.projects_under(scope);
                of_kind
                    .into_iter()
                    .filter(|(_, p)| match p {
                        Some(p) => projects.iter().any(|x| x == p),
                        // A store whose project the state does not give may be of any (toward
                        // reachable); a note says so. So may a topic.
                        None => kind.is_store() || kind == Kind::Topic,
                    })
                    .map(|(a, _)| resource(a))
                    .collect()
            }
            // It is on a project, whichever instance the grant is on.
            Scope::Resource(_) | Scope::Each(_) if kind == Kind::ProjectInstances => Vec::new(),
            Scope::Resource(a) => of_kind
                .into_iter()
                .filter(|(d, _)| d == a)
                .map(|(a, _)| resource(a))
                .collect(),
            Scope::Each(those) | Scope::Ring(those) => of_kind
                .into_iter()
                .filter(|(d, _)| those.contains(d))
                .map(|(a, _)| resource(a))
                .collect(),
            // On the function, what a permission of Cloud Run does to the service below it.
            Scope::Services(those) => of_kind
                .into_iter()
                .filter(|(d, _)| those.contains(d) && permission.starts_with("run."))
                .map(|(a, _)| resource(a))
                .collect(),
            Scope::Subscription { topic, .. } if permission == "pubsub.subscriptions.consume" => {
                topic.iter().map(|t| resource(t)).collect()
            }
            Scope::Subscription { .. } | Scope::Outside(_) => Vec::new(),
        }
    }

    /// The projects a project grant's `project` names, with the note of P46.
    fn projects_of_grant(&mut self, project: &str, owner: &Address) -> (Vec<String>, Proof) {
        let (mut projects, note) = projects_named(self.ids, project);
        let proof = match note {
            Some(note) => {
                // The number may be of one that the state shows by an account alone.
                projects.extend_from_slice(self.foreign());
                self.notes.gives(owner, note)
            }
            None => Proof::Proven,
        };
        (projects, proof)
    }

    /// What one resource of [`GRANTS`] is on, where the state holds that, and whether it surely is.
    fn scope_of_grant(&mut self, r: &'a Resource) -> (Option<Scope<'a>>, Proof) {
        let a = &r.attrs;
        let project = a.text("project");
        let t = r.tf_type.as_str();
        // A managed folder is a part of its bucket.
        let mut proof = Proof::when(!t.starts_with("google_storage_managed_folder_"));
        let scope = if t.starts_with("google_project_iam_") {
            project.map(|p| {
                let (projects, sure) = self.projects_of_grant(p, &r.address);
                proof = sure;
                Scope::Projects(projects)
            })
        } else if t.starts_with("google_folder_iam_") {
            a.text("folder").map(|f| {
                let id = bare_id(f).to_string();
                self.folder(&id);
                Scope::Folder(id)
            })
        } else if t.starts_with("google_organization_iam_") {
            a.text("org_id").map(|o| {
                let id = bare_id(o).to_string();
                self.organization(&id);
                Scope::Organization(id)
            })
        } else if t.starts_with("google_service_account_iam_") {
            let id = a.text("service_account_id").unwrap_or_default();
            let email = id.rsplit('/').next().unwrap_or(id);
            let found = self.by_email.get(email).copied().or_else(|| {
                self.accounts.iter().copied().find(|s| {
                    [s.attrs.text("name"), s.id(), s.attrs.text("unique_id")].contains(&Some(id))
                })
            });
            match found {
                Some(s) => Some(Scope::Resource(&s.address)),
                None if email.ends_with(DEFAULT_ACCOUNT)
                    || self.runs.iter().any(|(_, x)| x.contains(&Runs::As(email)))
                    // One of another project, to which the state gives something.
                    || self.named.contains(&format!("serviceAccount:{email}")) =>
                {
                    Some(Scope::Outside(format!("serviceAccount:{email}")))
                }
                None => {
                    self.notes.less(
                        &r.address,
                        format!("the service account {id} is not in the state"),
                    );
                    None
                }
            }
        } else if t.starts_with("google_pubsub_topic_iam_") {
            let (found, sure) = self.topics_named(a.text("topic"), project);
            proof = Proof::when(sure);
            match found[..] {
                [] => None,
                [one] => Some(Scope::Resource(one)),
                _ => Some(Scope::Each(found)),
            }
        } else if t.starts_with("google_pubsub_subscription_iam_") {
            let key = full_name(
                a.text("subscription").unwrap_or_default(),
                project,
                "subscriptions",
            );
            self.ids
                .of_type("google_pubsub_subscription")
                .iter()
                .find(|s| {
                    full_name(
                        s.attrs.text("name").unwrap_or_default(),
                        s.attrs.text("project"),
                        "subscriptions",
                    ) == key
                })
                .map(|s| {
                    let topic = s.attrs.text("topic");
                    let (topics, _) = self.topics_named(topic, s.attrs.text("project"));
                    Scope::Subscription {
                        topic: topics.first().copied(),
                        of: &s.address,
                    }
                })
        } else if let Some(thing) = Thing::of(t) {
            self.scope_of_thing(r, thing).map(|(scope, sure)| {
                proof = sure;
                scope
            })
        } else if t.starts_with("google_storage_") {
            let name = bucket_name(a.text("bucket").unwrap_or_default());
            let found = self
                .ids
                .of_type("google_storage_bucket")
                .iter()
                .find(|b| b.attrs.text("name") == Some(name) || b.id() == Some(name));
            if found.is_none() {
                self.notes.less(
                    &r.address,
                    format!("the bucket {name} is not in the state; the grant is not read"),
                );
            }
            found.map(|b| Scope::Resource(&b.address))
        } else {
            unreachable!("a grant type of GRANTS: {t}")
        };
        (scope, proof)
    }

    /// The grants of one resource, one per member.
    fn grants_of(&mut self, r: &'a Resource) -> Vec<Grant<'a>> {
        let (Some(scope), proof) = self.scope_of_grant(r) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (role, members, condition) in bindings_of(r) {
            out.extend(members.into_iter().map(|member| Grant {
                scope: scope.clone(),
                role: role.clone(),
                member,
                condition: condition.clone(),
                proof,
                owner: Cow::Borrowed(&r.address),
            }));
        }
        out
    }

    /// The secret, the key, the keys of the ring, the service, the function or the instance that a grant is on. One whose name the state
    /// gives in part, or not at all, may be on each that it does not rule out (toward reachable),
    /// with a note.
    fn scope_of_thing(&mut self, r: &'a Resource, thing: Thing) -> Option<(Scope<'a>, Proof)> {
        let mut proof = Proof::Proven;
        let names = gcp_names::names_of(r);
        let types: &[&str] = match thing {
            Thing::Secret => &SECRETS[..1],
            Thing::RegionalSecret => &SECRETS[1..],
            Thing::Ring | Thing::Key => &[CRYPTO_KEY],
            Thing::Service => &[SERVICE],
            Thing::Function => &[FUNCTION],
            Thing::Instance => &[INSTANCE],
            Thing::Job => &[JOB],
            Thing::Repository => &[images::DOCKER],
            Thing::Template
            | Thing::RegionalTemplate
            | Thing::Cluster
            | Thing::Network
            | Thing::Subnetwork
            | Thing::Connector => &[],
        };
        let (mut sure, mut maybe): (Vec<&'a Address>, Vec<&'a Address>) = Default::default();
        for x in self.ids.of_types(types) {
            let theirs = match thing {
                Thing::Ring => gcp_names::ring_of(x),
                _ => gcp_names::names_of(x),
            };
            match gcp_names::same(self.ids, &names, &theirs) {
                Same::Yes => sure.push(&x.address),
                Same::Maybe => maybe.push(&x.address),
                Same::No => {}
            }
        }
        if thing == Thing::Service {
            // A function of the 2nd generation is a service as well.
            for calls in self.ids.of_type(callees::CALLS[1]) {
                let Some(function) = callees::of(self.ids, &calls.address) else {
                    continue;
                };
                match callees::is_below(self.ids, &names, calls) {
                    Same::Yes => sure.push(&function.address),
                    Same::Maybe => maybe.push(&function.address),
                    Same::No => {}
                }
            }
        }
        let named = r.attrs.text(thing.named_by(&r.tf_type)).unwrap_or_default();
        if names.is_empty() {
            proof = self.notes.gives(
                &r.address,
                "the state does not name what it is on; read as on every one of the state",
            );
        } else if !maybe.is_empty() {
            let list = maybe.iter().map(|a| a.to_string()).collect::<Vec<_>>();
            proof = self.notes.gives(
                &r.address,
                format!(
                    "{named} may be {}, which the state does not settle; read as on each",
                    list.join(", ")
                ),
            );
        } else if sure.is_empty() {
            self.notes.less(
                &r.address,
                match thing {
                    Thing::Ring => {
                        format!("no key of the ring {named} is in the state; the grant is not read")
                    }
                    Thing::Key => {
                        format!("the key {named} is not in the state; the grant is not read")
                    }
                    _ => {
                        let what = match thing {
                            Thing::Service => "service",
                            Thing::Function => "function",
                            Thing::Instance => "instance",
                            Thing::Job => "job",
                            _ => "secret",
                        };
                        format!("the {what} {named} is not in the state; the grant is not read")
                    }
                },
            );
            return None;
        }
        sure.extend(maybe);
        let scope = match (thing, &sure[..]) {
            (Thing::Ring, _) => Scope::Ring(sure),
            (Thing::Service, those) if those.iter().any(|a| a.tf_type() == FUNCTION) => {
                Scope::Services(sure)
            }
            (_, [one]) => Scope::Resource(one),
            _ => Scope::Each(sure),
        };
        Some((scope, proof))
    }

    /// The topics that `text` names, beside a `project`: the one that it surely is, else each that it may be.
    fn topics_named(&self, text: Option<&str>, project: Option<&str>) -> (Vec<&'a Address>, bool) {
        let mut found = callees::topics_named(self.ids, text, project);
        // The last of two of one name.
        if let Some(last) = found.iter().rposition(|(_, same)| *same == Same::Yes) {
            return (vec![&found.swap_remove(last).0.address], true);
        }
        found.retain(|_| text.is_some());
        (found.into_iter().map(|(t, _)| &t.address).collect(), false)
    }

    /// The `runsAs` of the compute: the service accounts it runs as, or may, each a set of the state or an
    /// identity, with whether the state proves it.
    pub(super) fn runs_as(&mut self) -> Vec<(Address, Vec<(Identity, Hold)>)> {
        let mut out = Vec::new();
        for (r, runs) in self.runs.clone() {
            let mut sets: Vec<(Identity, Hold)> = Vec::new();
            let compute = self.p.compute_gcp.get(&r.address);
            let mut all: Vec<(Identity, Hold)> = Vec::new();
            for x in &runs {
                let accounts = self.accounts_of(x);
                // One default account of several projects only may be the one.
                let one = !matches!(x, Runs::Default(_)) || accounts.len() == 1;
                let is_scoped = match compute {
                    Some(c) => c.scoped && !matches!(x, Runs::Pool(_)),
                    None => r.tf_type == INSTANCE && !compute_gcp::is_unscoped_machine(r),
                };
                let sure = compute.is_none_or(|c| one && c.proved.contains(x));
                let hold = Hold::when(sure).barred_if(is_scoped);
                all.extend(accounts.into_iter().map(|i| (i, hold)));
            }
            for (identity, hold) in all {
                if let Identity::Credential(label) = &identity {
                    let known = self.runtime.iter().find(|x| x.label == *label);
                    if known.is_some_and(|x| !x.written) {
                        let email = label.strip_prefix("serviceAccount:").unwrap_or(label);
                        self.notes.less(
                            &r.address,
                            format!(
                                "it runs as {email}, which is not in the state; what that account may \
                                 do is not read"
                            ),
                        );
                        continue;
                    }
                }
                match sets.iter_mut().find(|(i, _)| *i == identity) {
                    Some((_, is)) => *is = hold.min(*is),
                    None => sets.push((identity, hold)),
                }
            }
            out.push((r.address.clone(), sets));
        }
        self.place_members();
        out
    }

    /// The accounts of [`Self::runs`] that are not in the state, those that the grants name beside them, and
    /// the set of each. It is written where the state gives it something, where it is a default account, and
    /// for the kinds that always had one (P45).
    fn find_runtime(&mut self, grants: &[Grant<'a>]) {
        let mut named: BTreeSet<String> = BTreeSet::new();
        for g in grants {
            if let Scope::Outside(label) = &g.scope {
                named.insert(label.clone());
            }
            if matches!(member(&g.member), Member::ServiceAccount(_))
                && pool_of(&g.member).is_none()
            {
                named.insert(g.member.clone());
            }
        }
        let mut found: BTreeMap<String, bool> = BTreeMap::new();
        // A part may run as one, and a right on the accounts of a project, or on one that the state does not say,
        // reaches it.
        // An agent of Google gets a set of its own ([`Self::find_agents`]).
        let mut agents: BTreeSet<String> = BTreeSet::new();
        for p in state_projects(self.ids) {
            let emails = AGENT_KINDS.iter().filter_map(|k| self.agent_email(k.0, p));
            agents.extend(emails.map(|e| format!("serviceAccount:{e}")));
        }
        let others = named.iter().filter(|label| !agents.contains(*label));
        found.extend(others.map(|label| (label.clone(), true)));
        let mut defaults: Vec<RuntimeAccount> = Vec::new();
        for (r, runs) in self.runs.clone() {
            let of_p51 = compute_gcp::KINDS.contains(&r.tf_type.as_str());
            for x in &runs {
                let defaults_of = match x {
                    Runs::Nobody | Runs::Pool(_) => continue,
                    Runs::As(email) => {
                        let label = format!("serviceAccount:{email}");
                        if matches!(member(&label), Member::ServiceAccount(_)) {
                            let written = !of_p51
                                || named.contains(&label)
                                || label.ends_with(DEFAULT_ACCOUNT);
                            *found.entry(label).or_default() |= written;
                        }
                        continue;
                    }
                    Runs::Default(of) => {
                        self.notes.other(
                            &r.address,
                            match [CLUSTER, NODES].contains(&r.tf_type.as_str()) {
                                true => {
                                    "some of its nodes name no service account, so they run as the \
                                     Compute Engine default service account of its project"
                                }
                                false => {
                                    "it names no service account, so it runs as the Compute Engine \
                                     default service account of its project"
                                }
                            },
                        );
                        of
                    }
                    Runs::Unknown { of, .. } => {
                        if !of_p51 {
                            // Each is marked ([`Self::runs_as`]).
                            self.notes.gave(
                                &r.address,
                                "the state does not give what it runs as; it is read as running as \
                                 each service account of its project",
                            );
                        }
                        of
                    }
                };
                defaults.extend(self.defaults_of(defaults_of));
            }
        }
        let reached = self.accounts_reached(grants);
        defaults.extend(reached.iter().map(|p| self.default_of(p)));
        let mut more: Vec<RuntimeAccount> = Vec::new();
        for d in defaults {
            match d.label.ends_with(DEFAULT_ACCOUNT) {
                true => {
                    found.insert(d.label, true);
                }
                false if more.iter().any(|m| m.label == d.label) => {}
                false => more.push(d),
            }
        }
        for (label, written) in found {
            let email = label.strip_prefix("serviceAccount:").unwrap_or(&label);
            if self.by_email.contains_key(email) {
                continue;
            }
            let (projects, sure) = self.homes_of_member(&label);
            more.push(RuntimeAccount {
                base: member_base(&label),
                label,
                projects,
                sure,
                written,
            });
        }
        for x in more {
            if x.written {
                let account = match (x.sure, &x.projects[..]) {
                    (true, [p]) => Some(self.project(p)),
                    _ => None,
                };
                let base = x.base.clone();
                let set = self.outside.get(&x.label, || base);
                // Who may act as it says the grant, as for an account of the state.
                set.trusts = None;
                if set.account.is_none() {
                    set.account = account;
                }
            }
            self.runtime.push(x);
        }
    }

    /// The projects where a grant gives a right on the service accounts. Each may have a default account, which
    /// such a right reaches whether something of the state runs as it or not.
    fn accounts_reached(&mut self, grants: &[Grant<'a>]) -> BTreeSet<String> {
        let mut projects = BTreeSet::new();
        let has_calls = self.declared.iter().any(|(_, k, _)| *k == Kind::Calls);
        for g in grants.iter().filter(|g| !g.scope.is_on_resource()) {
            let held = self.permissions(&g.role, &g.owner);
            let is_on_accounts = |(p, _, k, _, _): RowOf| {
                matches!(k, Kind::Account | Kind::Attached) && held.contains(&p)
            };
            // An ID token says something to a service alone.
            let makes_tokens = has_calls && held.contains(&OPEN_ID_TOKEN);
            if makes_tokens || rows().any(is_on_accounts) {
                projects.extend(self.projects_under(&g.scope));
            }
        }
        let foreign = self.foreign();
        projects.retain(|p| !foreign.contains(p));
        projects
    }

    /// The Compute Engine default service account of a project: by its email where the state gives the number
    /// of the project, and by what it is where it does not.
    fn default_of(&self, project: &str) -> RuntimeAccount {
        let label = default_label(self.ids, project);
        let base = match label.starts_with("serviceAccount:") {
            true => String::new(),
            false => format!("IdentityCompute{}", camel(project)),
        };
        RuntimeAccount {
            label,
            base,
            projects: vec![project.to_string()],
            sure: true,
            written: true,
        }
    }

    /// The Compute Engine default service account of each project that may be the one of `r`.
    fn defaults_of(&self, r: &Resource) -> Vec<RuntimeAccount> {
        let homes = self.homes(r);
        let written = gcp_names::projects_written(r);
        let number = written.iter().find(|p| gcp_names::is_number(p));
        if let (Some(n), true) = (number, homes.sure || written.len() == 1) {
            return vec![self.default_of(n)];
        }
        let projects = homes.projects.unwrap_or_else(|| {
            let all = state_projects(self.ids).into_iter();
            all.map(str::to_string).collect()
        });
        projects.iter().map(|p| self.default_of(p)).collect()
    }

    /// The accounts a component runs as, or may, by [`Runs`].
    fn accounts_of(&self, runs: &Runs<'a>) -> Vec<Identity> {
        let credential = |x: &RuntimeAccount| Identity::Credential(x.label.clone());
        match runs {
            Runs::Nobody => Vec::new(),
            Runs::Pool(pool) => self.of_pool(*pool),
            Runs::As(email) => {
                let label = format!("serviceAccount:{email}");
                match (self.by_email.get(email), member(&label)) {
                    (Some(r), _) => vec![Identity::Resource(r.address.clone())],
                    (None, Member::ServiceAccount(_)) => vec![Identity::Credential(label)],
                    _ => Vec::new(),
                }
            }
            Runs::Default(of) => {
                let mut out: Vec<Identity> = Vec::new();
                for d in self.defaults_of(of) {
                    let email = d.label.strip_prefix("serviceAccount:");
                    if let Some(r) = email.and_then(|e| self.by_email.get(e)) {
                        out.push(Identity::Resource(r.address.clone()));
                        continue;
                    }
                    out.push(credential(&d));
                    if email.is_some() {
                        continue;
                    }
                    // One that the state names by a number may be this one.
                    let others = self
                        .runtime
                        .iter()
                        .filter(|x| !x.sure && x.is_default() && x.may_be_of(&d.projects));
                    out.extend(others.map(credential));
                }
                out
            }
            Runs::Unknown { of, .. } => {
                let homes = self.homes(of);
                let mut out: Vec<Identity> = self.accounts_in(|x| homes.may_be_of(x));
                out.extend(self.accounts_of(&Runs::Default(of)));
                out
            }
        }
    }

    /// The accounts of the state and the runtime accounts whose projects satisfy `is`. An account whose
    /// project the state does not give is in none.
    fn accounts_in(&self, is: impl Fn(&[String]) -> bool) -> Vec<Identity> {
        let own = self.accounts.iter().filter(|r| {
            let p = project_of_resource(r).map(|p| vec![p.to_string()]);
            p.is_some_and(|p| is(&p))
        });
        let outside = self.runtime.iter().filter(|x| is(&x.projects));
        own.map(|r| Identity::Resource(r.address.clone()))
            .chain(outside.map(|x| Identity::Credential(x.label.clone())))
            .collect()
    }

    /// The accounts of which a takeover of a component needs one. None where it needs none: some machine of
    /// it runs as nobody, or the state does not name any account that it may run as.
    fn runtime_of(&self, component: &Address) -> Vec<Identity> {
        let runs = self.runs.iter().find(|(r, _)| r.address == *component);
        let runs = runs.map(|(_, x)| x.clone()).unwrap_or_default();
        let nobody = |x: &Runs<'_>| matches!(x, Runs::Nobody | Runs::Unknown { nobody: true, .. });
        if runs.iter().any(nobody) {
            return Vec::new();
        }
        let mut out: Vec<Identity> = Vec::new();
        // An identity of a pool is on no machine.
        for x in runs.iter().filter(|x| !matches!(x, Runs::Pool(_))) {
            let accounts = self.accounts_of(x);
            if accounts.is_empty() {
                return Vec::new();
            }
            out.extend(accounts);
        }
        out.dedup();
        out
    }

    /// The Editor role of each Compute Engine default service account on its project, unless the state shows
    /// that it was taken away (docs/compute-roles.md, Decision 11).
    fn editor_grants(&mut self) -> Vec<Grant<'a>> {
        let mut out = Vec::new();
        for x in self.runtime.clone().iter().filter(|x| x.is_default()) {
            for p in &x.projects {
                if self.editor_removed(p, &x.label) {
                    self.notes.less(
                        &x.label,
                        format!(
                            "an authoritative binding of {EDITOR} on {p} leaves it out, so it is not \
                             read as holding what Google may grant it by default"
                        ),
                    );
                    continue;
                }
                let may_be = match x.sure {
                    true => "",
                    false => ", which may be its project",
                };
                if x.sure && !self.shows_machines(p) {
                    // The Editor below is marked.
                    self.notes.gave(
                        &x.label,
                        format!(
                            "the state shows nothing of Compute Engine in {p}; a project has this \
                             account from when that API is enabled, and it is read as having it"
                        ),
                    );
                }
                let proof = self.notes.gives(
                    &x.label,
                    format!(
                        "it is read with {EDITOR} on {p}{may_be}: Google grants it by default, unless an \
                         organization policy (iam.automaticIamGrantsForDefaultServiceAccounts) keeps it \
                         from that, and the state does not say; a google_project_iam_binding of {EDITOR} \
                         without it, or an override of its allow, takes it away"
                    ),
                );
                out.push(Grant {
                    scope: Scope::Projects(vec![p.clone()]),
                    role: EDITOR.to_string(),
                    member: x.label.clone(),
                    condition: None,
                    proof,
                    owner: Cow::Owned(Address::new(x.label.clone())),
                });
            }
        }
        out
    }

    /// Whether a resource of Compute Engine in the state may be of `project`, which then has the API enabled.
    fn shows_machines(&self, project: &str) -> bool {
        let project = [project.to_string()];
        let mut resources = self.ids.resources().iter().filter(|r| !r.is_data());
        resources
            .any(|r| r.tf_type.starts_with("google_compute_") && self.homes(r).may_be_of(&project))
    }

    /// Whether an authoritative policy of `project`, or an authoritative binding of Editor on it, leaves the
    /// default account `label` out. What only may be of the project takes nothing away, and a member that may
    /// be the account is it.
    fn editor_removed(&self, project: &str, label: &str) -> bool {
        let is_it = |m: &str| {
            m == label
                || (!label.starts_with("serviceAccount:")
                    && m.ends_with(DEFAULT_ACCOUNT)
                    && self.homes_of_member(m).0.iter().any(|p| p == project))
        };
        let on = |r: &Resource| {
            let named = r.attrs.text("project").map(|p| projects_named(self.ids, p));
            named.is_some_and(|(ps, note)| note.is_none() && ps == [project])
        };
        let bindings = self.ids.of_type("google_project_iam_binding").iter();
        let mut bindings = bindings.filter(|r| {
            let conditioned = first(&r.attrs, "condition").is_some_and(|c| !c.is_empty());
            on(r) && !conditioned && r.attrs.text("role") == Some(EDITOR)
        });
        let policies = self.ids.of_type("google_project_iam_policy").iter();
        let mut policies = policies.filter(|r| on(r)).filter_map(|r| {
            let data = r.attrs.text("policy_data")?;
            let read = policy_bindings(Some(data));
            // One that does not parse says nothing.
            serde_json::from_str::<serde_json::Value>(data).ok()?;
            Some(read)
        });
        bindings.any(|r| r.attrs.has("members") && !r.attrs.texts("members").into_iter().any(is_it))
            || policies.any(|bindings| {
                let mut editors = bindings.iter().filter(|(role, _, _)| role == EDITOR);
                !editors.any(|(_, members, _)| members.iter().any(|m| is_it(m)))
            })
    }

    /// The projects a resource may be of. A number that no `google_project` of the state has may be that of
    /// each project whose number the state does not give.
    fn homes(&self, r: &Resource) -> Homes {
        let written = gcp_names::projects_written(r);
        if written.is_empty() {
            return Homes {
                projects: None,
                sure: false,
            };
        }
        if let Some(p) = home_of(self.ids, r) {
            return Homes {
                projects: Some(vec![p.to_string()]),
                sure: true,
            };
        }
        let mut projects: Vec<String> = Vec::new();
        for p in written {
            projects.extend(projects_named(self.ids, p).0);
        }
        projects.sort();
        projects.dedup();
        Homes {
            projects: Some(projects),
            sure: false,
        }
    }

    /// The compute of these kinds under `projects`, or that may be.
    fn compute_under(&self, kind: Kind, projects: &[String]) -> Vec<Identity> {
        let all = self.declared.iter().filter(|(a, k, _)| match kind {
            Kind::Kubernetes => matches!(k, Kind::Cluster | Kind::NodePool),
            Kind::Nodes => {
                let of = self.p.compute_gcp.get(a);
                matches!(k, Kind::Cluster | Kind::NodePool) && of.is_some_and(|c| c.machines)
            }
            kind => *k == kind,
        });
        let of = |a: &Address| {
            let mut resources = self.ids.resources().iter();
            resources.find(|r| r.address == *a)
        };
        all.filter(|(a, _, _)| of(a).is_some_and(|r| self.homes(r).may_be_of(projects)))
            .map(|(a, _, _)| Identity::Resource((*a).clone()))
            .collect()
    }

    /// Whether a target of a deed surely lies in one of `projects`, where it is of the compute of P51 or an
    /// account that it runs as. A deny policy closes nothing on one that only may.
    fn is_surely_in(&self, target: &Identity, projects: &[String]) -> bool {
        match target {
            Identity::Resource(a)
                if compute_gcp::KINDS.contains(&a.tf_type()) || a.tf_type() == ALLOYDB =>
            {
                let mut resources = self.ids.resources().iter();
                let r = resources.find(|r| r.address == *a);
                r.is_some_and(|r| {
                    let homes = self.homes(r);
                    homes.sure && homes.may_be_of(projects)
                })
            }
            // It lives in its pool, and no guardrail over the project protects what is outside it.
            Identity::Credential(label) if self.pools.contains(label) => false,
            Identity::Credential(label) => {
                let x = self.runtime.iter().find(|x| x.label == *label);
                x.is_none_or(|x| x.sure && x.written && x.may_be_of(projects))
            }
            _ => true,
        }
    }
}

/// The label of the set of the Compute Engine default service account of `project`, an id or a number.
pub(super) fn default_label(ids: &Ids<'_>, project: &str) -> String {
    let number = match gcp_names::is_number(project) {
        true => Some(project),
        false => gcp_names::number_of(ids, project),
    };
    match number {
        Some(n) => format!("serviceAccount:{n}{DEFAULT_ACCOUNT}"),
        None => format!("the Compute Engine default service account of {project}"),
    }
}

/// Whether the resource is declared, or is once the topics, the services and the functions are, as each of them is.
fn is_there(p: &Pass<'_>, r: &Resource) -> bool {
    ["google_pubsub_topic", SERVICE, FUNCTION].contains(&r.tf_type.as_str())
        || p.is_declared(&r.address)
}

/// The bindings of a resource of [`GRANTS`]: a role, its members and the title of its condition.
fn bindings_of(r: &Resource) -> Vec<(String, Vec<String>, Option<String>)> {
    let a = &r.attrs;
    if r.tf_type.ends_with("_iam_policy") {
        return policy_bindings(a.text("policy_data"));
    }
    let condition = first(a, "condition")
        .filter(|c| !c.is_empty())
        .map(|c| c.text("title").unwrap_or_default().to_string());
    let role = a.text("role").unwrap_or_default().to_string();
    let members = match a.text("member") {
        Some(m) if r.tf_type.ends_with("_member") => vec![m],
        _ => a.texts("members"),
    };
    let members = members.into_iter().map(str::to_string).collect();
    vec![(role, members, condition)]
}

/// What the compute of the state that is declared runs as.
fn runs_of<'a>(p: &Pass<'a>) -> Vec<(&'a Resource, Vec<Runs<'a>>)> {
    let ids: &'a Ids<'a> = p.ids;
    let types = [INSTANCE, SERVICE, FUNCTION];
    let declared = ids.of_types(&types).into_iter();
    let mut out: Vec<(&'a Resource, Vec<Runs<'a>>)> = declared
        .filter(|r| is_there(p, r))
        .map(|r| {
            let runs = match r.tf_type.as_str() {
                INSTANCE => compute_gcp::of_machine(r).unwrap_or(Runs::Unknown {
                    of: r,
                    nobody: true,
                }),
                _ => compute_gcp::of_service(r),
            };
            (r, vec![runs])
        })
        .collect();
    let all = p.compute_gcp.list.iter();
    out.extend(all.map(|c| (c.of, c.runs.clone())));
    out
}

/// What a role holds, as the import reads it (docs/managed-templates.md, Decisions 6 to 9).
pub(super) enum RoleContent {
    /// The permissions the import reads that it holds ([`read_permissions`]).
    Held(Vec<&'static str>),
    /// A custom role whose bindings have no effect: why (`disabled`, `deleted`).
    Inactive(&'static str),
    /// A role the import cannot read, which holds every permission: the note that says so.
    Unknown(String),
}

/// The custom roles of the state, of a project or an organization, by `id` (Decision 8).
fn custom_roles<'a>(ids: &Ids<'a>) -> Vec<&'a Resource> {
    ids.of_types(&[
        "google_project_iam_custom_role",
        "google_organization_iam_custom_role",
    ])
}

/// What `role` holds: a custom role of the state by its stage and `deleted`, then the role a
/// `data "google_iam_role"` names by its `included_permissions`, then a predefined role by the
/// generated data. A `roles/` name the data does not list, and a custom role the state does not
/// give, are unknown: they hold every permission (Decision 7).
pub(super) fn role_content(ids: &Ids<'_>, role: &str) -> RoleContent {
    role_holds(ids, role, &read_permissions())
}

/// Which of the permissions `wanted` a role holds, as [`role_content`]; the projection of the
/// predefined roles must have them.
fn role_holds(ids: &Ids<'_>, role: &str, wanted: &[&'static str]) -> RoleContent {
    let read = |held: Vec<&str>| -> Vec<&'static str> {
        wanted
            .iter()
            .copied()
            .filter(|p| held.contains(p))
            .collect()
    };
    if let Some(c) = custom_roles(ids)
        .into_iter()
        .find(|r| r.id() == Some(role) || r.attrs.text("name") == Some(role))
    {
        if c.attrs.flag("deleted") == Some(true) {
            return RoleContent::Inactive("deleted");
        }
        if c.attrs.text("stage") == Some("DISABLED") {
            return RoleContent::Inactive("disabled");
        }
        if c.attrs.is_null("permissions") || c.attrs.is_partial("permissions") {
            return RoleContent::Unknown(format!(
                "the state does not give the permissions of {role}; read as holding every permission of the \
                 action table"
            ));
        }
        return RoleContent::Held(read(c.attrs.texts("permissions")));
    }
    if let Some(d) = ids
        .of_type("google_iam_role")
        .iter()
        .find(|r| r.is_data() && r.attrs.text("name") == Some(role))
    {
        if d.attrs.text("stage") == Some("DISABLED") {
            return RoleContent::Inactive("disabled");
        }
        return RoleContent::Held(read(d.attrs.texts("included_permissions")));
    }
    if role.starts_with("roles/") {
        // A predefined role's reading, or its absence, depends on the data's date.
        super::iam::read_table(super::iam::Table::GcpPredefinedRoles);
    }
    if let Some(r) = gcp_roles::role(role) {
        return RoleContent::Held(wanted.iter().copied().filter(|p| r.holds(p)).collect());
    }
    RoleContent::Unknown(if role.starts_with("roles/") {
        format!(
            "{role} is not in the data of predefined roles (fetched {}); read as holding every \
             permission of the action table",
            gcp_roles::fetched()
        )
    } else {
        format!(
            "the content of {role} is not in the state; read as holding every permission of the \
             action table"
        )
    })
}

/// The project of a resource: its `project`, or, for a service account, the project its email
/// names, or the project its `self_link` names.
fn project_of_resource(r: &Resource) -> Option<&str> {
    r.attrs
        .text("project")
        .or_else(|| {
            r.attrs
                .text("email")?
                .rsplit_once('@')?
                .1
                .strip_suffix(".iam.gserviceaccount.com")
        })
        .or_else(|| self_link_project(r))
}

/// The project that the names of a resource settle. An instance of AlloyDB has none but in its names, which may have the
/// number of the project, and its cluster has the id.
fn home_of<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a str> {
    let of_cluster = || gcp_names::project_of(ids, cluster_named(ids, r)?);
    gcp_names::project_of(ids, r).or_else(of_cluster)
}

/// The project of a resource by its id: that of a secret or a key by any of its names
/// ([`gcp_names::home`]), of a topic, a service or a function by its full name where it has no `project`, and of any
/// other as the state writes it.
fn project_in<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a str> {
    let t = r.tf_type.as_str();
    if SECRETS.contains(&t) || [CRYPTO_KEY, images::DOCKER].contains(&t) {
        gcp_names::home(ids, r)
    } else if compute_gcp::KINDS.contains(&t)
        || gcp_names::INSTANCE_TEMPLATES.contains(&t)
        || t == ALLOYDB
    {
        let written = gcp_names::projects_written(r);
        home_of(ids, r).or(written.first().copied())
    } else if ["google_pubsub_topic", SERVICE, FUNCTION].contains(&t) {
        project_of_resource(r).or_else(|| callees::project_in_id(r))
    } else {
        project_of_resource(r)
    }
}

/// The project a resource's `self_link` names (`…/projects/<id>/…`).
fn self_link_project(r: &Resource) -> Option<&str> {
    let (_, rest) = r.attrs.text("self_link")?.split_once("/projects/")?;
    rest.split('/').next().filter(|p| !p.is_empty())
}

/// The project a component lives in (Decision 4): [`project_of_resource`], or none when its
/// `project` and its `self_link` disagree, as the import cannot tell which holds.
fn own_project<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a str> {
    match (r.attrs.text("project"), self_link_project(r)) {
        (Some(p), Some(s)) if p != s && !compute_gcp::KINDS.contains(&r.tf_type.as_str()) => None,
        _ => project_in(ids, r),
    }
}

/// The name base of a member: `Identity`, the words before the `@` and the first label after
/// it (`user:ops@example.com` is `IdentityOpsExample`); a member with no `@` by its words.
pub(super) fn member_base(member: &str) -> String {
    if let Some(base) = federated_base(member) {
        return base;
    }
    let who = member.split_once(':').map_or(member, |(_, who)| who);
    let (local, domain) = who.split_once('@').unwrap_or((who, ""));
    identity_base(&format!(
        "{} {}",
        camel(local),
        domain.split('.').next().unwrap_or_default()
    ))
}

/// The name base of a federated member (P46): `IdentityWorkload` or `IdentityWorkforce`, the
/// pool, and the words of what the member names in it, its `subject/`, `group/` and
/// `attribute.` left out (`principalSet://…/workloadIdentityPools/github/attribute.repository/
/// acme/app` is `IdentityWorkloadGithubRepositoryAcmeApp`). A `principal://` or
/// `principalSet://` member of no pool is named by the words after `//`.
fn federated_base(member: &str) -> Option<String> {
    let path = member
        .strip_prefix("principal://")
        .or_else(|| member.strip_prefix("principalSet://"))?;
    let segments: Vec<&str> = path.split('/').collect();
    let pool = segments
        .iter()
        .position(|s| *s == "workloadIdentityPools" || *s == "workforcePools");
    let Some(at) = pool else {
        return Some(identity_base(path));
    };
    let kind = if segments[at] == "workforcePools" {
        "workforce"
    } else {
        "workload"
    };
    let rest: Vec<&str> = segments
        .iter()
        .skip(at + 2)
        .enumerate()
        .filter(|(i, s)| !(*i == 0 && matches!(**s, "subject" | "group")))
        .map(|(_, s)| s.strip_prefix("attribute.").unwrap_or(s))
        .collect();
    Some(identity_base(&format!(
        "{kind} {} {}",
        segments.get(at + 1).copied().unwrap_or_default(),
        rest.join(" ")
    )))
}

#[cfg(test)]
mod tests {
    /// The tags of docs/managed-templates.md, the GCP rows table and Decision 12's. A tag split
    /// between page and inference ("page for the permission, inference for the privileges") is an
    /// inference (Decision 10); a page tag with a premise noted (`setMetadata`, "page (SSH keys)")
    /// stays page.
    #[test]
    fn every_gcp_row_has_the_tag_of_the_memo() {
        use super::Source::{Inference, Page};
        let inference = [
            "iam.serviceAccounts.setIamPolicy",
            "cloudfunctions.functions.sourceCodeSet",
            "compute.instances.setServiceAccount",
            "compute.instances.delete",
            "cloudsql.users.create",
            "cloudsql.users.update",
            "cloudsql.instances.delete",
            "iam.roles.undelete",
            "cloudsql.instances.login",
            "storage.buckets.update",
            "storage.buckets.delete",
            "storage.hmacKeys.create",
            // docs/data-policies.md, Decision 12.
            "secretmanager.versions.destroy",
            "secretmanager.secrets.setIamPolicy",
            "cloudkms.cryptoKeys.setIamPolicy",
            "cloudkms.keyRings.setIamPolicy",
            "secretmanager.secrets.update",
            "secretmanager.secrets.rotate",
            "secretmanager.secrets.backup",
            "secretmanager.backups.restore",
            "cloudkms.cryptoKeyVersions.useToDecryptViaDelegation",
            "cloudkms.cryptoKeyVersions.useToDecapsulate",
            "cloudkms.singleTenantHsmInstanceProposals.execute",
            "secretmanager.secrets.enableManagedRotation",
            // docs/compute-roles.md, Decision 4.
            "compute.instanceGroupManagers.update",
            "compute.instanceGroupManagers.delete",
            "run.jobs.setIamPolicy",
            "run.services.setIamPolicy",
            "composer.environments.update",
            "composer.environments.delete",
        ];
        for (permission, _, _, _, source, _) in super::ROWS {
            let want = if inference.contains(&permission) {
                Inference
            } else {
                Page
            };
            assert_eq!(source, want, "{permission}");
        }
        assert_eq!(super::ROWS.len(), 69);
        // docs/compute-roles.md, Decision 4, by the data of its checks.
        let memo = include_str!("../../../../prototype/permissions/compute/data/gcp-rows.tsv");
        let writes = gke::WRITES
            .iter()
            .map(|(p, beside, s, _)| (*p, "write", beside.join(" or "), *s));
        let deletes = gke::DELETES
            .iter()
            .map(|(p, s, _)| (*p, "delete", String::new(), *s));
        let ours: Vec<_> = writes.chain(deletes).collect();
        let mut theirs = 0;
        for line in memo.lines().filter(|l| l.starts_with("container.")) {
            let f: Vec<&str> = line.split('\t').collect();
            if !["write", "delete"].contains(&f[1]) {
                continue;
            }
            theirs += 1;
            let source = if f[3] == "page" { Page } else { Inference };
            let want = (f[0], f[1], f.get(6).unwrap_or(&"").to_string(), source);
            assert!(ours.contains(&want), "{want:?}");
        }
        assert_eq!(ours.len(), theirs);
    }

    use super::*;

    #[test]
    fn a_federated_member_is_named_by_its_pool_and_what_it_names() {
        assert_eq!(
            member_base("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/attribute.repository/acme/app"),
            "IdentityWorkloadGithubRepositoryAcmeApp"
        );
        assert_eq!(
            member_base("principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/ops@example.com"),
            "IdentityWorkforceCorpOpsExampleCom"
        );
        assert_eq!(
            member_base("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/*"),
            "IdentityWorkloadGithub"
        );
        assert_eq!(
            member_base("principalSet://goog/public:all"),
            "IdentityGoogPublicAll"
        );
    }

    #[test]
    fn a_member_is_named_by_its_local_part_and_the_first_label_of_its_domain() {
        assert_eq!(member_base("user:ops@example.com"), "IdentityOpsExample");
        assert_eq!(
            member_base("serviceAccount:123456789012-compute@developer.gserviceaccount.com"),
            "Identity123456789012ComputeDeveloper"
        );
        assert_eq!(member_base("allUsers"), "IdentityAllUsers");
    }
}
