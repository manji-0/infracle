//! The rows of GKE (docs/compute-roles.md, Decision 4, P51d). A cluster is no resource of a policy, so a grant on
//! the project, the folder or the organization is what reaches it.

use super::super::compute_gcp::gke::{pool_of, project_of_pool};
use super::*;
use Source::{Inference, Page};

/// `(permission, one of which the same member needs beside it on the cluster, source)`: what puts code into a
/// cluster, or into a pod that is in it.
type Way = (&'static str, &'static [&'static str], Source, Proves);

const NONE: &[&str] = &[];
/// "allowing users to create bindings to roles with rights they do not already have" takes `bind`.
const BIND: &[&str] = &["container.clusterRoles.bind"];
const BIND_ANY: &[&str] = &["container.roles.bind", "container.clusterRoles.bind"];
const ESCALATE: &[&str] = &["container.roles.escalate"];
const ESCALATE_CLUSTER: &[&str] = &["container.clusterRoles.escalate"];
const REQUEST: &[&str] = &["container.certificateSigningRequests.create"];

pub(super) const WRITES: [Way; 45] = [
    ("container.pods.create", NONE, Page, No),
    ("container.deployments.create", NONE, Page, No),
    ("container.deployments.update", NONE, Inference, No),
    ("container.daemonSets.create", NONE, Page, No),
    ("container.statefulSets.create", NONE, Page, No),
    ("container.jobs.create", NONE, Page, No),
    ("container.cronJobs.create", NONE, Page, No),
    ("container.pods.exec", NONE, Inference, No),
    ("container.replicaSets.create", NONE, Page, No),
    ("container.replicationControllers.create", NONE, Page, No),
    ("container.petSets.create", NONE, Inference, No),
    ("container.scheduledJobs.create", NONE, Inference, No),
    ("container.daemonSets.update", NONE, Inference, No),
    ("container.statefulSets.update", NONE, Inference, No),
    ("container.cronJobs.update", NONE, Inference, No),
    ("container.replicaSets.update", NONE, Inference, No),
    (
        "container.replicationControllers.update",
        NONE,
        Inference,
        No,
    ),
    ("container.petSets.update", NONE, Inference, No),
    ("container.scheduledJobs.update", NONE, Inference, No),
    ("container.pods.update", NONE, Page, No),
    ("container.nodes.proxy", NONE, Page, No),
    ("container.pods.attach", NONE, Inference, No),
    ("container.clusters.impersonate", NONE, Inference, No),
    ("container.serviceAccounts.createToken", NONE, Inference, No),
    ("container.clusterRoleBindings.create", BIND, Page, No),
    ("container.clusterRoleBindings.update", BIND, Page, No),
    ("container.roleBindings.create", BIND_ANY, Page, No),
    ("container.roleBindings.update", BIND_ANY, Page, No),
    (
        "container.clusterRoles.update",
        ESCALATE_CLUSTER,
        Inference,
        No,
    ),
    ("container.roles.update", ESCALATE, Inference, No),
    (
        "container.mutatingWebhookConfigurations.create",
        NONE,
        Page,
        No,
    ),
    (
        "container.mutatingWebhookConfigurations.update",
        NONE,
        Page,
        No,
    ),
    (
        "container.initializerConfigurations.create",
        NONE,
        Inference,
        No,
    ),
    (
        "container.initializerConfigurations.update",
        NONE,
        Inference,
        No,
    ),
    ("container.podPresets.create", NONE, Inference, No),
    ("container.podPresets.update", NONE, Inference, No),
    (
        "container.certificateSigningRequests.approve",
        REQUEST,
        Page,
        No,
    ),
    ("container.apiServices.create", NONE, Inference, No),
    ("container.apiServices.update", NONE, Inference, No),
    ("container.configMaps.update", NONE, Inference, No),
    ("container.secrets.update", NONE, Inference, No),
    ("container.thirdPartyObjects.create", NONE, Inference, No),
    ("container.thirdPartyObjects.update", NONE, Inference, No),
    ("container.clusters.update", NONE, Page, No),
    ("container.clusters.getCredentials", NONE, Inference, No),
];

/// What stops a part of what runs in a cluster (docs/data-policies.md, Decision 2 reads a part of a store so).
pub(super) const DELETES: [(&str, Source, Proves); 20] = [
    ("container.clusters.delete", Inference, Alone),
    ("container.namespaces.delete", Inference, No),
    ("container.deployments.delete", Inference, No),
    ("container.statefulSets.delete", Inference, No),
    ("container.daemonSets.delete", Inference, No),
    ("container.replicaSets.delete", Inference, No),
    ("container.replicationControllers.delete", Inference, No),
    ("container.petSets.delete", Inference, No),
    ("container.cronJobs.delete", Inference, No),
    ("container.scheduledJobs.delete", Inference, No),
    ("container.jobs.delete", Inference, No),
    ("container.persistentVolumeClaims.delete", Inference, No),
    ("container.persistentVolumes.delete", Inference, No),
    ("container.thirdPartyObjects.delete", Inference, No),
    ("container.thirdPartyResources.delete", Inference, No),
    ("container.customResourceDefinitions.delete", Inference, No),
    ("container.deployments.updateScale", Inference, No),
    ("container.statefulSets.updateScale", Inference, No),
    ("container.replicaSets.updateScale", Inference, No),
    (
        "container.replicationControllers.updateScale",
        Inference,
        No,
    ),
];

/// The rows on the workload pools, on a node pool and on its machines.
pub(super) const OTHERS: [(&str, Deed, Kind, Source, Proves); 11] = [
    (
        "container.clusters.create",
        Deed::Assume,
        Kind::Pools,
        Inference,
        No,
    ),
    // It may turn Workload Identity Federation on for a cluster, whose pods are then of the pool.
    (
        "container.clusters.update",
        Deed::Assume,
        Kind::PoolsOfClusters,
        Inference,
        No,
    ),
    // `nodePools.delete` and `nodePools.setSize`: "Authorization requires the following IAM permission on the
    // specified resource name: container.clusters.update".
    (
        "container.clusters.update",
        Deed::Delete,
        Kind::Cluster,
        Page,
        No,
    ),
    (
        "container.clusters.update",
        Deed::Delete,
        Kind::NodePool,
        Page,
        Alone,
    ),
    (
        "container.clusters.delete",
        Deed::Delete,
        Kind::NodePool,
        Inference,
        Alone,
    ),
    // The nodes are machines of managed instance groups of the project, and read as those of [`Kind::Group`].
    (
        "compute.instanceGroupManagers.update",
        Deed::Write,
        Kind::Nodes,
        Inference,
        No,
    ),
    (
        "compute.instanceGroupManagers.update",
        Deed::Delete,
        Kind::Nodes,
        Inference,
        No,
    ),
    (
        "compute.instanceGroupManagers.delete",
        Deed::Delete,
        Kind::Nodes,
        Inference,
        No,
    ),
    (
        "compute.instances.setMetadata",
        Deed::Write,
        Kind::Nodes,
        Page,
        No,
    ),
    (
        "compute.instances.setServiceAccount",
        Deed::Write,
        Kind::Nodes,
        Inference,
        No,
    ),
    (
        "compute.projects.setCommonInstanceMetadata",
        Deed::Write,
        Kind::Nodes,
        Page,
        No,
    ),
];

pub(super) fn rows() -> impl Iterator<Item = RowOf> {
    let writes = WRITES
        .iter()
        .map(|(p, _, _, x)| (*p, Deed::Write, Kind::Kubernetes, false, *x));
    let deletes = DELETES
        .iter()
        .map(|(p, _, x)| (*p, Deed::Delete, Kind::Cluster, false, *x));
    let others = OTHERS.iter().map(|(p, d, k, _, x)| (*p, *d, *k, false, *x));
    writes.chain(deletes).chain(others)
}

/// What the same member needs beside a permission that writes a cluster.
pub(super) fn beside(permission: &str) -> Need {
    let way = WRITES.iter().find(|(p, _, _, _)| *p == permission);
    match way.map_or(NONE, |(_, beside, _, _)| beside) {
        [] => Need::Nothing,
        some => Need::Beside(some),
    }
}

/// The permissions that [`beside`] names.
pub(super) fn seconds() -> impl Iterator<Item = &'static str> {
    WRITES
        .iter()
        .flat_map(|(_, beside, _, _)| beside.iter().copied())
}

impl<'p, 'a> Reading<'p, 'a> {
    /// The identities of the workload pools that the policies of the state name.
    pub(super) fn find_pools(&mut self, grants: &[Grant<'a>]) {
        let named = grants.iter().map(|g| g.member.as_str());
        let named: BTreeSet<&str> = named.filter(|m| pool_of(m).is_some()).collect();
        self.pools = named.into_iter().map(str::to_string).collect();
    }

    /// The identities of one pool, or of each.
    pub(super) fn of_pool(&self, pool: Option<&str>) -> Vec<Identity> {
        let mine = self
            .pools
            .iter()
            .filter(|m| pool.is_none() || pool_of(m) == pool);
        mine.map(|m| Identity::Credential(m.clone())).collect()
    }

    /// The identities of the pools of `projects`.
    pub(super) fn of_pools_in(&self, projects: &[String]) -> Vec<Identity> {
        let mine = self.pools.iter().filter(|m| {
            let project = pool_of(m).map(project_of_pool);
            project.is_some_and(|p| projects.iter().any(|x| x == p))
        });
        mine.map(|m| Identity::Credential(m.clone())).collect()
    }

    /// The permissions beside those of [`WRITES`], and beside a push, that each set holds, by the cluster, the node pool
    /// or the repository.
    pub(super) fn seconds_held(
        &mut self,
        grants: &[Grant<'a>],
    ) -> BTreeSet<(Identity, &'static str, Identity)> {
        let mut out = BTreeSet::new();
        for g in grants {
            let held = self.permissions(&g.role, &g.owner);
            let all = seconds().map(|p| (p, Kind::Kubernetes));
            let all = all.chain(repositories::seconds().map(|p| (p, Kind::Repository)));
            let all = all.chain(EMPTY_BUCKET.map(|p| (p, Kind::Bucket)));
            for (p, kind) in all.filter(|(p, _)| held.contains(p)) {
                let Some(holder) = self.holder(&g.member, &g.owner) else {
                    continue;
                };
                for on in self.under(&g.scope, kind, p) {
                    out.insert((holder.clone(), p, on));
                }
            }
        }
        out
    }
}
