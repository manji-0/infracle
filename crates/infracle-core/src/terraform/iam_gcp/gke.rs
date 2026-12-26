//! The rows of GKE (docs/compute-roles.md, Decision 4, P51d). A cluster is no resource of a policy, so a grant on
//! the project, the folder or the organization is what reaches it.

use super::super::compute_gcp::gke::{pool_of, project_of_pool};
use super::*;
use Source::{Inference, Page};

/// `(permission, one of which the same member needs beside it on the cluster, source)`: what puts code into a
/// cluster, or into a pod that is in it.
type Way = (&'static str, &'static [&'static str], Source);

const NONE: &[&str] = &[];
/// "allowing users to create bindings to roles with rights they do not already have" takes `bind`.
const BIND: &[&str] = &["container.clusterRoles.bind"];
const BIND_ANY: &[&str] = &["container.roles.bind", "container.clusterRoles.bind"];
const ESCALATE: &[&str] = &["container.roles.escalate"];
const ESCALATE_CLUSTER: &[&str] = &["container.clusterRoles.escalate"];
const REQUEST: &[&str] = &["container.certificateSigningRequests.create"];

pub(super) const WRITES: [Way; 45] = [
    ("container.pods.create", NONE, Page),
    ("container.deployments.create", NONE, Page),
    ("container.deployments.update", NONE, Inference),
    ("container.daemonSets.create", NONE, Page),
    ("container.statefulSets.create", NONE, Page),
    ("container.jobs.create", NONE, Page),
    ("container.cronJobs.create", NONE, Page),
    ("container.pods.exec", NONE, Inference),
    ("container.replicaSets.create", NONE, Page),
    ("container.replicationControllers.create", NONE, Page),
    ("container.petSets.create", NONE, Inference),
    ("container.scheduledJobs.create", NONE, Inference),
    ("container.daemonSets.update", NONE, Inference),
    ("container.statefulSets.update", NONE, Inference),
    ("container.cronJobs.update", NONE, Inference),
    ("container.replicaSets.update", NONE, Inference),
    ("container.replicationControllers.update", NONE, Inference),
    ("container.petSets.update", NONE, Inference),
    ("container.scheduledJobs.update", NONE, Inference),
    ("container.pods.update", NONE, Page),
    ("container.nodes.proxy", NONE, Page),
    ("container.pods.attach", NONE, Inference),
    ("container.clusters.impersonate", NONE, Inference),
    ("container.serviceAccounts.createToken", NONE, Inference),
    ("container.clusterRoleBindings.create", BIND, Page),
    ("container.clusterRoleBindings.update", BIND, Page),
    ("container.roleBindings.create", BIND_ANY, Page),
    ("container.roleBindings.update", BIND_ANY, Page),
    ("container.clusterRoles.update", ESCALATE_CLUSTER, Inference),
    ("container.roles.update", ESCALATE, Inference),
    ("container.mutatingWebhookConfigurations.create", NONE, Page),
    ("container.mutatingWebhookConfigurations.update", NONE, Page),
    (
        "container.initializerConfigurations.create",
        NONE,
        Inference,
    ),
    (
        "container.initializerConfigurations.update",
        NONE,
        Inference,
    ),
    ("container.podPresets.create", NONE, Inference),
    ("container.podPresets.update", NONE, Inference),
    (
        "container.certificateSigningRequests.approve",
        REQUEST,
        Page,
    ),
    ("container.apiServices.create", NONE, Inference),
    ("container.apiServices.update", NONE, Inference),
    ("container.configMaps.update", NONE, Inference),
    ("container.secrets.update", NONE, Inference),
    ("container.thirdPartyObjects.create", NONE, Inference),
    ("container.thirdPartyObjects.update", NONE, Inference),
    ("container.clusters.update", NONE, Page),
    ("container.clusters.getCredentials", NONE, Inference),
];

/// What stops a part of what runs in a cluster (docs/data-policies.md, Decision 2 reads a part of a store so).
pub(super) const DELETES: [(&str, Source); 20] = [
    ("container.clusters.delete", Inference),
    ("container.namespaces.delete", Inference),
    ("container.deployments.delete", Inference),
    ("container.statefulSets.delete", Inference),
    ("container.daemonSets.delete", Inference),
    ("container.replicaSets.delete", Inference),
    ("container.replicationControllers.delete", Inference),
    ("container.petSets.delete", Inference),
    ("container.cronJobs.delete", Inference),
    ("container.scheduledJobs.delete", Inference),
    ("container.jobs.delete", Inference),
    ("container.persistentVolumeClaims.delete", Inference),
    ("container.persistentVolumes.delete", Inference),
    ("container.thirdPartyObjects.delete", Inference),
    ("container.thirdPartyResources.delete", Inference),
    ("container.customResourceDefinitions.delete", Inference),
    ("container.deployments.updateScale", Inference),
    ("container.statefulSets.updateScale", Inference),
    ("container.replicaSets.updateScale", Inference),
    ("container.replicationControllers.updateScale", Inference),
];

/// The rows on the workload pools, on a node pool and on its machines.
pub(super) const OTHERS: [(&str, Deed, Kind, Source); 11] = [
    (
        "container.clusters.create",
        Deed::Assume,
        Kind::Pools,
        Inference,
    ),
    // It may turn Workload Identity Federation on for a cluster, whose pods are then of the pool.
    (
        "container.clusters.update",
        Deed::Assume,
        Kind::PoolsOfClusters,
        Inference,
    ),
    // `nodePools.delete` and `nodePools.setSize`: "Authorization requires the following IAM permission on the
    // specified resource name: container.clusters.update".
    (
        "container.clusters.update",
        Deed::Delete,
        Kind::Cluster,
        Page,
    ),
    (
        "container.clusters.update",
        Deed::Delete,
        Kind::NodePool,
        Page,
    ),
    (
        "container.clusters.delete",
        Deed::Delete,
        Kind::NodePool,
        Inference,
    ),
    // The nodes are machines of managed instance groups of the project, and read as those of [`Kind::Group`].
    (
        "compute.instanceGroupManagers.update",
        Deed::Write,
        Kind::Nodes,
        Inference,
    ),
    (
        "compute.instanceGroupManagers.update",
        Deed::Delete,
        Kind::Nodes,
        Inference,
    ),
    (
        "compute.instanceGroupManagers.delete",
        Deed::Delete,
        Kind::Nodes,
        Inference,
    ),
    (
        "compute.instances.setMetadata",
        Deed::Write,
        Kind::Nodes,
        Page,
    ),
    (
        "compute.instances.setServiceAccount",
        Deed::Write,
        Kind::Nodes,
        Inference,
    ),
    (
        "compute.projects.setCommonInstanceMetadata",
        Deed::Write,
        Kind::Nodes,
        Page,
    ),
];

pub(super) fn rows() -> impl Iterator<Item = (&'static str, Deed, Kind, bool)> {
    let writes = WRITES
        .iter()
        .map(|(p, _, _)| (*p, Deed::Write, Kind::Kubernetes, false));
    let deletes = DELETES
        .iter()
        .map(|(p, _)| (*p, Deed::Delete, Kind::Cluster, false));
    let others = OTHERS.iter().map(|(p, d, k, _)| (*p, *d, *k, false));
    writes.chain(deletes).chain(others)
}

/// What the same member needs beside a permission that writes a cluster.
pub(super) fn beside(permission: &str) -> Need {
    let way = WRITES.iter().find(|(p, _, _)| *p == permission);
    match way.map_or(NONE, |(_, beside, _)| beside) {
        [] => Need::Nothing,
        some => Need::Beside(some),
    }
}

/// The permissions that [`beside`] names.
pub(super) fn seconds() -> impl Iterator<Item = &'static str> {
    WRITES
        .iter()
        .flat_map(|(_, beside, _)| beside.iter().copied())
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
