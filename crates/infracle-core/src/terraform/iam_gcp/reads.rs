//! The rows that read what compute is given (docs/compute-roles.md, Decisions 4 and 6, P51e): whoever may
//! describe it reads the values in its settings.

use super::super::given;
use super::*;
use crate::terraform::state::Attrs;
use Source::{Inference, Page};

pub(super) const READS: [(&str, Kind, Source, Proves); 41] = [
    ("run.services.get", Kind::Run, Inference, Alone),
    ("run.services.list", Kind::Run, Inference, Alone),
    ("run.revisions.get", Kind::Run, Inference, No),
    ("run.revisions.list", Kind::Run, Inference, No),
    (
        "cloudfunctions.functions.get",
        Kind::Function,
        Inference,
        No,
    ),
    (
        "cloudfunctions.functions.list",
        Kind::Function,
        Inference,
        No,
    ),
    // A function is a service of Cloud Run, with the environment of the function.
    ("run.services.get", Kind::Function, Inference, No),
    ("run.services.list", Kind::Function, Inference, No),
    ("run.revisions.get", Kind::Function, Inference, No),
    ("run.revisions.list", Kind::Function, Inference, No),
    ("run.jobs.get", Kind::Job, Inference, Alone),
    ("run.jobs.list", Kind::Job, Inference, Alone),
    ("run.executions.get", Kind::Job, Inference, No),
    ("run.executions.list", Kind::Job, Inference, No),
    ("run.tasks.get", Kind::Job, Inference, No),
    ("run.tasks.list", Kind::Job, Inference, No),
    ("compute.instances.get", Kind::Instance, Inference, No),
    ("compute.instances.list", Kind::Instance, Inference, No),
    ("compute.instances.get", Kind::Machines, Inference, No),
    ("compute.instances.list", Kind::Machines, Inference, No),
    ("compute.instanceTemplates.get", Kind::Group, Inference, No),
    ("compute.instanceTemplates.list", Kind::Group, Inference, No),
    ("composer.environments.get", Kind::Composer, Inference, No),
    ("composer.environments.list", Kind::Composer, Inference, No),
    ("container.secrets.get", Kind::Cluster, Page, No),
    ("container.secrets.list", Kind::Cluster, Page, No),
    (
        "container.validatingWebhookConfigurations.create",
        Kind::Cluster,
        Page,
        No,
    ),
    (
        "container.validatingWebhookConfigurations.update",
        Kind::Cluster,
        Page,
        No,
    ),
    // Those below give their deed only where the state shows something that they show: see [`shows`].
    ("container.clusters.get", Kind::Kubernetes, Inference, No),
    ("container.clusters.list", Kind::Kubernetes, Inference, No),
    ("compute.instances.get", Kind::Nodes, Inference, No),
    ("compute.instances.list", Kind::Nodes, Inference, No),
    ("compute.instanceTemplates.get", Kind::Nodes, Inference, No),
    ("compute.instanceTemplates.list", Kind::Nodes, Inference, No),
    ("container.configMaps.get", Kind::Cluster, Page, No),
    ("container.configMaps.list", Kind::Cluster, Page, No),
    ("container.pods.get", Kind::Cluster, Inference, No),
    ("container.pods.list", Kind::Cluster, Inference, No),
    ("compute.projects.get", Kind::Instance, Page, No),
    ("compute.projects.get", Kind::Machines, Page, No),
    ("compute.projects.get", Kind::Nodes, Page, No),
];

/// Whether a permission of a row that asks for it shows something of what `r` is given: the metadata of its
/// nodes, a config map, the settings of a pod, or the metadata of its project. Without that a `read` would say
/// that whoever lists the clusters of a project reads what is in them.
pub(super) fn shows<'a>(ids: &Ids<'a>, permission: &str, r: &'a Resource) -> bool {
    let of_cluster = [CLUSTER, NODES].contains(&r.tf_type.as_str());
    let in_clusters = |of: fn(&str) -> bool| {
        let all = given::in_clusters(ids).into_iter();
        all.map(|x| x.tf_type.as_str())
            .any(|t| of(t) || !t.starts_with("kubernetes_") || t == "kubernetes_manifest")
    };
    match permission {
        "compute.projects.get" => !compute_gcp::project_metadata(ids, r).is_empty(),
        "container.configMaps.get" | "container.configMaps.list" => {
            in_clusters(given::is_config_map)
        }
        "container.pods.get" | "container.pods.list" => in_clusters(given::is_workload),
        "container.clusters.get"
        | "container.clusters.list"
        | "compute.instances.get"
        | "compute.instances.list"
        | "compute.instanceTemplates.get"
        | "compute.instanceTemplates.list"
            if of_cluster =>
        {
            let pools = r.attrs.blocks("node_pool");
            let mut nodes = pools.into_iter().chain([&r.attrs]);
            let some = |c: &Attrs| match c.get("metadata") {
                Some(a) => !given::is_empty(a),
                None => !c.is_null("metadata") || c.is_partial("metadata"),
            };
            let is_missing = r.tf_type == CLUSTER && !r.attrs.has("node_pool");
            is_missing
                || nodes
                    .any(|n| !n.has("node_config") || n.blocks("node_config").into_iter().any(some))
        }
        _ => true,
    }
}

/// The calls on a project, or on what holds a service: a grant on the resource itself does not give them.
pub(super) const LISTS: [&str; 6] = [
    "run.services.list",
    "run.jobs.list",
    "cloudfunctions.functions.list",
    "compute.instances.list",
    "compute.instanceTemplates.list",
    "composer.environments.list",
];

pub(super) fn rows() -> impl Iterator<Item = RowOf> {
    READS
        .iter()
        .map(|(p, k, _, x)| (*p, Deed::Read, *k, false, *x))
}
