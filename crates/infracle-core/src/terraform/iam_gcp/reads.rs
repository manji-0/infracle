//! The rows that read what compute is given (docs/compute-roles.md, Decisions 4 and 6, P51e): whoever may
//! describe it reads the values in its settings.

use super::*;
use Source::{Inference, Page};

pub(super) const READS: [(&str, Kind, Source); 28] = [
    ("run.services.get", Kind::Run, Inference),
    ("run.services.list", Kind::Run, Inference),
    ("run.revisions.get", Kind::Run, Inference),
    ("run.revisions.list", Kind::Run, Inference),
    ("cloudfunctions.functions.get", Kind::Function, Inference),
    ("cloudfunctions.functions.list", Kind::Function, Inference),
    // A function is a service of Cloud Run, with the environment of the function.
    ("run.services.get", Kind::Function, Inference),
    ("run.services.list", Kind::Function, Inference),
    ("run.revisions.get", Kind::Function, Inference),
    ("run.revisions.list", Kind::Function, Inference),
    ("run.jobs.get", Kind::Job, Inference),
    ("run.jobs.list", Kind::Job, Inference),
    ("run.executions.get", Kind::Job, Inference),
    ("run.executions.list", Kind::Job, Inference),
    ("run.tasks.get", Kind::Job, Inference),
    ("run.tasks.list", Kind::Job, Inference),
    ("compute.instances.get", Kind::Instance, Inference),
    ("compute.instances.list", Kind::Instance, Inference),
    ("compute.instances.get", Kind::Machines, Inference),
    ("compute.instances.list", Kind::Machines, Inference),
    ("compute.instanceTemplates.get", Kind::Group, Inference),
    ("compute.instanceTemplates.list", Kind::Group, Inference),
    ("composer.environments.get", Kind::Composer, Inference),
    ("composer.environments.list", Kind::Composer, Inference),
    ("container.secrets.get", Kind::Cluster, Page),
    ("container.secrets.list", Kind::Cluster, Page),
    (
        "container.validatingWebhookConfigurations.create",
        Kind::Cluster,
        Page,
    ),
    (
        "container.validatingWebhookConfigurations.update",
        Kind::Cluster,
        Page,
    ),
];

/// The calls on a project, or on what holds a service: a grant on the resource itself does not give them.
pub(super) const LISTS: [&str; 6] = [
    "run.services.list",
    "run.jobs.list",
    "cloudfunctions.functions.list",
    "compute.instances.list",
    "compute.instanceTemplates.list",
    "composer.environments.list",
];

pub(super) fn rows() -> impl Iterator<Item = (&'static str, Deed, Kind, bool)> {
    READS.iter().map(|(p, k, _)| (*p, Deed::Read, *k, false))
}
