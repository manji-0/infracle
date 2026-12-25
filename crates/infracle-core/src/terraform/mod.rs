//! Terraform state to a skeleton model, and a model compared with a state (docs/terraform.md).
//!
//! A reader of `terraform show -json` (in `infracle-cli`) makes a [`State`]. [`build`] reads it
//! by the table of [`registry`] and gives a [`Skeleton`]: the declarations the state generates,
//! as typed data. [`render`] writes that as the text of `infracle import terraform`; `drift`
//! compares it with a loaded model. Both go through the one table, so they cannot disagree on
//! what a state says.

mod build;
mod channels;
mod cloudflare;
mod compute;
mod compute_actions;
mod compute_aws;
mod compute_gcp;
mod datastores;
mod drift;
mod gcp;
mod gcp_names;
mod gcp_roles;
mod gcp_security;
mod given;
mod hybrid;
pub(crate) mod iam;
mod iam_actions;
mod iam_aws;
mod iam_gcp;
mod iam_names;
mod iam_sets;
mod logins;
mod messaging;
mod pubsub;
mod registry;
mod render;
mod secrets;
mod security;
pub mod skeleton;
pub mod state;
mod stores;
#[cfg(test)]
mod tables;
mod tgw;

pub use build::{build, build_after, BuildError, Previous};
pub use drift::{drift, Finding};
pub use render::render;
pub use skeleton::Skeleton;
pub use state::State;

/// The types of the compute that runs as a role or a service account, but for the instances, the functions
/// and the services (docs/compute-roles.md, Decision 2).
fn is_compute_type(tf_type: &str) -> bool {
    compute_aws::is_kind(tf_type) || compute_gcp::KINDS.contains(&tf_type)
}

/// Whether an address is of such compute.
pub fn is_compute(address: &str) -> bool {
    is_compute_type(state::Address::new(address).tf_type())
}

/// Whether the state holds a component whose `runsAs` the import writes and `drift` does not compare.
pub fn runs_unread(state: &State) -> bool {
    let mut all = state.resources.iter();
    all.any(|r| is_compute_type(&r.tf_type))
}
