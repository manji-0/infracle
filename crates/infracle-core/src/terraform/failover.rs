//! Whether a load balancer of Google Cloud leaves a region whose serverless service fails (docs/callers.md,
//! Specification of P54d, Load balancers in front of a service). By default it goes on sending there.

use super::build::Ids;
use super::gcp_names::SERVICE;
use super::gcp_security::leads_to;
use super::pubsub::{callees::Callee, first, groups, groups::Group};
use super::state::{Attrs, Resource};

/// The schemes of a global backend service whose load balancer can leave a region: not `EXTERNAL`, the classic one.
const MOVABLE: [&str; 2] = ["EXTERNAL_MANAGED", "INTERNAL_MANAGED"];
const RULE: &str = "google_compute_global_forwarding_rule";

/// Whether the state shows that the services behind the backend service stand in for each other.
pub(super) fn moves<'a>(
    ids: &Ids<'a>,
    backend: &Resource,
    behind: &[&Group<'a>],
    callees: &[Callee<'a>],
) -> bool {
    let scheme = backend.attrs.text("load_balancing_scheme");
    backend.tf_type == "google_compute_backend_service"
        && scheme.is_some_and(|s| MOVABLE.contains(&s))
        && !is_before_a_classic_one(ids, backend)
        && (ejects(backend) || behind.iter().all(|g| reports_health(g, callees)))
}

/// Whether a classic load balancer sends to it as well, which leaves no region.
fn is_before_a_classic_one(ids: &Ids<'_>, backend: &Resource) -> bool {
    ids.of_type(RULE).iter().any(|rule| {
        let scheme = rule.attrs.text("load_balancing_scheme");
        scheme.unwrap_or("EXTERNAL") == "EXTERNAL" && leads_to(ids, rule, backend)
    })
}

/// Outlier detection that takes a group out. Google and the provider give the two rates other defaults, and in both
/// one of them is on. It cannot be set beside Identity-Aware Proxy.
fn ejects(backend: &Resource) -> bool {
    let Some(outlier) = first(&backend.attrs, "outlier_detection") else {
        return false;
    };
    let rates = [
        "enforcing_consecutive_errors",
        "enforcing_consecutive_gateway_failure",
    ];
    let given: Vec<i64> = rates.iter().filter_map(|r| outlier.int(r)).collect();
    !groups::has_iap(backend)
        && outlier.int("max_ejection_percent") != Some(0)
        && (given.is_empty() || given.iter().any(|rate| *rate > 0))
}

/// Whether Cloud Run tells the load balancer the health of what is behind the group. A group with a mask or a tag
/// cannot have it, and one service without it counts as healthy when it fails.
fn reports_health(g: &Group<'_>, callees: &[Callee<'_>]) -> bool {
    let run = first(&g.of.attrs, "cloud_run");
    let plain = run.is_some_and(|b| b.text("tag").is_none() && b.text("url_mask").is_none());
    let mut services = g.members.iter().map(|i| callees[*i].of);
    plain && !g.members.is_empty() && services.all(is_probed)
}

/// Whether a service has a readiness probe on the container that takes the requests, and an instance to ask at all
/// times.
fn is_probed(service: &Resource) -> bool {
    let Some(template) = first(&service.attrs, "template") else {
        return false;
    };
    let kept = |a: &Attrs| first(a, "scaling").and_then(|s| s.int("min_instance_count")) >= Some(1);
    let containers = template.blocks("containers");
    let serving = match containers[..] {
        [one] => Some(one),
        _ => containers.into_iter().find(|c| first(c, "ports").is_some()),
    };
    service.tf_type == SERVICE
        && (kept(&service.attrs) || kept(template))
        && serving.is_some_and(|c| first(c, "readiness_probe").is_some())
}
