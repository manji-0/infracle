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

/// How many of the `count` services behind the backend service have to work, by what the state shows: the load
/// balancer goes on sending to the others when they fail. `alone`: whether the state has the group of each backend.
pub(super) fn needed<'a>(
    ids: &Ids<'a>,
    backend: &Resource,
    (behind, alone): (&[&Group<'a>], bool),
    callees: &[Callee<'a>],
    count: usize,
) -> usize {
    let scheme = backend.attrs.text("load_balancing_scheme");
    let movable = backend.tf_type == "google_compute_backend_service"
        && scheme.is_some_and(|s| MOVABLE.contains(&s))
        && !groups::has_iap(backend)
        && !is_before_a_classic_one(ids, backend);
    let left = if !movable {
        0
    } else if alone && behind.iter().all(|g| reports_health(g, callees)) {
        count
    } else {
        ejected(backend, count)
    };
    count.saturating_sub(left).max(1)
}

/// Whether a classic load balancer sends to it as well, which leaves no region.
fn is_before_a_classic_one(ids: &Ids<'_>, backend: &Resource) -> bool {
    ids.of_type(RULE).iter().any(|rule| {
        let scheme = rule.attrs.text("load_balancing_scheme");
        scheme.unwrap_or("EXTERNAL") == "EXTERNAL" && leads_to(ids, rule, backend)
    })
}

/// How many of `count` groups outlier detection takes out at most. Google and the provider give the two rates other
/// defaults, and in both one of them is on. Their defaults of the share differ too (50 and 10), so it counts only where
/// the state gives it.
fn ejected(backend: &Resource, count: usize) -> usize {
    let Some(outlier) = first(&backend.attrs, "outlier_detection") else {
        return 0;
    };
    let rates = [
        "enforcing_consecutive_errors",
        "enforcing_consecutive_gateway_failure",
    ];
    let given: Vec<i64> = rates.iter().filter_map(|r| outlier.int(r)).collect();
    let share = outlier.int("max_ejection_percent").unwrap_or(0);
    let share = usize::try_from(share).unwrap_or(0).min(100);
    if given.is_empty() || given.iter().any(|rate| *rate > 0) {
        count * share / 100
    } else {
        0
    }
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
/// times. The state shows them of its newest revision alone.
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
    let is_old = |t: &&Attrs| {
        let of_one = t.text("type") == Some("TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION");
        // "This defaults to zero if unspecified."
        (of_one || t.text("revision").is_some()) && t.int("percent") > Some(0)
    };
    service.tf_type == SERVICE
        && !service.attrs.blocks("traffic").iter().any(is_old)
        && (kept(&service.attrs) || kept(template))
        && serving.is_some_and(|c| first(c, "readiness_probe").is_some())
}
