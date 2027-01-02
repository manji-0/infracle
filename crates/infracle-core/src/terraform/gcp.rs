//! Google Cloud (docs/terraform.md, T3 GCP): VPC networks, subnetworks, Cloud NAT, instances,
//! backend services, load balancers and Cloud SQL.
//!
//! Three things differ from AWS, and most rules follow from them. A VPC network is global, and
//! a subnetwork regional. Routes belong to the network, and the system route to the default
//! internet gateway is not a resource. The way out is decided per instance: one with an external
//! IP goes out by itself, one without goes through the Cloud NAT that serves its subnetwork.
//!
//! References come in three forms (a URL, a relative id, a bare name), and [`Ids`] matches the
//! first two. A reference the state cannot resolve is a note, never dropped in silence: a
//! dropped one would let `drift` say there is no difference. [`Gcp::analyze`] reads what the
//! rules share (the default route of each network, the instances of each backend service).

use super::build::{path, require, BuildError, Ids, Pass};
use super::compute_gcp;
use super::datastores;
use super::failover;
use super::gcp_peering::{self, Peering};
use super::position::At;
use super::pubsub::{callees::Callee, groups};
use super::skeleton::{
    Field, Fulfil, Identity, Preset, Proof, RouteEntry, RouteKey, Target, Ty, UnreadZone, Wrap,
};
use super::state::{Address, Attrs, Resource};
use crate::check::serves_without_two;
use std::collections::{BTreeSet, HashMap};

const NETWORK: &str = "google_compute_network";
const SUBNETWORK: &str = "google_compute_subnetwork";
const ROUTE: &str = "google_compute_route";
const ROUTER: &str = "google_compute_router";
const NAT: &str = "google_compute_router_nat";
const INSTANCE: &str = "google_compute_instance";
const INSTANCE_GROUP: &str = "google_compute_instance_group";
const MANAGED_GROUPS: [&str; 2] = [
    "google_compute_instance_group_manager",
    "google_compute_region_instance_group_manager",
];
const BACKEND_SERVICES: [&str; 2] = [
    "google_compute_backend_service",
    "google_compute_region_backend_service",
];
pub(super) const BACKEND_BUCKET: &str = "google_compute_backend_bucket";
/// The groups that may send to an address on the Internet, with their endpoints and how those name them.
const OUTSIDE_GROUPS: [(&str, &str, &str); 2] = [
    (
        "google_compute_global_network_endpoint_group",
        "google_compute_global_network_endpoint",
        "global_network_endpoint_group",
    ),
    (
        "google_compute_region_network_endpoint_group",
        "google_compute_region_network_endpoint",
        "region_network_endpoint_group",
    ),
];
const PROXIES: [&str; 4] = [
    "google_compute_target_http_proxy",
    "google_compute_target_https_proxy",
    "google_compute_region_target_http_proxy",
    "google_compute_region_target_https_proxy",
];
const URL_MAPS: [&str; 2] = ["google_compute_url_map", "google_compute_region_url_map"];

/// The machine families Google calls memory-optimized (`GceMemoryOptimizedInstance`).
const MEMORY_OPTIMIZED: [&str; 5] = ["m1-", "m2-", "m3-", "m4-", "x4-"];
/// The priority the system route to the default internet gateway has, and the one the provider
/// gives a route that does not set its own.
const DEFAULT_PRIORITY: i64 = 1000;

/// The services and the functions behind a backend service.
struct Serverless {
    members: Vec<Address>,
    /// The endpoint groups that name none, and may lead to several of them.
    unnamed: Vec<Address>,
    /// How many of the members have to work, by when the load balancer leaves one that fails.
    needed: usize,
}

/// What the rules share, read once from the state.
pub(super) struct Gcp<'a> {
    /// The networks whose best untagged route to `0.0.0.0/0` goes to the default internet
    /// gateway, by address.
    internet: HashMap<&'a Address, bool>,
    /// The notes of each network about its routes, written by the network's rule.
    network_notes: HashMap<&'a Address, Vec<String>>,
    /// The backend services, in the order of the state, with the instances of the unmanaged
    /// instance groups they send to.
    backends: Vec<(&'a Resource, Vec<&'a Resource>)>,
    /// The services and the functions that a backend service sends to by an endpoint group.
    serverless: HashMap<&'a Address, Serverless>,
    pub(super) peerings: Vec<Peering<'a>>,
}

/// What the analysis cannot write into a declaration: the notes about routes whose network is
/// not in the state, and those about the members of backend services, which the prototype
/// writes after all others.
pub(super) struct Notes {
    pub first: Vec<String>,
    pub last: Vec<String>,
}

/// A candidate for the route to every destination: its priority, whether it goes to the default
/// internet gateway, and the route resource (none for the system route).
struct Candidate<'a> {
    priority: i64,
    gateway: bool,
    route: Option<&'a Resource>,
}

impl<'a> Gcp<'a> {
    pub(super) fn analyze(ids: &Ids<'a>) -> (Gcp<'a>, Notes) {
        let mut notes = Notes {
            first: Vec::new(),
            last: Vec::new(),
        };
        let mut routes: HashMap<&'a Address, Vec<&'a Resource>> = HashMap::new();
        for route in ids.of_type(ROUTE) {
            match route.attrs.text("network") {
                Some(reference) => match ids.by_id(reference).filter(|n| n.tf_type == NETWORK) {
                    Some(net) => routes.entry(&net.address).or_default().push(route),
                    None => notes.first.push(format!(
                        "{}: network {reference} is not a network in the state; the route is not read",
                        route.address
                    )),
                },
                None => notes.first.push(format!(
                    "{}: no network; the route is not read",
                    route.address
                )),
            }
        }
        let mut internet = HashMap::new();
        let mut network_notes: HashMap<&'a Address, Vec<String>> = HashMap::new();
        for net in ids.of_type(NETWORK) {
            let said = network_notes.entry(&net.address).or_default();
            let mut candidates = Vec::new();
            // GCP makes the route to the default internet gateway when it makes the network,
            // unless told not to. The state has no resource for it; the attribute is the proof.
            if net.attrs.flag("delete_default_routes_on_create") != Some(true) {
                candidates.push(Candidate {
                    priority: DEFAULT_PRIORITY,
                    gateway: true,
                    route: None,
                });
            }
            for route in routes.get(&net.address).into_iter().flatten() {
                let destination = route.attrs.text("dest_range").unwrap_or("(no destination)");
                if destination != "0.0.0.0/0" {
                    said.push(format!(
                        "{}: route {destination} is not modeled",
                        route.address
                    ));
                    continue;
                }
                let mut tags = route.attrs.texts("tags");
                if !tags.is_empty() {
                    tags.sort_unstable();
                    said.push(format!(
                        "{}: route 0.0.0.0/0 applies only to instances tagged {}; not modeled",
                        route.address,
                        tags.join(", ")
                    ));
                    continue;
                }
                let gateway = route.attrs.text("next_hop_gateway").is_some_and(|g| {
                    g == "default-internet-gateway" || g.ends_with("/default-internet-gateway")
                });
                candidates.push(Candidate {
                    priority: route.attrs.int("priority").unwrap_or(DEFAULT_PRIORITY),
                    gateway,
                    route: Some(route),
                });
            }
            let best = candidates.iter().map(|c| c.priority).min();
            let at_best: Vec<&Candidate> = candidates
                .iter()
                .filter(|c| Some(c.priority) == best)
                .collect();
            let to_gateway = !at_best.is_empty() && at_best.iter().all(|c| c.gateway);
            if !at_best.is_empty() && !to_gateway {
                let mut others: Vec<&str> = at_best
                    .iter()
                    .filter(|c| !c.gateway)
                    .filter_map(|c| c.route.map(|r| r.address.as_str()))
                    .collect();
                others.sort_unstable();
                said.push(format!(
                    "{}: the best route to 0.0.0.0/0 is {}, which is not modeled; no default route is written",
                    net.address,
                    others.join(", ")
                ));
            }
            internet.insert(&net.address, to_gateway);
        }

        let callees = Callee::all(ids);
        let groups = groups::of_state(ids, &callees);
        let mut backends = Vec::new();
        let mut serverless = HashMap::new();
        for service in ids.of_types(&BACKEND_SERVICES) {
            let mut instances: Vec<&'a Resource> = Vec::new();
            let scales = scales_capacity(service);
            for backend in service.attrs.blocks("backend") {
                let Some(group) = backend.text("group") else {
                    continue;
                };
                // "A setting of 0 means the group is completely drained."
                if scales && backend.int("capacity_scaler") == Some(0) {
                    notes.last.push(format!(
                        "{}: backend {group} has capacity_scaler 0, so it is drained; its \
                         instances are not members",
                        service.address
                    ));
                    continue;
                }
                match ids.by_id(group).filter(|g| g.tf_type == INSTANCE_GROUP) {
                    Some(g) => {
                        for reference in g.attrs.texts("instances") {
                            match ids.by_id(reference).filter(|i| i.tf_type == INSTANCE) {
                                Some(i) if stopped(i).is_some() => notes.last.push(format!(
                                    "{}: instance {} of {} is {}, so it is not a member",
                                    service.address,
                                    i.address,
                                    g.address,
                                    stopped(i).unwrap_or_default()
                                )),
                                Some(i) if !instances.contains(&i) => instances.push(i),
                                Some(_) => {}
                                None => notes.last.push(format!(
                                    "{}: instance {reference} of {} is not in the state; it is not a member",
                                    service.address, g.address
                                )),
                            }
                        }
                    }
                    // A service or a function is behind it (pubsub/groups.rs).
                    None if groups.iter().any(|g| groups::is_group(ids, group, g.of)) => {}
                    // The rule of the backend service declares what is behind it.
                    None if outside_group(ids, group).is_some() => {}
                    None => {
                        let managed = ids.of_types(&MANAGED_GROUPS).into_iter().find(|m| {
                            m.attrs
                                .text("instance_group")
                                .is_some_and(|ig| path(ig) == path(group))
                        });
                        notes.last.push(match managed {
                            Some(m) => format!(
                                "{}: the instances of {} are not in the state; the role has no member",
                                service.address, m.address
                            ),
                            None => format!(
                                "{}: backend {group} is not an instance group in the state",
                                service.address
                            ),
                        });
                    }
                }
            }
            backends.push((service, instances));
            let (behind, alone) = groups::behind(ids, service, &groups);
            let mut members: Vec<Address> = Vec::new();
            for i in behind.iter().flat_map(|g| &g.members) {
                let address = &callees[*i].of.address;
                if !members.contains(address) {
                    members.push(address.clone());
                }
            }
            let unnamed = behind.iter().filter(|g| g.unnamed);
            let needed = failover::needed(ids, service, (&behind, alone), &callees, members.len());
            serverless.insert(
                &service.address,
                Serverless {
                    members,
                    unnamed: unnamed.map(|g| g.of.address.clone()).collect(),
                    needed,
                },
            );
        }
        (
            Gcp {
                internet,
                network_notes,
                backends,
                serverless,
                peerings: gcp_peering::analyze(ids),
            },
            notes,
        )
    }

    /// Whether the network sends `0.0.0.0/0` to the default internet gateway.
    pub(super) fn reaches_internet(&self, net: &Resource) -> bool {
        self.internet.get(&net.address).copied().unwrap_or(false)
    }

    fn members(&self, service: &Resource) -> &[&'a Resource] {
        self.backends
            .iter()
            .find(|(s, _)| s.address == service.address)
            .map_or(&[], |(_, m)| m.as_slice())
    }
}

/// The status of a Compute Engine instance that does not run: its `current_status`, else its
/// `desired_status`, when that is one a stopped or suspended instance has. "Stop operation: the
/// compute instance state changes to TERMINATED."
fn stopped(instance: &Resource) -> Option<&str> {
    instance
        .attrs
        .text("current_status")
        .or_else(|| instance.attrs.text("desired_status"))
        .filter(|s| ["STOPPING", "TERMINATED", "SUSPENDING", "SUSPENDED"].contains(s))
}

/// The group `reference` names, if it sends to an address on the Internet, with its endpoints in the state.
fn outside_group<'a>(ids: &Ids<'a>, reference: &str) -> Option<(&'a Resource, Vec<&'a Resource>)> {
    let group = ids.by_id(reference)?;
    let (_, endpoint, names) = OUTSIDE_GROUPS
        .iter()
        .find(|(t, _, _)| *t == group.tf_type)?;
    let kind = group.attrs.text("network_endpoint_type")?;
    if !kind.starts_with("INTERNET_") {
        return None;
    }
    let is_of = |e: &&Resource| {
        let named = e.attrs.text(names);
        let same = |key: &str| e.attrs.text(key) == group.attrs.text(key);
        named.is_some_and(|n| {
            ids.by_id(n).is_some_and(|g| g.address == group.address)
                || (Some(n) == group.attrs.text("name") && same("project") && same("region"))
        })
    };
    let endpoints = ids.of_type(endpoint).iter().copied().filter(is_of);
    Some((group, endpoints.collect()))
}

/// Declares what a backend service sends to on the Internet, one component for each group, as an origin outside the
/// state of a Cloudflare role. Gives the groups.
fn outside_members(r: &Resource, p: &mut Pass<'_>) -> Vec<Address> {
    let mut out = Vec::new();
    for backend in r.attrs.blocks("backend") {
        if scales_capacity(r) && backend.int("capacity_scaler") == Some(0) {
            continue;
        }
        let found = backend.text("group").and_then(|g| outside_group(p.ids, g));
        let Some((group, endpoints)) = found else {
            continue;
        };
        if out.contains(&group.address) {
            continue;
        }
        out.push(group.address.clone());
        if p.is_declared(&group.address) {
            p.add_fulfil(&group.address, Identity::Resource(r.address.clone()));
            continue;
        }
        let mut hosts = Vec::new();
        for e in endpoints {
            hosts.extend(e.attrs.text("fqdn").or_else(|| e.attrs.text("ip_address")));
            p.is_read(&e.address);
        }
        let mut fields = vec![
            Field::Type("origin"),
            Field::Scope("external"),
            Field::Attaches(vec![Target::Internet(Proof::Proven)]),
            Field::Fulfils(vec![Fulfil::of(&r.address)]),
        ];
        match hosts[..] {
            [host] => fields.push(Field::Address(host.to_string())),
            [] => p.note(format!(
                "{}: its endpoint is not in the state",
                group.address
            )),
            _ => p.note(format!(
                "{}: it sends to {}, read as one component",
                group.address,
                hosts.join(", ")
            )),
        }
        p.use_internet();
        p.is_read(&group.address);
        p.declare(group, Ty::Component, fields);
    }
    out
}

/// The router of a NAT. The NAT names it by name only, so it is found by the relative id the
/// NAT's project and region make with it.
fn router_of<'a>(nat: &Resource, ids: &Ids<'a>) -> Option<&'a Resource> {
    let (project, region, router) = (
        nat.attrs.text("project")?,
        nat.attrs.text("region")?,
        nat.attrs.text("router")?,
    );
    ids.by_id(&format!(
        "projects/{project}/regions/{region}/routers/{router}"
    ))
    .filter(|r| r.tf_type == ROUTER)
}

/// The resource of a type in `expect` that `reference` names, with no note: for a reference
/// whose note another rule writes.
fn quiet<'a>(ids: &Ids<'a>, reference: Option<&str>, expect: &[&str]) -> Option<&'a Resource> {
    ids.by_id(reference?)
        .filter(|r| expect.contains(&r.tf_type.as_str()))
}

/// The resource of a type in `expect` that `owner` names in `attr` of `attrs`: a note when the
/// state does not have it. `None` with no note when the attribute is not set.
fn resolve<'a>(
    p: &mut Pass<'a>,
    owner: &Resource,
    attrs: &Attrs,
    attr: &str,
    expect: &[&str],
) -> Option<&'a Resource> {
    let reference = attrs.text(attr)?;
    p.resolve_any(owner, attr, reference, expect)
}

pub(super) fn network(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let gcp = p.gcp;
    for note in gcp.network_notes.get(&r.address).into_iter().flatten() {
        p.note(note.clone());
    }
    let routes = gcp_peering::routes_of_network(p, r);
    let fields = match routes.is_empty() {
        true => Vec::new(),
        false => vec![Field::Routes(routes)],
    };
    p.declare(r, Ty::Preset(Preset::VpcNetwork), fields);
    Ok(())
}

pub(super) fn subnetwork(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let region = p.region(r)?;
    let mut fields = vec![Field::In(vec![region])];
    let net = resolve(p, r, &r.attrs, "network", &[NETWORK]);
    if let Some(net) = net {
        fields.push(Field::PartOf(net.address.clone()));
    } else if let Some(id) = r.attrs.text("network") {
        fields.push(gcp_peering::outside(p, id));
    }
    let mut routes = Vec::new();
    let nats = nats_serving(r, net, p);
    if let (Some(net), false) = (net, nats.is_empty()) {
        if p.gcp.reaches_internet(net) {
            routes.push(RouteEntry {
                key: RouteKey::Default,
                hops: nats
                    .iter()
                    .map(|n| Identity::Resource(n.address.clone()))
                    .collect(),
                drop: false,
                may_add: Vec::new(),
                unread: false,
            });
        } else {
            p.note(format!(
                "{}: {} serves it, but the network has no default route to the internet gateway",
                r.address,
                nats.iter()
                    .map(|n| n.address.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    routes.extend(gcp_peering::routes(p, r));
    if !routes.is_empty() {
        fields.push(Field::Routes(routes));
    }
    p.declare(r, Ty::Preset(Preset::Subnetwork), fields);
    Ok(())
}

/// Whether a backend service reads `capacity_scaler`. The provider says the field cannot be set
/// on an `INTERNAL` region backend service, the scheme it has when none is written, and its
/// state may hold 0 for a field never set, so a 0 there drains nothing (review of P31). Every
/// other scheme reads it, which errs toward draining.
fn scales_capacity(service: &Resource) -> bool {
    service.tf_type != "google_compute_region_backend_service"
        || !matches!(
            service.attrs.text("load_balancing_scheme"),
            None | Some("INTERNAL")
        )
}

/// A Cloud NAT of `type = "PRIVATE"`, which translates only to other VPC networks and
/// on-premises networks (audit C9).
fn is_private_nat(nat: &Resource) -> bool {
    nat.attrs.text("type") == Some("PRIVATE")
}

/// The Cloud NATs that serve a subnetwork's primary range: those of a router in its network and
/// region that serve every subnetwork, or list it with its primary range.
fn nats_serving<'a>(
    subnet: &Resource,
    net: Option<&Resource>,
    p: &mut Pass<'a>,
) -> Vec<&'a Resource> {
    let ids = p.ids;
    let Some(net) = net else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for nat in ids.of_type(NAT) {
        // A Private NAT is no way to the internet; its rule writes the note.
        if is_private_nat(nat) {
            continue;
        }
        let Some(router) = router_of(nat, ids) else {
            continue;
        };
        let same_network = quiet(ids, router.attrs.text("network"), &[NETWORK])
            .is_some_and(|n| n.address == net.address);
        if !same_network || router.attrs.text("region") != subnet.attrs.text("region") {
            continue;
        }
        match nat.attrs.text("source_subnetwork_ip_ranges_to_nat") {
            Some("ALL_SUBNETWORKS_ALL_IP_RANGES" | "ALL_SUBNETWORKS_ALL_PRIMARY_IP_RANGES") => {
                out.push(*nat);
            }
            Some("LIST_OF_SUBNETWORKS") => {
                for entry in nat.attrs.blocks("subnetwork") {
                    let listed = quiet(ids, entry.text("name"), &[SUBNETWORK])
                        .is_some_and(|s| s.address == subnet.address);
                    if !listed {
                        continue;
                    }
                    let ranges = entry.texts("source_ip_ranges_to_nat");
                    if ranges
                        .iter()
                        .any(|r| matches!(*r, "ALL_IP_RANGES" | "PRIMARY_IP_RANGE"))
                    {
                        if !out.contains(nat) {
                            out.push(*nat);
                        }
                    } else {
                        p.note(format!(
                            "{}: {} serves only secondary ranges, which are not modeled",
                            subnet.address, nat.address
                        ));
                    }
                }
            }
            // The NAT's rule notes a mode it does not read.
            _ => {}
        }
    }
    out
}

pub(super) fn router_nat(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let mut attaches = Vec::new();
    let region = match router_of(r, p.ids) {
        Some(router) => {
            if let Some(net) = resolve(p, router, &router.attrs, "network", &[NETWORK]) {
                attaches.push(Target::Resource(net.address.clone()));
            }
            p.region(router)?
        }
        None => {
            p.note(format!(
                "{}: its router {} is not in the state",
                r.address,
                r.attrs.text("router").unwrap_or("(none)")
            ));
            p.region(r)?
        }
    };
    match r.attrs.text("source_subnetwork_ip_ranges_to_nat") {
        Some("ALL_SUBNETWORKS_ALL_IP_RANGES" | "ALL_SUBNETWORKS_ALL_PRIMARY_IP_RANGES") => {}
        Some("LIST_OF_SUBNETWORKS") => {
            for entry in r.attrs.blocks("subnetwork") {
                resolve(p, r, entry, "name", &[SUBNETWORK]);
            }
        }
        other => p.note(format!(
            "{}: source_subnetwork_ip_ranges_to_nat {} is not read; it serves no subnetwork here",
            r.address,
            other.unwrap_or("(none)")
        )),
    }
    // Private NAT translates to other VPC networks and on-premises networks only; internet
    // traffic takes Public NAT (audit C9).
    if is_private_nat(r) {
        p.note(format!(
            "{}: a Private NAT does not reach the internet; it is not attached to Internet",
            r.address
        ));
    } else {
        attaches.push(Target::Internet(Proof::Proven));
        p.use_internet();
    }
    p.compare_internet(r);
    p.declare(
        r,
        Ty::Preset(Preset::CloudNat),
        vec![Field::In(vec![region]), Field::Attaches(attaches)],
    );
    Ok(())
}

/// A backend service is the role of the instances it sends to; an instance fulfils it
/// ([`instance`]). `GceMultiZone` is not used: it states an SLA and checks no configuration.
pub(super) fn backend_service(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let instances = p.gcp.members(r).iter().map(|i| i.address.clone());
    let mut members: Vec<Address> = instances.collect();
    members.extend(outside_members(r, p));
    let mut needs = 1;
    if let Some(serverless) = p.gcp.serverless.get(&r.address) {
        members.extend(serverless.members.iter().cloned());
        let list = |all: &[Address]| {
            let all: Vec<&str> = all.iter().map(|a| a.as_str()).collect();
            all.join(", ")
        };
        // Other members, which do not go together with a serverless group, are needed as well.
        let beside = members.len() - serverless.members.len();
        let why = if serverless.members.is_empty() || members.len() == 1 {
            None
        } else if !serverless.unnamed.is_empty() {
            needs = members.len() as u32;
            // A request goes to the one service that its URL names, and to no other when that one is down.
            Some(format!(
                "{} names no service, so the role needs each that may be behind it: {}; for one that is not, take the role off its `fulfils` and one off the `needs`, each in an `override`",
                list(&serverless.unnamed),
                list(&members)
            ))
        } else {
            needs = (serverless.needed + beside) as u32;
            (needs > 1).then(|| format!(
                "the state does not show that the load balancer leaves every region whose service fails (outlier detection with a `max_ejection_percent` that covers it, or a readiness probe and a minimum instance on every service), so the role needs {needs} of {}; where it does, write a lower `needs` in an `override`",
                list(&members)
            ))
        };
        if let Some(why) = why {
            p.note(format!("{}: {why}", r.address));
        }
    }
    let mut fields = vec![Field::Needs(needs)];
    // The same service of several regions. Said only where `check` would ask (`QuorumUnstated`).
    if serves_without_two(needs, members.len()) {
        fields.push(Field::Interchangeable);
    }
    fields.push(Field::Members(members));
    p.declare(r, Ty::Role, fields);
    Ok(())
}

/// A backend bucket is the role of its bucket, which a load balancer requires to serve what is in it.
pub(super) fn backend_bucket(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let name = r.attrs.text("bucket_name");
    let buckets = p.ids.of_type("google_storage_bucket").iter();
    let bucket = buckets
        .copied()
        .find(|b| name.is_some() && b.attrs.text("name") == name && p.is_declared(&b.address));
    let Some(bucket) = bucket else {
        p.note(format!(
            "{}: its bucket {} is not in the state, so nothing requires it",
            r.address,
            name.unwrap_or("(none)")
        ));
        p.not_modeled(r);
        return Ok(());
    };
    let members = vec![bucket.address.clone()];
    p.declare(r, Ty::Role, vec![Field::Needs(1), Field::Members(members)]);
    p.add_fulfil(&bucket.address, Identity::Resource(r.address.clone()));
    p.note(format!(
        "{}: whoever gets to a load balancer in front of it reads what it serves of {}; the permission checks do not \
         see that way, and a copy that Cloud CDN keeps is not counted",
        r.address, bucket.address
    ));
    Ok(())
}

pub(super) fn instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let zone = p.zone_named(r, require(r, "zone")?)?;
    let mut at = At::default();
    let mut external: Option<Proof> = None;
    for nic in r.attrs.blocks("network_interface") {
        let subnet = resolve(p, r, nic, "subnetwork", &[SUBNETWORK]);
        match subnet {
            Some(s) => at.on(&s.address, true),
            None if nic.text("subnetwork").is_none() => p.note(format!(
                "{}: a network interface names no subnetwork",
                r.address
            )),
            None => {}
        }
        if subnet.is_none() {
            at.add(compute_gcp::place_of(p.ids, p.gcp, nic, r));
        }
        if nic.blocks("access_config").is_empty() {
            continue;
        }
        let net = match nic.text("network") {
            Some(_) => resolve(p, r, nic, "network", &[NETWORK]),
            None => subnet.and_then(|s| quiet(p.ids, s.attrs.text("network"), &[NETWORK])),
        };
        match net {
            Some(net) if p.gcp.reaches_internet(net) => external = Some(Proof::Proven),
            Some(_) => p.note(format!(
                "{}: has an external IP, but its network has no default route to the internet gateway",
                r.address
            )),
            // Whether its routes carry the Internet is in another state.
            None => {
                external = external.or(Some(Proof::Assumed));
                p.note(format!(
                    "{}: has an external IP, and its network is not in the state, so it may be on the Internet: an \
                     attacker reaches it there, and no flow uses it",
                    r.address
                ));
            }
        }
    }
    for note in &at.notes {
        p.note(format!("{}: {note}", r.address));
    }
    let mut attaches = at.targets(r, p);
    if let Some(proof) = external {
        attaches.push(Target::Internet(proof));
        p.use_internet();
    }
    p.compare_internet(r);
    let fulfils: Vec<Fulfil> = p
        .gcp
        .backends
        .iter()
        .filter(|(_, members)| members.iter().any(|m| m.address == r.address))
        .map(|(service, _)| Fulfil::of(&service.address))
        .collect();
    // The provider writes the machine type by name; a URL ends in it.
    let machine = r
        .attrs
        .text("machine_type")
        .map(|m| m.rsplit('/').next().unwrap_or(m))
        .unwrap_or("");
    let preset = if MEMORY_OPTIMIZED.iter().any(|f| machine.starts_with(f)) {
        Preset::GceMemoryOptimizedInstance
    } else {
        Preset::GceInstance
    };
    let mut fields = vec![Field::In(vec![zone])];
    if !attaches.is_empty() {
        fields.push(Field::Attaches(attaches));
    }
    if !fulfils.is_empty() {
        fields.push(Field::Fulfils(fulfils));
    }
    p.declare(r, Ty::Preset(preset), fields);
    Ok(())
}

/// The backend services behind a forwarding rule: its `backend_service`, or the services the
/// URL map of its target proxy names.
fn services_behind<'a>(r: &Resource, p: &mut Pass<'a>) -> Vec<&'a Resource> {
    if r.attrs.text("backend_service").is_some() {
        return resolve(p, r, &r.attrs, "backend_service", &BACKEND_SERVICES)
            .into_iter()
            .collect();
    }
    let Some(target) = r.attrs.text("target") else {
        p.note(format!(
            "{}: no backend service and no target; no backend is read",
            r.address
        ));
        return Vec::new();
    };
    let proxy = match p.ids.by_id(target) {
        Some(found) if PROXIES.contains(&found.tf_type.as_str()) => found,
        Some(_) => {
            p.note(format!(
                "{}: its target is not a proxy in the state; no backend is read",
                r.address
            ));
            return Vec::new();
        }
        None => {
            p.note(format!(
                "{}: target {target} is not in the state; no backend is read",
                r.address
            ));
            return Vec::new();
        }
    };
    let url_map = quiet(p.ids, proxy.attrs.text("url_map"), &URL_MAPS);
    let Some(url_map) = url_map else {
        p.note(format!(
            "{}: the URL map of {} is not in the state",
            r.address, proxy.address
        ));
        return Vec::new();
    };
    // The services, in the order the map names them: its default, then each path matcher's
    // default and its path rules.
    let mut refs: Vec<(&Attrs, &str)> = vec![(&url_map.attrs, "default_service")];
    for matcher in url_map.attrs.blocks("path_matcher") {
        refs.push((matcher, "default_service"));
        for rule in matcher.blocks("path_rule") {
            refs.push((rule, "service"));
        }
    }
    let mut out: Vec<&'a Resource> = Vec::new();
    for (attrs, attr) in refs {
        // It has no machine, and its rule writes its notes.
        if quiet(p.ids, attrs.text(attr), &[BACKEND_BUCKET]).is_some() {
            continue;
        }
        if let Some(s) = resolve(p, url_map, attrs, attr, &BACKEND_SERVICES) {
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// A forwarding rule is a load balancer. An external one attaches to the Internet, an internal
/// one to its subnetwork; both attach to the subnetworks of the instances of the services
/// behind them. It does not `requires` their role, as in T1.
pub(super) fn forwarding_rule(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let global = r.tf_type == "google_compute_global_forwarding_rule";
    let mut at = At::default();
    if !compute_gcp::is_internal(r) {
        p.use_internet();
    } else {
        if r.attrs.text("subnetwork").is_none() {
            p.note(format!(
                "{}: an internal forwarding rule that names no subnetwork",
                r.address
            ));
        }
        match resolve(p, r, &r.attrs, "subnetwork", &[SUBNETWORK]) {
            Some(s) => at.on(&s.address, true),
            None if compute_gcp::is_addressed(r) => {
                at.add(compute_gcp::place_of(p.ids, p.gcp, &r.attrs, r));
            }
            None => {}
        }
    }
    for note in &at.notes {
        p.note(format!("{}: {note}", r.address));
    }
    for service in services_behind(r, p) {
        for instance in p.gcp.members(service) {
            for nic in instance.attrs.blocks("network_interface") {
                // Each instance has the notes on where it is.
                match quiet(p.ids, nic.text("subnetwork"), &[SUBNETWORK]) {
                    Some(s) => at.on(&s.address, true),
                    None => at.add(compute_gcp::place_of(p.ids, p.gcp, nic, instance)),
                }
            }
        }
    }
    let internet = (!compute_gcp::is_internal(r)).then_some(Target::Internet(Proof::Proven));
    let mut attaches: Vec<Target> = internet.into_iter().collect();
    attaches.extend(at.targets(r, p));
    p.compare_internet(r);
    let mut fields = Vec::new();
    let preset = if global {
        // A global forwarding rule is Premium Tier only.
        fields.push(Field::Scope("global"));
        Preset::CloudLoadBalancing
    } else {
        fields.push(Field::In(vec![p.region(r)?]));
        if r.attrs.text("network_tier") == Some("STANDARD") {
            Preset::CloudLoadBalancingStandardTier
        } else {
            Preset::CloudLoadBalancing
        }
    };
    if !attaches.is_empty() {
        fields.push(Field::Attaches(attaches));
    }
    p.declare(r, Ty::Preset(preset), fields);
    Ok(())
}

/// A Cloud SQL instance: a failover role with a primary and a standby member when it is
/// `REGIONAL`, a component in its zone otherwise. A read replica is not modeled.
pub(super) fn sql_instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    if let Some(master) = r.attrs.text("master_instance_name") {
        p.note(format!(
            "{}: a read replica of {master} is not modeled",
            r.address
        ));
        return Ok(());
    }
    let settings = r
        .attrs
        .blocks("settings")
        .into_iter()
        .next()
        .ok_or_else(|| BuildError::MissingAttr {
            address: r.address.clone(),
            attr: "settings",
        })?;
    let first = |name: &str| settings.blocks(name).into_iter().next();
    let availability = settings
        .text("effective_availability_type")
        .or_else(|| settings.text("availability_type"));
    let location = first("location_preference");
    let zone_of = |key: &str| location.and_then(|l| l.text(key));
    let mut attaches = Vec::new();
    if let Some(ip) = first("ip_configuration") {
        resolve(p, r, ip, "private_network", &[NETWORK]);
        attaches = compute_gcp::attaches_of_service(r, p);
        if ip.flag("ipv4_enabled") == Some(true) {
            attaches.push(Target::Internet(Proof::Proven));
            p.use_internet();
        }
    }
    p.compare_internet(r);
    if availability != Some("REGIONAL") {
        let mut fields = vec![Field::Type("rdbms")];
        match zone_of("zone") {
            Some(zone) => fields.push(Field::In(vec![p.zone_named(r, zone)?])),
            None => {
                let about = ("instance", "the state has no zone");
                fields.extend(datastores::unplaced(p, r, about, UnreadZone::default())?);
            }
        }
        if !attaches.is_empty() {
            fields.push(Field::Attaches(attaches));
        }
        p.declare(r, Ty::Component, fields);
        return Ok(());
    }
    let plus = settings.text("edition") == Some("ENTERPRISE_PLUS");
    let mut fields = vec![Field::Needs(1)];
    let preset = if plus {
        // The type does not give the mode.
        fields.push(Field::Mode("failover"));
        Preset::CloudSqlEnterprisePlusHa
    } else {
        Preset::CloudSqlEnterpriseHa
    };
    // Google documents a synchronous copy to the standby's zone and a failover of about sixty
    // seconds; the state holds neither.
    fields.push(Field::Switchover("60s"));
    fields.push(Field::Replication("sync"));
    // A failover swaps the two zones, and no attribute shows it.
    let asked_for: Vec<&str> = ["zone", "secondary_zone"]
        .into_iter()
        .filter_map(zone_of)
        .collect();
    // The name of a zone is that of its region and a letter.
    let region_of = |z: &&str| z.rsplit_once('-').map(|(region, _)| region.to_string());
    let region = r.attrs.text("region").map(str::to_string);
    let region = region.or_else(|| asked_for.first().and_then(region_of));
    // A part that no region is named for has no `in`.
    fields.extend(region.is_some().then_some(Field::Apart));
    let role = p.declare(r, Ty::Preset(preset), fields);
    p.note(format!(
        "{}: switchover 60s is Google's typical failover time, not an upper bound; \
         meetsRto reads it as one, so replace it with a bound you can stand behind",
        r.address
    ));
    let why = match asked_for.is_empty() {
        true => "the state names no zone",
        false => {
            "a failover swaps the zones of `location_preference`, and the state does not show it"
        }
    };
    let is_placed = region.is_some();
    let unread = UnreadZone {
        region,
        networks: asked_for
            .iter()
            .map(|z| (z.to_string(), BTreeSet::new()))
            .collect(),
        is_one_of_them: asked_for.len() == 2 && asked_for[0] != asked_for[1],
        is_apart: true,
        one_is_in: asked_for.first().map(|z| z.to_string()),
        ..UnreadZone::default()
    };
    let places = if is_placed {
        let (places, said) = datastores::open_place(p, r, unread)?;
        p.note(format!(
            "{}: {why}, so the primary and the standby are each in {said}, and a check that depends on which is `not \
             decided`; an override of the `in` of both settles it",
            r.address
        ));
        places
    } else {
        p.zone_unknown(r, "primary and the standby", why, unread)
    };
    for (suffix, primary) in [("Primary", true), ("Standby", false)] {
        let mut fields = vec![Field::Type("rdbms")];
        fields.extend(places.iter().cloned());
        if !attaches.is_empty() {
            fields.push(Field::Attaches(attaches.clone()));
        }
        fields.push(Field::Fulfils(vec![Fulfil {
            role: Identity::Resource(r.address.clone()),
            wrap: Wrap::primary_if(primary),
        }]));
        p.declare_part(&role, suffix, r, Ty::Component, fields);
    }
    Ok(())
}
