//! AlloyDB for PostgreSQL (docs/terraform.md, AlloyDB): each instance is a role of its own, as each has an address of
//! its own. A primary fails over to its standby, and a read pool serves while one of its nodes does. The cluster gives
//! the network, the region and the key of all its instances.

use super::build::{BuildError, Ids, Pass};
use super::compute_gcp;
use super::datastores;
use super::gcp_names::{self, Same};
use super::pubsub::first;
use super::skeleton::{Field, Fulfil, Identity, Preset, Proof, Target, Ty, UnreadZone, Wrap};
use super::state::Resource;

pub(super) const INSTANCE: &str = "google_alloydb_instance";
const CLUSTER: &str = "google_alloydb_cluster";
const FORWARDING_RULE: &str = "google_compute_forwarding_rule";
const SUBNETWORK: &str = "google_compute_subnetwork";

/// The segment behind `key` in a name such as `projects/p/locations/l/clusters/c`.
fn segment<'a>(name: &'a str, key: &str) -> Option<&'a str> {
    name.split('/').skip_while(|s| *s != key).nth(1)
}

/// The region and the id of the cluster that a name gives.
fn parts(name: &str) -> Option<(&str, &str)> {
    Some((segment(name, "locations")?, segment(name, "clusters")?))
}

/// Whether two names are of one cluster. Either may have the number of the project.
pub(super) fn same_cluster<'a>(ids: &Ids<'a>, a: &'a str, b: &'a str) -> Same {
    match (parts(a), parts(b)) {
        (Some(x), Some(y)) if x != y => Same::No,
        (Some(_), Some(_)) => {
            let theirs: Vec<&str> = segment(b, "projects").into_iter().collect();
            gcp_names::same_project(ids, segment(a, "projects"), &theirs)
        }
        _ => Same::Maybe,
    }
}

/// The cluster whose name or id is, letter for letter, the one that an instance gives.
pub(super) fn cluster_named<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a Resource> {
    let name = r.attrs.text("cluster").filter(|_| r.tf_type == INSTANCE)?;
    let mut all = ids.of_type(CLUSTER).iter().copied();
    all.find(|c| [c.id(), c.attrs.text("name")].contains(&Some(name)))
}

/// The cluster that an instance names, where the state holds it. Either name may have the number of the project.
pub(super) fn cluster_of<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a Resource> {
    let name = r.attrs.text("cluster")?;
    if let Some(c) = cluster_named(ids, r) {
        return Some(c);
    }
    let own = parts(name)?;
    let mut all = ids.of_type(CLUSTER).iter().copied();
    all.find(|c| {
        let theirs = gcp_names::projects_written(c);
        let is_there = c.attrs.text("name").or(c.id()).and_then(parts) == Some(own);
        is_there && gcp_names::same_project(ids, segment(name, "projects"), &theirs) != Same::No
    })
}

/// The region of an instance, which only its cluster and the names have.
fn region_of<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a str> {
    let of_cluster = cluster_of(ids, r).and_then(|c| c.attrs.text("location"));
    let named = || [r.attrs.text("cluster"), r.id()];
    of_cluster.or_else(|| {
        named()
            .into_iter()
            .flatten()
            .find_map(|n| segment(n, "locations"))
    })
}

/// The networks in which an instance has an endpoint of Private Service Connect.
fn endpoints<'a>(ids: &Ids<'a>, r: &'a Resource) -> Vec<(&'a str, &'a Resource)> {
    let mut out = Vec::new();
    let Some(psc) = first(&r.attrs, "psc_instance_config") else {
        return out;
    };
    let made = psc.blocks("psc_auto_connections").into_iter();
    out.extend(made.filter_map(|c| Some((c.text("consumer_network")?, r))));
    let Some(service) = psc.text("service_attachment_link") else {
        return out;
    };
    // A link of Compute Engine, with or without its host.
    let bare = |link: &'a str| link.find("projects/").map_or(link, |at| &link[at..]);
    for rule in ids.of_type(FORWARDING_RULE).iter().copied() {
        if rule.attrs.text("target").map(bare) != Some(bare(service)) {
            continue;
        }
        let of_subnetwork = || {
            let subnet = ids.by_id(rule.attrs.text("subnetwork")?)?;
            let is_one = subnet.tf_type == SUBNETWORK;
            Some((subnet.attrs.text("network").filter(|_| is_one)?, subnet))
        };
        let own = rule.attrs.text("network").map(|n| (n, rule));
        out.extend(own.or_else(of_subnetwork));
    }
    out
}

/// The networks in which an instance has its private address, each with the resource that names it, or why the state does
/// not say. By private services access it is behind a peering of its own, and "Private Service Connect endpoints aren't
/// transitively reachable across VPC Network Peering" either.
pub(super) fn networks<'a>(
    ids: &Ids<'a>,
    r: &'a Resource,
) -> Result<Vec<(&'a str, &'a Resource)>, &'static str> {
    let cluster =
        cluster_of(ids, r).ok_or("the state does not hold its cluster, which has its network")?;
    let config = |block: &str| first(&cluster.attrs, block);
    if config("psc_config").and_then(|c| c.flag("psc_enabled")) == Some(true) {
        let found = endpoints(ids, r);
        return match found.is_empty() {
            true => Err("the state has no endpoint of Private Service Connect for it"),
            false => Ok(found),
        };
    }
    // Before 6.0 the provider had `network` on the cluster itself.
    let network = config("network_config").and_then(|c| c.text("network"));
    let network = network.or_else(|| cluster.attrs.text("network"));
    let network = network.ok_or("the state does not give the network of its cluster")?;
    Ok(vec![(network, cluster)])
}

/// An instance with one vCPU has no SLA, whatever its configuration.
fn has_one_cpu(r: &Resource) -> bool {
    let Some(machine) = first(&r.attrs, "machine_config") else {
        return false;
    };
    machine.int("cpu_count") == Some(1)
        || machine
            .text("machine_type")
            .is_some_and(|t| t.ends_with("-1"))
}

/// An instance and its nodes. The state has the zone of none but the one that was asked for a basic instance.
pub(super) fn instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    p.choose_among(r, Preset::ALLOYDB);
    let kind = r.attrs.text("instance_type");
    let is_pool = kind == Some("READ_POOL");
    let nodes = first(&r.attrs, "read_pool_config").and_then(|c| c.int("node_count"));
    // What the state does not say is read as no redundancy.
    let is_redundant = match is_pool {
        true => nodes.is_some_and(|n| n >= 2),
        false => r.attrs.text("availability_type") == Some("REGIONAL"),
    };
    let is_stopped = r.attrs.text("activation_policy") == Some("NEVER")
        || matches!(r.attrs.text("state"), Some("STOPPED" | "STOPPING"));
    let has_sla = is_redundant && !is_stopped && kind != Some("SECONDARY") && !has_one_cpu(r);

    let mut attaches = compute_gcp::attaches_of_service(r, p);
    let network = first(&r.attrs, "network_config");
    if network.and_then(|c| c.flag("enable_public_ip")) == Some(true) {
        attaches.push(Target::Internet(Proof::Proven));
        p.use_internet();
    }
    p.compare_internet(r);

    let mut fields = vec![Field::Needs(1)];
    let ty = match (has_sla, is_pool) {
        (true, true) => Ty::Preset(Preset::AlloyDbReadPool),
        (true, false) => Ty::Preset(Preset::AlloyDbHa),
        (false, _) => Ty::Role,
    };
    let is_failover = is_redundant && !is_pool && !is_stopped;
    if is_failover {
        fields.extend((!has_sla).then_some(Field::Mode("failover")));
        // The log is written to the whole region before a commit returns.
        fields.push(Field::Switchover("60s"));
        fields.push(Field::Replication("sync"));
    } else if !is_pool && !is_stopped {
        fields.push(Field::Replication("none"));
    }
    let region = region_of(p.ids, r).map(str::to_string);
    fields.extend((is_redundant && region.is_some() && !is_stopped).then_some(Field::Apart));
    let role = p.declare(r, ty, fields);

    if is_failover {
        p.note(format!(
            "{}: switchover 60s is Google's typical failover time, not an upper bound; \
             meetsRto reads it as one, so replace it with a bound you can stand behind",
            r.address
        ));
    }
    if kind == Some("SECONDARY") {
        p.note(format!(
            "{}: it is in a secondary cluster; the replication from the primary cluster is not modeled, and the \
             instance is declared as its own region's",
            r.address
        ));
    }
    if let Some(nodes @ 3..) = nodes.filter(|_| is_pool) {
        p.note(format!(
            "{}: its {nodes} nodes are written as two in different zones, which is what Google says of them: a loss \
             of two nodes, or of two zones, may be survived where the model does not say so",
            r.address
        ));
    }
    if is_stopped {
        p.note(format!(
            "{}: it is stopped, so none of its nodes fulfils it, and `check` says that it has no member",
            r.address
        ));
    }

    let (parts, what): (&[(&str, bool)], _) = match (is_pool, is_redundant) {
        (true, true) => (&[("Node1", false), ("Node2", false)], "nodes are each"),
        (true, false) => (&[("Node1", false)], "node is"),
        (false, true) => (
            &[("Primary", true), ("Standby", false)],
            "primary and the standby are each",
        ),
        (false, false) => (&[("Primary", false)], "primary is"),
    };
    let asked = r
        .attrs
        .text("gce_zone")
        .filter(|_| !is_pool && !is_redundant);
    let places = match asked {
        Some(zone) => vec![Field::In(vec![p.zone_named(r, zone)?])],
        None => {
            let is_placed = region.is_some();
            let unread = UnreadZone {
                region,
                is_apart: is_redundant,
                ..UnreadZone::default()
            };
            if is_placed {
                let (places, said) = datastores::open_place(p, r, unread)?;
                p.note(format!(
                    "{}: the state names no zone, so the {what} in {said}, and a check that depends on which is `not \
                     decided`; an override of `in` settles it",
                    r.address
                ));
                places
            } else {
                p.zone_unknown(r, "nodes", "the state names no zone", unread)
            }
        }
    };
    for &(suffix, primary) in parts {
        let mut fields = vec![Field::Type("rdbms")];
        fields.extend(places.iter().cloned());
        if !attaches.is_empty() {
            fields.push(Field::Attaches(attaches.clone()));
        }
        if !is_stopped {
            fields.push(Field::Fulfils(vec![Fulfil {
                role: Identity::Resource(r.address.clone()),
                wrap: Wrap::primary_if(primary),
            }]));
        }
        p.declare_part(&role, suffix, r, Ty::Component, fields);
    }
    Ok(())
}
