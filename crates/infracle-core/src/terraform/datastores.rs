//! The managed data stores (docs/terraform.md, T5): an Aurora cluster, an ElastiCache replication
//! group with cluster mode disabled, and a Memorystore for Redis instance. Each is one role named
//! from its resource, whatever its configuration, so a service that requires it resolves against
//! any state of it; the configuration decides its type, its `mode` and its members.

use super::build::{require, BuildError, Pass, Piece};
use super::skeleton::{Field, Fulfil, Identity, Place, Preset, Target, Ty};
use super::state::Resource;
use std::collections::BTreeSet;

const DB_SUBNET_GROUP: &str = "aws_db_subnet_group";
const CLUSTER_INSTANCE: &str = "aws_rds_cluster_instance";
const CACHE_SUBNET_GROUP: &str = "aws_elasticache_subnet_group";
const NETWORK: &str = "google_compute_network";

/// The subnet group of type `group_type` that `owner` names `name`: a group's name is unique
/// only in its region, so the group must be in the region of `owner` too (audit C7).
pub(super) fn subnet_group<'a>(
    p: &Pass<'a>,
    group_type: &str,
    owner: &Resource,
    name: Option<&str>,
) -> Option<&'a Resource> {
    let name = name?;
    let region = owner.attrs.text("region");
    p.ids
        .of_type(group_type)
        .iter()
        .copied()
        .find(|g| g.attrs.text("name") == Some(name) && g.attrs.text("region") == region)
}

/// The subnets of the subnet group of type `group_type` that `owner` names `name`, by the
/// attribute `subnet_ids`.
fn subnets_of<'a>(
    p: &mut Pass<'a>,
    group_type: &str,
    owner: &Resource,
    name: Option<&str>,
) -> Vec<&'a Resource> {
    let Some(group) = subnet_group(p, group_type, owner, name) else {
        return Vec::new();
    };
    group
        .attrs
        .texts("subnet_ids")
        .into_iter()
        .filter_map(|id| p.resolve_id(group, "subnet_ids", id, "aws_subnet"))
        .collect()
}

/// The subnets of `subnets` in `zone`: a member's interface is in the subnet of its own zone.
fn in_zone(subnets: &[&Resource], zone: &str) -> Vec<Target> {
    subnets
        .iter()
        .filter(|s| s.attrs.text("availability_zone") == Some(zone))
        .map(|s| Target::Resource(s.address.clone()))
        .collect()
}

fn membership(role: &Resource, primary: bool) -> Field {
    Field::Fulfils(vec![Fulfil {
        role: Identity::Resource(role.address.clone()),
        primary,
    }])
}

/// The note that a generated `switchover` is the vendor's typical failover time.
fn typical(p: &mut Pass<'_>, r: &Resource, time: &str, vendor: &str) {
    p.note(format!(
        "{}: switchover {time} is {vendor}'s typical failover time, not an upper bound; \
         meetsRto reads it as one, so replace it with a bound you can stand behind",
        r.address
    ));
}

/// The note that an asynchronous role has no `maxLag`.
fn no_max_lag(p: &mut Pass<'_>, r: &Resource) {
    p.note(format!(
        "{}: replication is async and the state bounds no lag, so no maxLag is written; \
         meetsRpo is not decided where a failover to a replica sets the loss",
        r.address
    ));
}

/// An Aurora cluster: a role whose members are its instances, each declared with its own
/// address. A failover role with two or more instances, `AuroraMultiAz` when they span two or
/// more zones; a plain role of its one instance otherwise.
/// Whether the instance `i` is one of the cluster `cluster`. An identifier is unique only within
/// a region (the clusters of a global database often share one), so where both carry a
/// `region` it must match too.
fn belongs(i: &Resource, cluster: &Resource) -> bool {
    let keys = [cluster.attrs.text("cluster_identifier"), cluster.id()];
    let same_region = match (i.attrs.text("region"), cluster.attrs.text("region")) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    same_region
        && i.attrs
            .text("cluster_identifier")
            .is_some_and(|c| keys.contains(&Some(c)))
}

/// An Aurora instance is declared as a member of its cluster. One whose cluster the state does
/// not hold is listed as not modeled, so it does not vanish from the output.
pub(super) fn cluster_instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let clusters = p.ids.of_type("aws_rds_cluster");
    if !clusters.iter().any(|c| belongs(r, c)) {
        p.note(format!(
            "{}: the state holds no aws_rds_cluster it belongs to, so it is not modeled",
            r.address
        ));
        p.not_modeled(r);
    }
    Ok(())
}

pub(super) fn aurora(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    p.choose_among(r, Preset::AURORA);
    // A real state names the cluster by `cluster_identifier`, which is also its id; a mocked
    // one only by its id.
    let instances: Vec<&Resource> = p
        .ids
        .of_type(CLUSTER_INSTANCE)
        .iter()
        .copied()
        .filter(|i| belongs(i, r))
        .collect();
    for attr in ["global_cluster_identifier", "replication_source_identifier"] {
        if let Some(other) = r.attrs.text(attr) {
            p.note(format!(
                "{}: {attr} {other}: the cross-region replica is not modeled; the cluster is \
                 declared as its own region's",
                r.address
            ));
        }
    }
    let subnets = subnets_of(p, DB_SUBNET_GROUP, r, r.attrs.text("db_subnet_group_name"));
    let mut zones = Vec::with_capacity(instances.len());
    for i in &instances {
        zones.push(require(i, "availability_zone")?);
    }
    // The writer, else the lowest promotion tier, else the first in the state.
    let primary = (0..instances.len()).min_by_key(|&n| {
        let i = instances[n];
        (
            i.attrs.flag("writer") != Some(true),
            i.attrs.int("promotion_tier").unwrap_or(i64::MAX),
            n,
        )
    });
    let members = instances.iter().map(|i| i.address.clone()).collect();
    let spread = zones.iter().collect::<BTreeSet<_>>().len() >= 2;
    let failover = instances.len() >= 2;
    let (ty, mut fields) = match (failover, spread) {
        (true, true) => (Ty::Preset(Preset::AuroraMultiAz), vec![Field::Needs(1)]),
        (true, false) => (Ty::Role, vec![Field::Needs(1), Field::Mode("failover")]),
        (false, _) => (Ty::Role, vec![Field::Needs(1)]),
    };
    if failover {
        // A promoted replica reads the cluster volume, which AWS replicates synchronously
        // across zones: no acknowledged write is lost.
        fields.push(Field::Switchover("60s"));
        fields.push(Field::Replication("sync"));
        typical(p, r, "60s", "AWS");
    } else if instances.len() == 1 {
        // `backsUp`, `corrupts` and a hand-written `maxLag` read `replication`; a store that
        // lost its replicas keeps one, so the same intent resolves against it.
        fields.push(Field::Replication("none"));
    } else {
        p.note(format!(
            "{}: the state has no instance of the cluster, so the role has no member",
            r.address
        ));
    }
    fields.push(Field::Members(members));
    p.declare(r, ty, fields);
    for (n, (i, zone)) in instances.iter().zip(&zones).enumerate() {
        let place: Place = p.zone(i, zone)?;
        let mut fields = Vec::new();
        let ty = if failover {
            fields.push(Field::Type("rdbms"));
            Ty::Component
        } else {
            Ty::Preset(Preset::AuroraSingleAz)
        };
        fields.push(Field::In(vec![place]));
        let own = in_zone(&subnets, zone);
        if !own.is_empty() {
            fields.push(Field::Attaches(own));
        }
        fields.push(membership(r, failover && Some(n) == primary));
        p.declare(i, ty, fields);
    }
    Ok(())
}

/// An ElastiCache replication group with cluster mode disabled: a failover role of its nodes
/// when it has two or more and automatic failover, `ElastiCacheMultiAz` with Multi-AZ; a plain
/// role of its primary node otherwise. No `switchover` is written: AWS documents none.
pub(super) fn elasticache(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    if let Some(shards @ 2..) = r.attrs.int("num_node_groups") {
        p.note(format!(
            "{}: cluster mode with {shards} shards is not modeled: one role that needs 1 node \
             would overstate a group that needs every shard",
            r.address
        ));
        p.not_modeled(r);
        return Ok(());
    }
    p.choose_among(r, Preset::ELASTICACHE);
    if let Some(global) = r.attrs.text("global_replication_group_id") {
        p.note(format!(
            "{}: global_replication_group_id {global}: the global datastore's other regions are \
             not modeled; the group is declared as its own region's",
            r.address
        ));
    }
    let nodes = r
        .attrs
        .int("num_cache_clusters")
        .ok_or_else(|| BuildError::MissingAttr {
            address: r.address.clone(),
            attr: "num_cache_clusters",
        })?
        .max(1) as usize;
    let automatic = r.attrs.flag("automatic_failover_enabled") == Some(true);
    let failover = nodes >= 2 && automatic;
    let azs = r.attrs.texts("preferred_cache_cluster_azs");
    let subnets = subnets_of(p, CACHE_SUBNET_GROUP, r, r.attrs.text("subnet_group_name"));
    let (ty, fields) = if failover {
        let ty = if r.attrs.flag("multi_az_enabled") == Some(true) {
            Ty::Preset(Preset::ElastiCacheMultiAz)
        } else {
            Ty::Role
        };
        (
            ty,
            vec![
                Field::Needs(1),
                Field::Mode("failover"),
                Field::Replication("async"),
            ],
        )
    } else {
        (Ty::Role, vec![Field::Needs(1), Field::Replication("none")])
    };
    let role = p.declare(r, ty, fields);
    if failover {
        p.note_pieces(vec![
            Piece::Text(format!(
                "{}: no switchover is written: AWS documents a failover of \"typically just a \
                 few seconds\", which is no figure; check stops with SwitchoverMissing until \
                 intent.infra writes a bound you trust, such as `override ",
                r.address
            )),
            Piece::Name(r.address.clone()),
            Piece::Text(" { switchover: 30s }`".to_string()),
        ]);
        no_max_lag(p, r);
    } else if nodes >= 2 {
        p.note(format!(
            "{}: automatic failover is off, so its {} replica(s) take no writes and are not \
             members",
            r.address,
            nodes - 1
        ));
    }
    let members = if failover { nodes } else { 1 };
    for n in 0..members {
        let mut fields = Vec::new();
        // `ElastiCacheSingleAz` is `in` a zone: a node whose zone is not known is a cache.
        let zone = azs.get(n);
        let ty = if nodes == 1 && zone.is_some() {
            Ty::Preset(Preset::ElastiCacheSingleAz)
        } else {
            fields.push(Field::Type("cache"));
            Ty::Component
        };
        match zone {
            Some(zone) => {
                fields.push(Field::In(vec![p.zone(r, zone)?]));
                let own = in_zone(&subnets, zone);
                if !own.is_empty() {
                    fields.push(Field::Attaches(own));
                }
            }
            None => {
                let why = format!(
                    "preferred_cache_cluster_azs names no zone for node {}",
                    n + 1
                );
                if let Some(region) = p.zone_unknown(r, "node", &why) {
                    fields.push(Field::In(vec![region]));
                }
            }
        }
        fields.push(membership(r, failover && n == 0));
        p.declare_part(&role, &format!("Node{}", n + 1), r, ty, fields);
    }
    Ok(())
}

/// A Memorystore for Redis instance: a failover role of its primary and its replica in the
/// Standard Tier, a plain role of its primary in the Basic Tier.
pub(super) fn memorystore(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    p.choose_among(r, Preset::MEMORYSTORE);
    let standard = r.attrs.text("tier") == Some("STANDARD_HA");
    let mut attaches = Vec::new();
    if let Some(id) = r.attrs.text("authorized_network") {
        if let Some(net) = p.resolve_id(r, "authorized_network", id, NETWORK) {
            attaches.push(Target::Resource(net.address.clone()));
        }
    }
    let role = if standard {
        let role = p.declare(
            r,
            Ty::Preset(Preset::MemorystoreRedisStandardHa),
            vec![
                Field::Needs(1),
                Field::Switchover("30s"),
                Field::Replication("async"),
            ],
        );
        p.note(format!(
            "{}: switchover 30s is Google's average unavailability during an automated repair, \
             not an upper bound; meetsRto reads it as one, so replace it with a bound you can \
             stand behind",
            r.address
        ));
        no_max_lag(p, r);
        if let Some(count @ 2..) = r.attrs.int("replica_count") {
            p.note(format!(
                "{}: {} read replicas beyond the first are not modeled: the state does not give \
                 their zones",
                r.address,
                count - 1
            ));
        }
        role
    } else {
        p.declare(
            r,
            Ty::Role,
            vec![Field::Needs(1), Field::Replication("none")],
        )
    };
    let parts: &[(&str, &str, bool)] = if standard {
        &[
            ("Primary", "location_id", true),
            ("Replica", "alternative_location_id", false),
        ]
    } else {
        &[("Primary", "location_id", false)]
    };
    for &(suffix, key, primary) in parts {
        let mut fields = vec![Field::Type("cache")];
        match r.attrs.text(key) {
            Some(zone) => fields.push(Field::In(vec![p.zone_named(r, zone)?])),
            None => {
                let why = format!("the state has no {key}");
                if let Some(region) = p.zone_unknown(r, &suffix.to_lowercase(), &why) {
                    fields.push(Field::In(vec![region]));
                }
            }
        }
        if !attaches.is_empty() {
            fields.push(Field::Attaches(attaches.clone()));
        }
        fields.push(membership(r, primary));
        p.declare_part(&role, suffix, r, Ty::Component, fields);
    }
    Ok(())
}
