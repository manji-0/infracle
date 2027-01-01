//! The managed data stores (docs/terraform.md, T5): an Aurora cluster, an ElastiCache replication
//! group (with cluster mode, a shards role of its shards: docs/cluster-mode.md), and a Memorystore
//! for Redis instance. Each is one role named
//! from its resource, whatever its configuration, so a service that requires it resolves against
//! any state of it; the configuration decides its type, its `mode` and its members.

use super::build::{require, BuildError, Ids, Pass, Piece};
use super::registry::{may_be_beside, on_the_internet};
use super::skeleton::{
    DeclName, Field, Fulfil, Identity, Place, Preset, Proof, Target, Ty, UnreadZone, Wrap,
};
use super::state::{Address, Attr, Resource};
use std::collections::{BTreeMap, BTreeSet};

const DB_SUBNET_GROUP: &str = "aws_db_subnet_group";
const CLUSTER_INSTANCE: &str = "aws_rds_cluster_instance";
const CACHE_SUBNET_GROUP: &str = "aws_elasticache_subnet_group";
const CACHE_PARAMETER_GROUP: &str = "aws_elasticache_parameter_group";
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

/// The ids of the subnets that a database or a cluster may be in, or its subnet group where the state does not hold it.
pub(super) fn database_subnets<'a: 'r, 'r>(p: &Pass<'a>, owner: &'r Resource) -> Vec<&'r str> {
    let name = owner.attrs.text("db_subnet_group_name");
    match subnet_group(p, DB_SUBNET_GROUP, owner, name) {
        Some(group) => group.attrs.texts("subnet_ids"),
        None => vec![name.unwrap_or("its subnet group")],
    }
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

/// The networks that a part is on in each zone of `subnets`.
pub(super) fn by_zone(subnets: &[&Resource]) -> BTreeMap<String, BTreeSet<Address>> {
    let mut zones: BTreeMap<String, BTreeSet<Address>> = BTreeMap::new();
    for s in subnets {
        if let Some(zone) = s.attrs.text("availability_zone") {
            let there = zones.entry(zone.to_string()).or_default();
            there.insert(s.address.clone());
        }
    }
    zones
}

/// What the state says of the zone of a node of the cache `r` where it does not hold the zone: `subnets` are those of
/// its subnet group that are there.
fn node_zone(p: &Pass<'_>, r: &Resource, subnets: &[&Resource]) -> UnreadZone {
    let name = r.attrs.text("subnet_group_name");
    let group = subnet_group(p, CACHE_SUBNET_GROUP, r, name);
    let all = group.is_some_and(|g| g.attrs.texts("subnet_ids").len() == subnets.len());
    UnreadZone {
        networks: by_zone(subnets),
        is_one_of_them: all && !subnets.is_empty(),
        ..UnreadZone::default()
    }
}

/// The zones of the region of `r` that the state names somewhere.
pub(super) fn zones_of_region<'a>(r: &Resource, ids: &Ids<'a>) -> BTreeSet<&'a str> {
    fn zones_in<'a>(value: &'a Attr, region: &str, found: &mut BTreeSet<&'a str>) {
        match value {
            Attr::Text(text) => {
                // The URL of a resource has its zone as a segment.
                found.extend(text.split('/').filter(|name| {
                    let letter = name.strip_prefix(region);
                    let letter = letter.map(|l| l.strip_prefix('-').unwrap_or(l).as_bytes());
                    matches!(letter, Some([b'a'..=b'z']))
                }));
            }
            Attr::List(items) => items.iter().for_each(|i| zones_in(i, region, found)),
            Attr::Block(block) => block.iter().for_each(|(_, v)| zones_in(v, region, found)),
            Attr::Flag(_) | Attr::Int(_) => {}
        }
    }
    let mut found = BTreeSet::new();
    let Some(region) = r.attrs.text("region") else {
        return found;
    };
    for other in ids.resources() {
        // The name of a Local Zone has more than a letter after the region.
        let own = other.attrs.text("availability_zone");
        found.extend(own.filter(|zone| zone.starts_with(region)));
        for (_, value) in other.attrs.iter() {
            zones_in(value, region, &mut found);
        }
    }
    found
}

/// The zones that a node of the cache `r` may be in, as far as the state names them: those of its subnet group, and all
/// of the region where a part of the group is not there.
fn zones_for_nodes<'a>(
    p: &Pass<'a>,
    r: &Resource,
    subnets: &[&'a Resource],
    unread: &UnreadZone,
) -> BTreeSet<&'a str> {
    let own = subnets
        .iter()
        .filter_map(|s| s.attrs.text("availability_zone"));
    let elsewhere = match unread.is_one_of_them {
        true => BTreeSet::new(),
        false => zones_of_region(r, p.ids),
    };
    own.chain(elsewhere).collect()
}

/// Where a part of a store is read to be (docs/terraform.md, T5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Seat<'z> {
    /// The state names its zone.
    In(&'z str),
    /// In any zone but `but`, which holds every other part. `is_proven` says that this part cannot be there.
    AnyZone {
        but: Option<&'z str>,
        is_proven: bool,
    },
    /// The zone of no part is known, and they are not all in one: this is the part that the loss of one zone leaves.
    Survivor,
}

/// Where each part of a store is, of which the state names the zones `zones`, the primary first. `are_apart` says that
/// the vendor does not put all of them in one zone.
pub(super) fn seats<'z>(zones: &[Option<&'z str>], are_apart: bool) -> Vec<Seat<'z>> {
    let known: BTreeSet<&str> = zones.iter().copied().flatten().collect();
    let open = zones.iter().filter(|z| z.is_none()).count();
    // The last one is not the primary, unless it is the only one: the loss of the primary counts for the recovery.
    let last = zones.iter().rposition(Option::is_none);
    let keeps_apart = are_apart && zones.len() >= 2 && known.len() < 2;
    let seat = |(n, zone): (usize, &Option<&'z str>)| match zone {
        Some(zone) => Seat::In(zone),
        None if keeps_apart && Some(n) == last => match known.first() {
            Some(zone) => Seat::AnyZone {
                but: Some(zone),
                is_proven: open == 1,
            },
            None => Seat::Survivor,
        },
        None => Seat::AnyZone {
            but: None,
            is_proven: false,
        },
    };
    zones.iter().enumerate().map(seat).collect()
}

/// The `in`, and the `attaches` where `known` has networks by zone, of the part `what` of `r` whose zone the state does
/// not hold, for the reason `why`. `zones` are those it may be in. In each of them it stops with the loss of any.
pub(super) fn unplaced(
    p: &mut Pass<'_>,
    r: &Resource,
    (what, why): (&str, &str),
    seat: Seat<'_>,
    zones: &BTreeSet<&str>,
    known: UnreadZone,
) -> Result<Vec<Field>, BuildError> {
    let (but, is_proven) = match seat {
        Seat::AnyZone { but, is_proven } => (but, is_proven),
        Seat::In(_) | Seat::Survivor => (None, false),
    };
    let known = UnreadZone {
        apart_from: but.filter(|_| is_proven).map(str::to_string),
        ..known
    };
    let mut zones = zones.clone();
    zones.retain(|z| Some(*z) != but);
    if zones.is_empty() {
        return Ok(p.zone_unknown(r, what, why, known));
    }
    let names = zones.iter().copied().collect::<Vec<_>>().join(", ");
    let fields = match known.networks.is_empty() {
        true => "its `in`",
        false => "its `in` and its `attaches`",
    };
    if seat == Seat::Survivor {
        let region = r.attrs.text("region").unwrap_or_default();
        p.note(format!(
            "{}: {why}, so the {what} is in the region {region}: it is not in the zone of every other part, so the loss of \
             one zone leaves it, and the loss of two that stops it is not seen; an override of {fields} settles it",
            r.address
        ));
        let mut own = in_each_of(p, r, &zones, known)?;
        own[0] = Field::In(vec![p.region(r)?]);
        return Ok(own);
    }
    p.note(format!(
        "{}: {why}, so the {what} is read as in each of {names}, and the loss of any of them stops it; an override of \
         {fields} settles it",
        r.address
    ));
    in_each_of(p, r, &zones, known)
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
        wrap: Wrap::primary_if(primary),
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
        let mut own = in_zone(&subnets, zone);
        let named = database_subnets(p, r);
        if i.attrs.flag("publicly_accessible") == Some(true) && on_the_internet(i, &named, p) {
            if own.is_empty() && subnets.len() < named.len() {
                own.extend(may_be_beside(i, r, &subnets, p));
            }
            own.push(Target::Internet(Proof::Assumed));
        }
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
        return cluster_mode(r, p, shards as usize);
    }
    p.choose_among(r, Preset::ELASTICACHE);
    global_note(r, p);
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
    let zones = node_zones(r, nodes);
    let subnets = subnets_of(p, CACHE_SUBNET_GROUP, r, r.attrs.text("subnet_group_name"));
    let unread = node_zone(p, r, &subnets);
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
    let may_be_in = zones_for_nodes(p, r, &subnets, &unread);
    let members = if failover { nodes } else { 1 };
    let known: BTreeSet<&str> = zones.iter().copied().flatten().collect();
    let is_open = zones.contains(&None);
    if members < nodes && (known.len() > 1 || (known.len() == 1 && is_open)) {
        let mut fields = vec![Field::Type("cache")];
        let zones = match is_open {
            true => known.union(&may_be_in).copied().collect(),
            false => known,
        };
        fields.extend(primary_in_one_of(p, r, &zones, is_open, unread)?);
        fields.push(membership(r, false));
        p.declare_part(&role, "Node1", r, Ty::Component, fields);
        return Ok(());
    }
    let multi_az = r.attrs.flag("multi_az_enabled") == Some(true);
    for (n, seat) in seats(&zones[..members], multi_az).into_iter().enumerate() {
        let mut fields = Vec::new();
        // `ElastiCacheSingleAz` is `in` a zone: a node whose zone is not known is a cache.
        let ty = if nodes == 1 && matches!(seat, Seat::In(_)) {
            Ty::Preset(Preset::ElastiCacheSingleAz)
        } else {
            fields.push(Field::Type("cache"));
            Ty::Component
        };
        match seat {
            Seat::In(zone) => {
                fields.push(Field::In(vec![p.zone(r, zone)?]));
                let own = in_zone(&subnets, zone);
                if !own.is_empty() {
                    fields.push(Field::Attaches(own));
                }
            }
            open => {
                let why = format!("the state names no zone for node {}", n + 1);
                let about = ("node", why.as_str());
                fields.extend(unplaced(p, r, about, open, &may_be_in, unread.clone())?);
            }
        }
        fields.push(membership(r, failover && n == 0));
        p.declare_part(&role, &format!("Node{}", n + 1), r, ty, fields);
    }
    Ok(())
}

/// The zones of the `count` nodes of a group without shards, the primary first. The provider reads
/// `node_group_configuration` back from every group, and so where its nodes are. `preferred_cache_cluster_azs` is what the
/// configuration asked for at the creation, and stays as it was written: it counts for a node that the block leaves out.
fn node_zones(r: &Resource, count: usize) -> Vec<Option<&str>> {
    let read_back = match r.attrs.blocks("node_group_configuration").len() {
        1 => shards_of(r, 1).into_iter().flat_map(|s| s.zones).collect(),
        _ => Vec::new(),
    };
    let asked_for = r.attrs.texts("preferred_cache_cluster_azs");
    (0..count)
        .map(|n| {
            let own = read_back.get(n).copied().flatten();
            own.or(asked_for.get(n).copied())
        })
        .collect()
}

/// Where the primary of a group without automatic failover is, whose nodes are in the zones `known`, or, where `is_open`,
/// may be in them: the state does not say which node it is (docs/terraform.md, T5). It is in each of the zones, so that the
/// loss of any stops it, as the loss of the real one does. It may be on the subnets of each, and no flow counts on one.
fn primary_in_one_of(
    p: &mut Pass<'_>,
    r: &Resource,
    known: &BTreeSet<&str>,
    is_open: bool,
    unread: UnreadZone,
) -> Result<Vec<Field>, BuildError> {
    let names = known.iter().copied().collect::<Vec<_>>().join(", ");
    let rest = match is_open {
        true => ", or for where those without a zone may be",
        false => "",
    };
    p.note(format!(
        "{}: the state names {names} for its nodes{rest}, and does not say which node is the primary: the loss of any of \
         these zones stops the group; an override of the `in` and the `attaches` of the node settles it",
        r.address
    ));
    let mut networks = unread.networks;
    if !is_open {
        networks.retain(|z, _| known.contains(z.as_str()));
    }
    for zone in known {
        networks.entry(zone.to_string()).or_default();
    }
    let unread = UnreadZone {
        networks,
        is_one_of_them: !is_open || unread.is_one_of_them,
        is_one_of_those_written: true,
        ..UnreadZone::default()
    };
    in_each_of(p, r, known, unread)
}

/// The `in` and the `attaches` of a part of `r` that is in one of `zones`, or in another that `unread` leaves open: it is
/// in each of `zones`, and may be on the subnets of each zone it may be in. The loss of any of them reaches it, as the
/// loss of the real one does, and no flow counts on a subnet.
pub(super) fn in_each_of(
    p: &mut Pass<'_>,
    r: &Resource,
    zones: &BTreeSet<&str>,
    unread: UnreadZone,
) -> Result<Vec<Field>, BuildError> {
    let places: Result<Vec<Place>, BuildError> = zones.iter().map(|z| p.zone(r, z)).collect();
    let there = unread.networks.iter();
    let there = there.filter(|(zone, _)| unread.apart_from.as_ref() != Some(*zone));
    let attaches: Vec<Target> = there
        .flat_map(|(_, on)| on.iter().cloned().map(Target::MayBeOn))
        .collect();
    let unread = UnreadZone {
        region: r.attrs.text("region").map(str::to_string),
        ..unread
    };
    let mut fields = vec![Field::In(places?), Field::ZoneUnread(unread)];
    if !attaches.is_empty() {
        fields.push(Field::Attaches(attaches));
    }
    Ok(fields)
}

/// The note that a group of a global datastore is declared as its own region's.
fn global_note(r: &Resource, p: &mut Pass<'_>) {
    if let Some(global) = r.attrs.text("global_replication_group_id") {
        p.note(format!(
            "{}: global_replication_group_id {global}: the global datastore's other regions are \
             not modeled; the group is declared as its own region's",
            r.address
        ));
    }
}

/// How a cluster-mode group reads a shard with no primary (docs/cluster-mode.md, Decision 3).
enum Coverage {
    /// The other shards keep serving their slots: `cluster-require-full-coverage` is `no`.
    Partial,
    /// Every node stops while a slot is uncovered: the parameter is `yes`.
    Full,
    /// A custom parameter group the state does not have.
    Unknown(String),
}

fn coverage(p: &Pass<'_>, r: &Resource) -> Coverage {
    let Some(name) = r.attrs.text("parameter_group_name") else {
        return Coverage::Partial;
    };
    // The default groups leave the parameter at its default, `no`.
    if name.starts_with("default.") {
        return Coverage::Partial;
    }
    let region = r.attrs.text("region");
    let group = p
        .ids
        .of_type(CACHE_PARAMETER_GROUP)
        .iter()
        .copied()
        .find(|g| g.attrs.text("name") == Some(name) && g.attrs.text("region") == region);
    let Some(group) = group else {
        return Coverage::Unknown(name.to_string());
    };
    let full = group.attrs.blocks("parameter").iter().any(|b| {
        b.text("name") == Some("cluster-require-full-coverage") && b.text("value") == Some("yes")
    });
    if full {
        Coverage::Full
    } else {
        Coverage::Partial
    }
}

/// The number of hash slots a `slots` range names, as `0-5460` or `0-100,200-300`.
fn slot_count(slots: &str) -> Option<u32> {
    let mut total = 0;
    for range in slots.split(',') {
        let (a, b) = match range.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?),
            None => {
                let a = range.trim().parse::<u32>().ok()?;
                (a, a)
            }
        };
        total += b.checked_sub(a)? + 1;
    }
    Some(total)
}

/// One shard of a cluster-mode group: its id, its slots, and the zones of its nodes, the
/// primary first (`None` where the state names none).
struct Shard<'a> {
    id: String,
    slots: Option<&'a str>,
    zones: Vec<Option<&'a str>>,
}

/// The shards of a cluster-mode group, by `node_group_id`. The provider reads
/// `node_group_configuration` back from every group from 6.20.0; before it, the shards are
/// numbered and their nodes have no zone.
fn shards_of<'a>(r: &'a Resource, count: usize) -> Vec<Shard<'a>> {
    let blocks = r.attrs.blocks("node_group_configuration");
    let zone = |z: Option<&'a str>| z.filter(|z| !z.is_empty());
    if blocks.len() == count {
        let mut shards: Vec<Shard> = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let replicas = b.texts("replica_availability_zones");
                let count = b
                    .int("replica_count")
                    .map_or(replicas.len(), |n| n.max(0) as usize);
                let mut zones = vec![zone(b.text("primary_availability_zone"))];
                zones.extend((0..count).map(|n| zone(replicas.get(n).copied())));
                Shard {
                    id: b
                        .text("node_group_id")
                        .map_or(format!("{:04}", i + 1), str::to_string),
                    slots: b.text("slots"),
                    zones,
                }
            })
            .collect();
        shards.sort_by(|a, b| a.id.cmp(&b.id));
        return shards;
    }
    let replicas = r.attrs.int("replicas_per_node_group").unwrap_or(0).max(0) as usize;
    (0..count)
        .map(|i| Shard {
            id: format!("{:04}", i + 1),
            slots: None,
            zones: vec![None; replicas + 1],
        })
        .collect()
}

/// An ElastiCache replication group with cluster mode: a shards role with `quorum:
/// "majority"` whose members are its shards, each a failover role of its nodes, or a plain role
/// of its one node (docs/cluster-mode.md).
fn cluster_mode(r: &Resource, p: &mut Pass<'_>, count: usize) -> Result<(), BuildError> {
    match coverage(p, r) {
        Coverage::Full => {
            p.note(format!(
                "{}: cluster mode with cluster-require-full-coverage yes is not modeled: every \
                 node stops while one shard has no primary, so the group needs every shard",
                r.address
            ));
            p.not_modeled(r);
            return Ok(());
        }
        Coverage::Unknown(name) => p.note(format!(
            "{}: parameter group {name} is not in the state, so it is read as leaving \
             cluster-require-full-coverage at no; with yes the group needs every shard",
            r.address
        )),
        Coverage::Partial => {}
    }
    p.choose_among(r, Preset::ELASTICACHE);
    global_note(r, p);
    let shards = shards_of(r, count);
    let role = p.declare(
        r,
        Ty::Role,
        vec![Field::Mode("shards"), Field::Quorum("majority")],
    );
    let slots: Vec<Option<u32>> = shards
        .iter()
        .map(|s| s.slots.and_then(slot_count))
        .collect();
    // AWS spreads 16,384 slots as evenly as they go: three shards hold 5,462, 5,461 and 5,461.
    // An uneven split weighs each shard by its slots (docs/shares.md, P40).
    let counts: Vec<u32> = slots.iter().flatten().copied().collect();
    let uneven = counts.len() == slots.len()
        && counts
            .iter()
            .max()
            .zip(counts.iter().min())
            .is_some_and(|(hi, lo)| hi - lo > 1);
    if uneven {
        p.note(format!(
            "{}: each shard's share is its count of slots; a share of the slots is a share of \
             the requests only when keys and traffic are spread evenly",
            r.address
        ));
    }
    let subnets = subnets_of(p, CACHE_SUBNET_GROUP, r, r.attrs.text("subnet_group_name"));
    let unread = node_zone(p, r, &subnets);
    let may_be_in = zones_for_nodes(p, r, &subnets, &unread);
    let multi_az = r.attrs.flag("multi_az_enabled") == Some(true);
    let mut failover: Vec<DeclName> = Vec::new();
    for (shard, count) in shards.iter().zip(&slots) {
        let pair = shard.zones.len() >= 2;
        let mut fields = if pair {
            vec![
                Field::Needs(1),
                Field::Mode("failover"),
                Field::Replication("async"),
            ]
        } else {
            vec![Field::Needs(1), Field::Replication("none")]
        };
        fields.push(Field::Fulfils(vec![Fulfil {
            role: Identity::Resource(r.address.clone()),
            wrap: match count {
                Some(n) if uneven => Wrap::Share(*n),
                _ => Wrap::Plain,
            },
        }]));
        fields.extend(count.map(Field::Slots));
        let name = p.declare_shard(&role, &shard.id, r, fields);
        for (n, seat) in seats(&shard.zones, multi_az).into_iter().enumerate() {
            let mut fields = vec![Field::Type("cache")];
            match seat {
                Seat::In(zone) => {
                    fields.push(Field::In(vec![p.zone(r, zone)?]));
                    let own = in_zone(&subnets, zone);
                    if !own.is_empty() {
                        fields.push(Field::Attaches(own));
                    }
                }
                open => {
                    let why = format!(
                        "node_group_configuration names no zone for node {} of shard {}",
                        n + 1,
                        shard.id
                    );
                    let about = ("node", why.as_str());
                    fields.extend(unplaced(p, r, about, open, &may_be_in, unread.clone())?);
                }
            }
            fields.push(Field::Fulfils(vec![Fulfil {
                role: Identity::Shard {
                    group: r.address.clone(),
                    shard: shard.id.clone(),
                },
                wrap: Wrap::primary_if(pair && n == 0),
            }]));
            let suffix = format!("Shard{}Node{}", shard.id, n + 1);
            p.declare_part(&role, &suffix, r, Ty::Component, fields);
        }
        if pair {
            failover.push(name);
        }
    }
    if !failover.is_empty() {
        let overrides: Vec<String> = failover
            .iter()
            .map(|n| format!("`override {} {{ switchover: 30s }}`", n.as_str()))
            .collect();
        p.note(format!(
            "{}: no switchover is written: AWS documents a failover of \"typically just a few \
             seconds\", which is no figure; check stops with SwitchoverMissing until intent.infra \
             writes a bound you trust on each shard, such as {}",
            r.address,
            overrides.join(", ")
        ));
        no_max_lag(p, r);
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
    // A failover moves the primary and changes neither `location_id` nor `alternative_location_id`, in which a node stays.
    let placed = ["location_id", "alternative_location_id"].map(|key| r.attrs.text(key));
    let (primary, replica) = match r.attrs.text("current_location_id") {
        Some(now) => {
            let other = placed.into_iter().flatten().find(|zone| *zone != now);
            (Some(now), other)
        }
        None => (placed[0], placed[1]),
    };
    let parts: &[(&str, bool)] = if standard {
        &[("Primary", true), ("Replica", false)]
    } else {
        &[("Primary", false)]
    };
    let may_be_in = zones_of_region(r, p.ids);
    for (&(suffix, primary), seat) in parts.iter().zip(seats(&[primary, replica], true)) {
        let mut fields = vec![Field::Type("cache")];
        match seat {
            Seat::In(zone) => fields.push(Field::In(vec![p.zone_named(r, zone)?])),
            open => {
                let part = suffix.to_lowercase();
                let why = format!("the state has no zone for the {part}");
                let about = (part.as_str(), why.as_str());
                let known = UnreadZone::default();
                fields.extend(unplaced(p, r, about, open, &may_be_in, known)?);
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
