//! The mappings, one entry per Terraform resource type (docs/terraform.md, 対応表). The table
//! is the one place that says what the generator does with a type. A type that is not in it is
//! not modeled. Adding a type is adding an entry and its rule.

use super::build::{require, BuildError, Pass};
use super::skeleton::{Field, Fulfil, Place, Preset, RouteEntry, RouteKey, Target, Ty};
use super::state::{Attrs, Resource};
use std::collections::BTreeSet;

/// What a mapping does with the resources of its type.
#[derive(Clone, Copy)]
pub(super) enum Disposition {
    /// Writes declarations: the rule runs once for each resource of the type.
    Declares(Rule),
    /// Read by the rule of another type and written into its declarations: a route table into
    /// the subnets that use it. No declaration of its own, and not listed as not modeled.
    Folded,
    /// Not a failure point of its own. No declaration, and not listed as not modeled.
    Ignored,
}

pub(super) type Rule = fn(&Resource, &mut Pass<'_>) -> Result<(), BuildError>;

pub(super) struct Mapping {
    pub tf_type: &'static str,
    pub disposition: Disposition,
}

const fn declares(tf_type: &'static str, rule: Rule) -> Mapping {
    Mapping {
        tf_type,
        disposition: Disposition::Declares(rule),
    }
}

const fn folded(tf_type: &'static str) -> Mapping {
    Mapping {
        tf_type,
        disposition: Disposition::Folded,
    }
}

const fn ignored(tf_type: &'static str) -> Mapping {
    Mapping {
        tf_type,
        disposition: Disposition::Ignored,
    }
}

/// The rules run in this order, so it is the order of the declarations in the file.
pub(super) const MAPPINGS: &[Mapping] = &[
    declares("aws_vpc", vpc),
    declares("aws_subnet", subnet),
    // The route tables, the routes and the associations are the `routes` of the subnets.
    folded("aws_route_table"),
    folded("aws_route"),
    folded("aws_route_table_association"),
    declares("aws_internet_gateway", internet_gateway),
    declares("aws_nat_gateway", nat_gateway),
    // The address of a NAT gateway does not fail apart from the gateway.
    ignored("aws_eip"),
    declares("aws_lb_target_group", target_group),
    // An attachment makes the instance fulfil the target group.
    folded("aws_lb_target_group_attachment"),
    declares("aws_instance", instance),
    declares("aws_lb", load_balancer),
    // A listener does not fail apart from its load balancer.
    ignored("aws_lb_listener"),
    declares("aws_db_instance", db_instance),
    // The subnet group gives a database the subnets it attaches to.
    folded("aws_db_subnet_group"),
];

pub(super) fn mapping_of(tf_type: &str) -> Option<&'static Mapping> {
    MAPPINGS.iter().find(|m| m.tf_type == tf_type)
}

/// Whether the type has a rule that declares: the resources `drift` expects a declaration for.
pub(super) fn declares_type(tf_type: &str) -> bool {
    mapping_of(tf_type).is_some_and(|m| matches!(m.disposition, Disposition::Declares(_)))
}

fn vpc(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let region = p.region(r)?;
    p.declare(r, Ty::Preset(Preset::Vpc), vec![Field::In(vec![region])]);
    Ok(())
}

fn subnet(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let zone = p.zone(r, require(r, "availability_zone")?)?;
    let mut fields = vec![Field::In(vec![zone])];
    if let Some(vpc) = p.resolve(r, "vpc_id", "aws_vpc") {
        fields.push(Field::PartOf(vpc.address.clone()));
    }
    if let Some(entry) = default_route(r, p) {
        fields.push(Field::Routes(vec![entry]));
    }
    p.declare(r, Ty::Preset(Preset::Subnet), fields);
    Ok(())
}

/// The route to `0.0.0.0/0` of the route table a subnet is associated with. The other routes
/// stay out, with a note each.
fn default_route(subnet: &Resource, p: &mut Pass<'_>) -> Option<RouteEntry> {
    let ids = p.ids;
    let table_id = subnet.id().and_then(|id| {
        ids.of_type("aws_route_table_association")
            .iter()
            .find(|a| a.attrs.text("subnet_id") == Some(id))
            .and_then(|a| a.attrs.text("route_table_id"))
    });
    let Some(table_id) = table_id else {
        p.note(format!(
            "{}: no route table association; the VPC main route table is not in the state, \
             so the subnet has no routes",
            subnet.address
        ));
        return None;
    };
    if ids
        .by_id(table_id)
        .is_none_or(|t| t.tf_type != "aws_route_table")
    {
        p.note(format!(
            "{}: route table {table_id} is not in the state",
            subnet.address
        ));
    }
    let table = ids.by_id(table_id).map(|t| t.attrs.blocks("route"));
    let separate = ids
        .of_type("aws_route")
        .iter()
        .filter(|r| r.attrs.text("route_table_id") == Some(table_id))
        .map(|r| &r.attrs);
    let routes: Vec<&Attrs> = table.into_iter().flatten().chain(separate).collect();

    let mut default = None;
    for route in routes {
        let (cidr, target) = route_of(route);
        let Some(raw) = target else {
            p.note(format!(
                "{}: route {cidr}: no target in the state",
                subnet.address
            ));
            continue;
        };
        let Some(target) = ids.by_id(raw) else {
            p.note(format!(
                "{}: route {cidr} -> {raw}: target not in the state",
                subnet.address
            ));
            continue;
        };
        let is_gateway = target.tf_type == "aws_internet_gateway";
        if !is_gateway && target.tf_type != "aws_nat_gateway" {
            p.note(format!(
                "{}: route {cidr} -> {}: {} is not modeled yet",
                subnet.address, target.address, target.tf_type
            ));
            continue;
        }
        if cidr != "0.0.0.0/0" {
            p.note(format!(
                "{}: route {cidr}: only 0.0.0.0/0 maps to a key",
                subnet.address
            ));
            continue;
        }
        if default.is_some() {
            p.note(format!(
                "{}: route {cidr} -> {}: the subnet already has a default route",
                subnet.address, target.address
            ));
            continue;
        }
        if is_gateway {
            p.public_subnet(&subnet.address, &target.address);
        }
        default = Some(RouteEntry {
            key: RouteKey::Default,
            hops: vec![target.address.clone()],
        });
    }
    default
}

/// The destination of a route, and the id it sends to, from a `route` block or an `aws_route`.
fn route_of(route: &Attrs) -> (&str, Option<&str>) {
    const DESTINATIONS: [&str; 4] = [
        "cidr_block",
        "destination_cidr_block",
        "ipv6_cidr_block",
        "destination_ipv6_cidr_block",
    ];
    const TARGETS: [&str; 5] = [
        "gateway_id",
        "nat_gateway_id",
        "transit_gateway_id",
        "vpc_peering_connection_id",
        "network_interface_id",
    ];
    let cidr = DESTINATIONS
        .iter()
        .find_map(|a| route.text(a))
        .unwrap_or("(no destination)");
    (cidr, TARGETS.iter().find_map(|a| route.text(a)))
}

fn internet_gateway(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let region = p.region(r)?;
    let mut attaches = Vec::new();
    if let Some(vpc) = p.resolve(r, "vpc_id", "aws_vpc") {
        attaches.push(Target::Resource(vpc.address.clone()));
    }
    attaches.push(Target::Internet);
    p.use_internet();
    p.declare(
        r,
        Ty::Preset(Preset::InternetGateway),
        vec![Field::In(vec![region]), Field::Attaches(attaches)],
    );
    Ok(())
}

fn nat_gateway(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let mut fields = Vec::new();
    if let Some(subnet) = p.resolve(r, "subnet_id", "aws_subnet") {
        let zone = p.zone(subnet, require(subnet, "availability_zone")?)?;
        fields.push(Field::In(vec![zone]));
        fields.push(Field::Attaches(vec![Target::Resource(
            subnet.address.clone(),
        )]));
    }
    p.declare(r, Ty::Preset(Preset::NatGateway), fields);
    Ok(())
}

/// The target group is the role of the instances the load balancer sends to; an instance
/// fulfils it ([`instance`]). No preset fits: `ElbMultiAz` is a role for the whole balancer.
fn target_group(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    p.declare(r, Ty::Role, vec![Field::Needs(1)]);
    Ok(())
}

fn instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let zone = p.zone(r, require(r, "availability_zone")?)?;
    let mut fields = vec![Field::In(vec![zone])];
    if let Some(subnet) = p.resolve(r, "subnet_id", "aws_subnet") {
        fields.push(Field::Attaches(vec![Target::Resource(
            subnet.address.clone(),
        )]));
    }
    let roles = target_groups_of(r, p);
    if !roles.is_empty() {
        fields.push(Field::Fulfils(roles));
    }
    p.declare(r, Ty::Preset(Preset::Ec2Instance), fields);
    Ok(())
}

/// The target groups an instance is registered in, in the order of the state.
fn target_groups_of(instance: &Resource, p: &Pass<'_>) -> Vec<Fulfil> {
    let Some(id) = instance.id() else {
        return Vec::new();
    };
    let attachments = p.ids.of_type("aws_lb_target_group_attachment");
    p.ids
        .of_type("aws_lb_target_group")
        .iter()
        .filter(|tg| {
            attachments.iter().any(|a| {
                a.attrs.text("target_id") == Some(id)
                    && a.attrs.text("target_group_arn").is_some()
                    && a.attrs.text("target_group_arn") == tg.arn()
            })
        })
        .map(|tg| Fulfil {
            role: tg.address.clone(),
            primary: false,
        })
        .collect()
}

/// A load balancer attaches to every subnet it has a node in. No preset fits: `ElbSingleAz` is
/// bound to one zone.
fn load_balancer(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let region = p.region(r)?;
    let attaches = r
        .attrs
        .texts("subnets")
        .into_iter()
        .filter_map(|id| p.resolve_id(r, "subnets", id, "aws_subnet"))
        .map(|s| Target::Resource(s.address.clone()))
        .collect();
    p.declare(
        r,
        Ty::Component,
        vec![
            Field::Type("lb"),
            Field::In(vec![region]),
            Field::Attaches(attaches),
        ],
    );
    Ok(())
}

fn db_instance(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let primary_zone = require(r, "availability_zone")?;
    let ids = p.ids;
    let group = r.attrs.text("db_subnet_group_name").and_then(|name| {
        ids.of_type("aws_db_subnet_group")
            .iter()
            .copied()
            .find(|g| g.attrs.text("name") == Some(name))
    });
    let subnets: Vec<&Resource> = group
        .map(|g| {
            g.attrs
                .texts("subnet_ids")
                .into_iter()
                .filter_map(|id| p.resolve_id(g, "subnet_ids", id, "aws_subnet"))
                .collect()
        })
        .unwrap_or_default();
    // The subnets of one zone: a database's interface is in the subnet of its own zone.
    let in_zone = |zone: &str| -> Vec<Target> {
        subnets
            .iter()
            .filter(|s| s.attrs.text("availability_zone") == Some(zone))
            .map(|s| Target::Resource(s.address.clone()))
            .collect()
    };
    let primary = p.zone(r, primary_zone)?;
    if r.attrs.flag("multi_az") != Some(true) {
        let mut fields = vec![Field::In(vec![primary])];
        let own = in_zone(primary_zone);
        if !own.is_empty() {
            fields.push(Field::Attaches(own));
        }
        p.declare(r, Ty::Preset(Preset::RdsSingleAz), fields);
        return Ok(());
    }
    let zones: BTreeSet<&str> = subnets
        .iter()
        .filter_map(|s| s.attrs.text("availability_zone"))
        .collect();
    let others: Vec<&str> = zones
        .iter()
        .copied()
        .filter(|z| *z != primary_zone)
        .collect();
    let standby_zone = match others.as_slice() {
        [only] => Some(*only),
        _ => {
            p.note(format!(
                "{}: the standby zone is not in the state; the subnet group spans {}",
                r.address,
                zones.iter().copied().collect::<Vec<_>>().join(", ")
            ));
            None
        }
    };
    p.note(format!(
        "{}: switchover 120s is AWS's typical failover time, not an upper bound; \
         meetsRto reads it as one, so replace it with a bound you can stand behind",
        r.address
    ));
    let role = r.address.clone();
    // The figures a failover role must state to check. The state holds neither: AWS documents
    // a failover of 60 to 120 seconds and a synchronous copy to the standby.
    let name = p.declare(
        r,
        Ty::Preset(Preset::RdsMultiAz),
        vec![
            Field::Needs(1),
            Field::Switchover("120s"),
            Field::Replication("sync"),
        ],
    );
    for (suffix, zone, primary_member) in [
        ("Primary", Some(primary_zone), true),
        ("Standby", standby_zone, false),
    ] {
        let mut fields = vec![Field::Type("rdbms")];
        if let Some(zone) = zone {
            let place: Place = p.zone(r, zone)?;
            fields.push(Field::In(vec![place]));
            let own = in_zone(zone);
            if !own.is_empty() {
                fields.push(Field::Attaches(own));
            }
        }
        fields.push(Field::Fulfils(vec![Fulfil {
            role: role.clone(),
            primary: primary_member,
        }]));
        p.declare_part(&name, suffix, r, Ty::Component, fields);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resource_type_has_one_mapping() {
        let mut seen = BTreeSet::new();
        for m in MAPPINGS {
            assert!(seen.insert(m.tf_type), "{} twice", m.tf_type);
        }
    }
}
