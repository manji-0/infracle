//! Hybrid connections and connections between VPCs (docs/terraform.md, T2): VPN gateways,
//! customer gateways, Site-to-Site VPN, Direct Connect, VPC peering and Transit Gateway.
//!
//! The rule is the one of the whole generator: a link or a route hop is written only when ids in
//! the state prove it. What the state cannot prove goes into a note. [`Hybrid::analyze`] reads
//! the state once for everything the rules share (which gateway a connection ends on, which
//! gateways share a far side, what a Transit Gateway's default route table proves). The rules
//! of the [registry](super::registry) and [`route`] read it, so `import` and `drift` get the
//! same answer.

use super::build::{require, BuildError, Ids, Pass, Piece};
use super::prefixes;
use super::registry::{route_of, routes_from, table_of};
use super::skeleton::{Field, Identity, Preset, RouteEntry, RouteKey, Target, Ty};
use super::state::{Address, Resource};
use super::tgw::{self, Form, V4};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A VPN gateway attached to a VPC of the state.
struct Gateway<'a> {
    resource: &'a Resource,
    vpc: &'a Resource,
}

/// How a connection reaches the far side.
enum Via<'a> {
    Vpn {
        customer: &'a Resource,
        /// The destinations the connection's static routes carry; `None` for BGP.
        static_cidrs: Option<Vec<&'a str>>,
    },
    DirectConnect,
}

/// A VPN or Direct Connect connection that ends on a gateway attached to a VPC.
pub(super) struct Conn<'a> {
    pub resource: &'a Resource,
    gateway: usize,
    via: Via<'a>,
}

impl Conn<'_> {
    /// Which destinations it carries is not in the state: BGP, or a dedicated line.
    fn is_dynamic(&self) -> bool {
        matches!(
            self.via,
            Via::DirectConnect
                | Via::Vpn {
                    static_cidrs: None,
                    ..
                }
        )
    }

    /// Whether a static route of it has every address of `cidr`.
    fn carries_statically(&self, cidr: &str) -> bool {
        let net = V4::parse(cidr);
        self.statics().iter().any(|c| {
            let covers = V4::parse(c).zip(net).is_some_and(|(c, net)| c.covers(net));
            *c == cidr || covers
        })
    }

    fn statics(&self) -> &[&str] {
        match &self.via {
            Via::Vpn {
                static_cidrs: Some(c),
                ..
            } => c,
            _ => &[],
        }
    }
}

/// What a Transit Gateway's route tables prove.
pub(super) struct Tgw<'a> {
    /// The subnets the attachments of each VPC use, in the order of the state.
    per_vpc: Vec<(&'a str, Vec<&'a Resource>)>,
    /// How it is written: one component its default route table proves, one that proves
    /// nothing, or the network form of its route tables (docs/tgw-route-tables.md).
    form: Form<'a>,
}

/// The two sides of a VPC peering.
pub(super) struct Sides<'a> {
    pub requester: &'a Resource,
    pub accepter: Peer<'a>,
}

pub(super) enum Peer<'a> {
    Vpc(&'a Resource),
    /// A VPC the state does not have, by its id.
    Outside(&'a str),
}

pub(super) struct Hybrid<'a> {
    gateways: Vec<Gateway<'a>>,
    /// The connections that are kept: VPN connections in the order of the state, then Direct
    /// Connect connections.
    conns: Vec<Conn<'a>>,
    /// The gateway each gateway reaches the far side through: the first of the gateways that
    /// share a customer gateway. `None` for a gateway with no connection.
    far: Vec<Option<usize>>,
    tgws: HashMap<&'a str, Tgw<'a>>,
}

fn text(name: &str) -> Vec<Piece> {
    vec![Piece::Text(name.to_string())]
}

impl<'a> Hybrid<'a> {
    /// Reads the state. The notes that say what is left out come with it, in the order the
    /// prototype writes them: connections, gateways, the far sides, peerings, Transit Gateways.
    pub(super) fn analyze(ids: &Ids<'a>) -> (Hybrid<'a>, Vec<Vec<Piece>>) {
        let mut notes: Vec<Vec<Piece>> = Vec::new();
        let say = |notes: &mut Vec<Vec<Piece>>, s: String| notes.push(text(&s));

        // The gateways that are attached to a VPC of the state: by `vpc_id`, or by an
        // attachment. Two VPCs for one gateway prove neither.
        let mut gateways = Vec::new();
        let mut unattached = Vec::new();
        for g in ids.of_type("aws_vpn_gateway") {
            let mut vpcs: BTreeSet<&str> = g.attrs.text("vpc_id").into_iter().collect();
            for a in ids.of_type("aws_vpn_gateway_attachment") {
                if a.attrs.text("vpn_gateway_id") == g.id() {
                    vpcs.extend(a.attrs.text("vpc_id"));
                }
            }
            let vpc = match vpcs.iter().collect::<Vec<_>>().as_slice() {
                [only] => ids.by_id(only).filter(|v| v.tf_type == "aws_vpc"),
                _ => None,
            };
            match vpc {
                Some(vpc) => gateways.push(Gateway { resource: g, vpc }),
                None => unattached.push(*g),
            }
        }
        let gateway_of = |id: Option<&str>| {
            id.and_then(|id| gateways.iter().position(|g| g.resource.id() == Some(id)))
        };

        let mut conns = Vec::new();
        for c in ids.of_type("aws_vpn_connection") {
            if c.attrs.text("transit_gateway_id").is_some() {
                say(
                    &mut notes,
                    format!(
                        "{}: ends on a Transit Gateway, not on a VPC; not modeled yet",
                        c.address
                    ),
                );
                continue;
            }
            let Some(gateway) = gateway_of(c.attrs.text("vpn_gateway_id")) else {
                say(
                    &mut notes,
                    format!(
                        "{}: its virtual private gateway is not attached to a VPC in the state",
                        c.address
                    ),
                );
                continue;
            };
            let customer = c
                .attrs
                .text("customer_gateway_id")
                .and_then(|id| ids.by_id(id))
                .filter(|r| r.tf_type == "aws_customer_gateway");
            let Some(customer) = customer else {
                say(
                    &mut notes,
                    format!(
                        "{}: its customer gateway is not in the state; no link is written",
                        c.address
                    ),
                );
                continue;
            };
            // Only what the connection itself lists is a static route: an
            // `aws_vpn_connection_route` the connection does not list proves nothing.
            let static_cidrs = (c.attrs.flag("static_routes_only") == Some(true)).then(|| {
                c.attrs
                    .blocks("routes")
                    .into_iter()
                    .filter_map(|r| r.text("destination_cidr_block"))
                    .collect()
            });
            conns.push(Conn {
                resource: c,
                gateway,
                via: Via::Vpn {
                    customer,
                    static_cidrs,
                },
            });
        }

        // Direct Connect: a connection reaches a gateway through its private virtual
        // interfaces, directly or by a Direct Connect gateway.
        let mut dx_gateways: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for a in ids.of_type("aws_dx_gateway_association") {
            if let (Some(dx), Some(vgw)) = (
                a.attrs.text("dx_gateway_id"),
                a.attrs.text("associated_gateway_id"),
            ) {
                if gateway_of(Some(vgw)).is_some() {
                    dx_gateways.entry(dx).or_default().insert(vgw);
                }
            }
        }
        let mut reached: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for vif in ids.of_type("aws_dx_private_virtual_interface") {
            let Some(connection) = vif.attrs.text("connection_id") else {
                continue;
            };
            let gws: BTreeSet<&str> = match vif.attrs.text("vpn_gateway_id") {
                Some(g) => [g].into(),
                None => vif
                    .attrs
                    .text("dx_gateway_id")
                    .and_then(|d| dx_gateways.get(d))
                    .cloned()
                    .unwrap_or_default(),
            };
            reached
                .entry(connection)
                .or_default()
                .extend(gws.into_iter().filter(|g| gateway_of(Some(g)).is_some()));
        }
        for vif in ids.of_type("aws_dx_transit_virtual_interface") {
            say(
                &mut notes,
                format!(
                    "{}: a transit virtual interface ends on a Transit Gateway; not modeled yet",
                    vif.address
                ),
            );
        }
        for d in ids.of_type("aws_dx_connection") {
            let gws = d.id().and_then(|id| reached.get(id));
            match gws.map(|g| g.iter().collect::<Vec<_>>()).as_deref() {
                Some([only]) => conns.push(Conn {
                    resource: d,
                    gateway: gateway_of(Some(only)).expect("reached gateways are attached"),
                    via: Via::DirectConnect,
                }),
                Some([_, _, ..]) => say(
                    &mut notes,
                    format!(
                    "{}: its virtual interfaces reach more than one gateway; no link is written",
                    d.address
                ),
                ),
                _ => say(
                    &mut notes,
                    format!(
                        "{}: no private virtual interface reaches a VPC; no link is written",
                        d.address
                    ),
                ),
            }
        }

        // The far side: gateways that share a customer gateway are one group. A customer
        // gateway is one device, so what is behind it is behind every gateway it serves. The
        // first gateway of the group, in the order of the state, stands for it.
        let mut group: Vec<usize> = (0..gateways.len()).collect();
        fn find(group: &[usize], mut g: usize) -> usize {
            while group[g] != g {
                g = group[g];
            }
            g
        }
        let mut first_gateway: HashMap<&Address, usize> = HashMap::new();
        for c in &conns {
            if let Via::Vpn { customer, .. } = &c.via {
                match first_gateway.get(&customer.address) {
                    Some(&first) => {
                        let (a, b) = (find(&group, first), find(&group, c.gateway));
                        if a != b {
                            group[a.max(b)] = a.min(b);
                        }
                    }
                    None => {
                        first_gateway.insert(&customer.address, c.gateway);
                    }
                }
            }
        }
        let with_conns: BTreeSet<usize> = conns.iter().map(|c| c.gateway).collect();
        let far: Vec<Option<usize>> = (0..gateways.len())
            .map(|g| with_conns.contains(&g).then(|| find(&group, g)))
            .collect();

        // Notes on gateways, in the order of the state.
        for g in ids.of_type("aws_vpn_gateway") {
            if unattached.iter().any(|u| std::ptr::eq(*u, *g)) {
                say(
                    &mut notes,
                    format!(
                        "{}: not attached to a VPC of the state; nothing is reached through it",
                        g.address
                    ),
                );
                continue;
            }
            let i = gateways
                .iter()
                .position(|x| std::ptr::eq(x.resource, *g))
                .expect("attached");
            match far[i] {
                None => say(
                    &mut notes,
                    format!(
                        "{}: no connection in the state; nothing is reached through it",
                        g.address
                    ),
                ),
                Some(root) if root != i => notes.push(vec![
                    Piece::Text(format!(
                        "{}: shares a customer gateway with {}; both reach the network ",
                        g.address, gateways[root].resource.address
                    )),
                    Piece::Name(gateways[root].resource.address.clone()),
                ]),
                Some(_) => {}
            }
        }
        for cg in ids.of_type("aws_customer_gateway") {
            let used = conns.iter().any(|c| match &c.via {
                Via::Vpn { customer, .. } => std::ptr::eq(*customer, *cg),
                Via::DirectConnect => false,
            });
            if !used {
                say(
                    &mut notes,
                    format!(
                        "{}: no VPN connection ends on a VPC through it; no network is written",
                        cg.address
                    ),
                );
            }
        }
        // Connections whose destinations the state does not give: in the order of their
        // gateways' first connection.
        let mut order: Vec<usize> = Vec::new();
        for c in &conns {
            if !order.contains(&c.gateway) {
                order.push(c.gateway);
            }
        }
        for g in order {
            let of_gateway: Vec<&Conn> = conns.iter().filter(|c| c.gateway == g).collect();
            if of_gateway.len() > 1 {
                for c in of_gateway.iter().filter(|c| c.is_dynamic()) {
                    say(
                        &mut notes,
                        format!(
                            "{}: BGP; which destinations it carries is not in the state, so no \
                         route names it",
                            c.resource.address
                        ),
                    );
                }
            }
        }

        for pcx in ids.of_type("aws_vpc_peering_connection") {
            if sides(ids, pcx).is_none() {
                let what = if pcx.attrs.text("peer_vpc_id").is_some() {
                    "the requester VPC is not in the state"
                } else {
                    "the accepter VPC is not named"
                };
                say(&mut notes, format!("{}: {what}", pcx.address));
            }
        }

        let mut tgws = HashMap::new();
        for t in ids.of_type("aws_ec2_transit_gateway") {
            let Some(id) = t.id() else { continue };
            let attachments: Vec<&Resource> = ids
                .of_type("aws_ec2_transit_gateway_vpc_attachment")
                .iter()
                .copied()
                .filter(|a| a.attrs.text("transit_gateway_id") == Some(id))
                .collect();
            let mut per_vpc: Vec<(&str, Vec<&Resource>)> = Vec::new();
            for a in &attachments {
                let Some(vpc) = a.attrs.text("vpc_id") else {
                    continue;
                };
                let subnets = a
                    .attrs
                    .texts("subnet_ids")
                    .into_iter()
                    .filter_map(|s| ids.by_id(s))
                    .filter(|s| s.tf_type == "aws_subnet");
                match per_vpc.iter_mut().find(|(v, _)| *v == vpc) {
                    Some((_, list)) => list.extend(subnets),
                    None => per_vpc.push((vpc, subnets.collect())),
                }
            }
            let mut tgw_notes = Vec::new();
            let form = tgw::analyze(ids, t, &attachments, &mut tgw_notes);
            if let Form::Blocked(why) = &form {
                say(
                    &mut notes,
                    format!(
                    "{}: {why}; which attachment reaches which is not proven, so no route names it",
                    t.address
                ),
                );
            }
            for n in tgw_notes {
                say(&mut notes, n);
            }
            tgws.insert(id, Tgw { per_vpc, form });
        }

        (
            Hybrid {
                gateways,
                conns,
                far,
                tgws,
            },
            notes,
        )
    }

    fn gateway_index(&self, r: &Resource) -> Option<usize> {
        self.gateways
            .iter()
            .position(|g| std::ptr::eq(g.resource, r))
    }

    fn conn(&self, r: &Resource) -> Option<&Conn<'a>> {
        self.conns.iter().find(|c| std::ptr::eq(c.resource, r))
    }

    /// The gateway that stands for the far side of connections that end on gateway `g`.
    fn far_of(&self, g: usize) -> Option<&Gateway<'a>> {
        self.far[g].map(|root| &self.gateways[root])
    }

    fn conns_of(&self, g: usize) -> Vec<&Conn<'a>> {
        self.conns.iter().filter(|c| c.gateway == g).collect()
    }

    fn tgw(&self, r: &Resource) -> Option<&Tgw<'a>> {
        self.tgws.get(r.id()?)
    }
}

/// The sides of a peering: the requester must be a VPC of the state. The accepter is a VPC of
/// the state, or an id outside it.
pub(super) fn sides<'a>(ids: &Ids<'a>, pcx: &'a Resource) -> Option<Sides<'a>> {
    let requester = ids
        .by_id(pcx.attrs.text("vpc_id")?)
        .filter(|v| v.tf_type == "aws_vpc")?;
    let peer = pcx.attrs.text("peer_vpc_id")?;
    let accepter = match ids.by_id(peer).filter(|v| v.tf_type == "aws_vpc") {
        Some(vpc) => Peer::Vpc(vpc),
        None => Peer::Outside(peer),
    };
    Some(Sides {
        requester,
        accepter,
    })
}

// ---- the rules of the registry --------------------------------------------------------------

/// The network behind a VPN gateway: one for the gateways that share a customer gateway, written
/// for the first of them. The destinations that routes name are part of it.
pub(super) fn vpn_gateway(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let hy = p.hybrid;
    let Some(i) = hy.gateway_index(r) else {
        return Ok(());
    };
    if hy
        .far_of(i)
        .is_none_or(|far| !std::ptr::eq(far.resource, r))
    {
        return Ok(());
    }
    p.declare(r, Ty::Network, Vec::new());
    for cidr in p.cidrs_behind(&r.address) {
        p.declare_anon(
            Identity::Cidr {
                far: r.address.clone(),
                cidr: cidr.clone(),
            },
            cidr_name(&cidr),
            cidr.clone(),
            vec![Field::PartOf(r.address.clone()), Field::Cidr(cidr)],
        );
    }
    Ok(())
}

/// The customer gateway is on the far side of the gateways its connections end on.
pub(super) fn customer_gateway(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let hy = p.hybrid;
    let far = hy.conns.iter().find_map(|c| match &c.via {
        Via::Vpn { customer, .. } if std::ptr::eq(*customer, r) => hy.far_of(c.gateway),
        _ => None,
    });
    if let Some(far) = far {
        p.declare(
            r,
            Ty::Network,
            vec![Field::PartOf(far.resource.address.clone())],
        );
    }
    Ok(())
}

pub(super) fn vpn_connection(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let hy = p.hybrid;
    let Some(c) = hy.conn(r) else {
        return Ok(());
    };
    let Via::Vpn { customer, .. } = &c.via else {
        return Ok(());
    };
    let region = p.region(r)?;
    p.declare(
        r,
        Ty::Preset(Preset::SiteToSiteVpn),
        vec![
            Field::In(vec![region]),
            Field::Between(vec![
                Target::Resource(hy.gateways[c.gateway].vpc.address.clone()),
                Target::Resource(customer.address.clone()),
            ]),
        ],
    );
    Ok(())
}

/// A dedicated line ends on the VPN gateway's far side: the router behind it is not in the
/// state.
pub(super) fn direct_connect(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let hy = p.hybrid;
    let Some(c) = hy.conn(r) else {
        return Ok(());
    };
    let far = hy
        .far_of(c.gateway)
        .expect("a gateway with a connection has a far side");
    let location = p.location(require(r, "location")?);
    p.declare(
        r,
        Ty::Preset(Preset::DirectConnect),
        vec![
            Field::In(vec![location]),
            Field::Between(vec![
                Target::Resource(hy.gateways[c.gateway].vpc.address.clone()),
                Target::Resource(far.resource.address.clone()),
            ]),
        ],
    );
    Ok(())
}

/// A peering is a link between two VPCs. The accepter outside the state is a network of its
/// own, named by its id: the peering reaches nothing but what is in it.
pub(super) fn peering(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let Some(sides) = sides(p.ids, r) else {
        return Ok(());
    };
    let region = p.region(sides.requester)?;
    let accepter = match sides.accepter {
        Peer::Vpc(vpc) => Target::Resource(vpc.address.clone()),
        Peer::Outside(id) => {
            if p.first_foreign(id) {
                p.declare_anon(
                    Identity::Foreign(id.to_string()),
                    format!("PeerVpc{}", camel_word(id)),
                    id.to_string(),
                    Vec::new(),
                );
            }
            Target::Foreign(id.to_string())
        }
    };
    p.declare(
        r,
        Ty::Link,
        vec![
            Field::Type("peering"),
            Field::In(vec![region]),
            Field::Between(vec![
                Target::Resource(sides.requester.address.clone()),
                accepter,
            ]),
        ],
    );
    Ok(())
}

/// A Transit Gateway attaches to the subnets of its attachments. Its type is the one with the
/// higher SLA when every attached VPC has its attachments in two zones or more.
pub(super) fn transit_gateway(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let hy = p.hybrid;
    let Some(t) = hy.tgw(r) else {
        return Ok(());
    };
    let region = p.region(r)?;
    let mut attaches: Vec<Target> = Vec::new();
    for subnet in t.per_vpc.iter().flat_map(|(_, s)| s) {
        let target = Target::Resource(subnet.address.clone());
        if !attaches.contains(&target) {
            attaches.push(target);
        }
    }
    let multi_az = !t.per_vpc.is_empty()
        && t.per_vpc.iter().all(|(_, subnets)| {
            subnets
                .iter()
                .filter_map(|s| s.attrs.text("availability_zone"))
                .collect::<BTreeSet<_>>()
                .len()
                >= 2
        });
    if let Form::Network(tables) = &t.form {
        tgw::declare(p, r, tables, region, multi_az);
        return Ok(());
    }
    let preset = if multi_az {
        Preset::TransitGatewayMultiAz
    } else {
        Preset::TransitGateway
    };
    p.declare(
        r,
        Ty::Preset(preset),
        vec![Field::In(vec![region]), Field::Attaches(attaches)],
    );
    Ok(())
}

// ---- routes ----------------------------------------------------------------------------------

/// The entry of a subnet's route table for a route to a VPN gateway, a peering or a Transit
/// Gateway. `None`, with a note when there is something to say, when the state does not say
/// which network the destination is.
///
/// The key is found first and the hops are proven after, so that a key whose hops cannot be
/// proven is still an entry with no hop: `drift` compares it.
///
/// A Transit Gateway in the network form reads the route by longest prefix among the table's
/// IPv4 routes `table`, so one route may give several entries (docs/tgw-route-tables.md).
pub(super) fn route(
    p: &mut Pass<'_>,
    subnet: &Resource,
    cidr: &str,
    target: &Resource,
    table: &[(&str, Option<&str>)],
) -> Vec<RouteEntry> {
    match target.tf_type.as_str() {
        "aws_vpn_gateway" => via_gateway(p, subnet, cidr, target, table),
        "aws_vpc_peering_connection" => via_peering(p, subnet, cidr, target).into_iter().collect(),
        _ => {
            let hy = p.hybrid;
            match hy.tgw(target).map(|t| &t.form) {
                Some(Form::Network(tables)) => {
                    tgw::subnet_routes(p, subnet, cidr, target, tables, table)
                }
                _ => via_transit_gateway(p, subnet, cidr, target, table),
            }
        }
    }
}

fn skipped(p: &mut Pass<'_>, subnet: &Resource, cidr: &str, target: &Resource, why: String) {
    p.note(format!(
        "{}: route {cidr} -> {}: {why}",
        subnet.address, target.address
    ));
}

/// What the state shows of the traffic that the routes of a subnet send to a Transit Gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Taken {
    /// It goes on by tables that the state shows: in the component form to each attached VPC.
    Component,
    /// By the tables of the network form.
    Network,
    /// The gateway does not take it: its attachment to the VPC has no subnet in that zone.
    Not,
    Unread,
}

/// What becomes of the traffic of `subnet` that its routes send to `id`.
pub(super) fn taken_by(p: &Pass<'_>, subnet: &Resource, id: &str) -> Taken {
    let (ids, hy) = (p.ids, p.hybrid);
    let Some(gateway) = ids.by_id(id).and_then(|r| hy.tgw(r)) else {
        return Taken::Unread;
    };
    let own = subnet.attrs.text("vpc_id");
    let links = ids.of_type("aws_ec2_transit_gateway_vpc_attachment").iter();
    let links = links
        .filter(|a| a.attrs.text("transit_gateway_id") == Some(id))
        .filter(|a| own.is_some() && a.attrs.text("vpc_id") == own);
    let on: Vec<&str> = links.flat_map(|a| a.attrs.texts("subnet_ids")).collect();
    let zone_of = |s: &str| ids.by_id(s)?.attrs.text("availability_zone");
    let zone = subnet.attrs.text("availability_zone");
    if on.iter().any(|s| zone.is_some() && zone_of(s) == zone) {
        return match gateway.form {
            Form::Proven => Taken::Component,
            Form::Network(_) => Taken::Network,
            Form::Blocked(_) => Taken::Unread,
        };
    }
    match !on.is_empty() && on.iter().all(|s| zone_of(s).is_some()) {
        true => Taken::Not,
        false => Taken::Unread,
    }
}

/// The network behind the VPN gateway `gateway`.
pub(super) fn far_side(p: &Pass<'_>, gateway: &Resource) -> Option<Address> {
    let hy = p.hybrid;
    let far = hy.far_of(hy.gateway_index(gateway)?)?;
    Some(far.resource.address.clone())
}

/// The id of the VPC that the VPN gateway `gateway` is attached to.
pub(super) fn vpc_of<'a>(p: &Pass<'a>, gateway: &Resource) -> Option<&'a str> {
    let hy = p.hybrid;
    hy.gateways[hy.gateway_index(gateway)?].vpc.id()
}

/// The destinations behind the VPN gateway `gateway` that have a network of their own, in the order found: each that a
/// table of a subnet sends to a gateway on the same far side, and each static route that is a part of one that no
/// connection carries whole. And each that a table sends to a NAT gateway whose own table may take it from BGP.
pub(super) fn destinations(p: &Pass<'_>, gateway: &Resource) -> Vec<(String, V4)> {
    let (ids, hy) = (p.ids, p.hybrid);
    let far = far_side(p, gateway);
    let mut out: Vec<(String, V4)> = Vec::new();
    let add = |out: &mut Vec<(String, V4)>, cidr: &str| {
        if let Some(net) = V4::parse(cidr).filter(|_| !out.iter().any(|(c, _)| c == cidr)) {
            out.push((cidr.to_string(), net));
        }
    };
    for subnet in ids.of_type("aws_subnet") {
        let routes = routes_from(ids, subnet).into_iter().map(route_of);
        let routes = routes.filter_map(|(to, target)| Some((to.text, target?)));
        for (to, target) in routes.chain(propagated(p, subnet)) {
            let target = ids.by_id(target);
            let nat = target.filter(|t| t.tf_type == "aws_nat_gateway");
            if let Some((nat, net)) = nat.zip(V4::parse(to)).filter(|_| far.is_some()) {
                let brings = |on: &Resource| {
                    let may = |id: &&str| {
                        ids.by_id(id).is_some_and(|g| far_side(p, g) == far)
                            && may_propagate(p, on, id, net)
                    };
                    propagating(p, on).iter().any(may)
                };
                if (prefixes::sent_through(p, nat, net).into_iter()).any(brings) {
                    add(&mut out, to);
                }
            }
            let Some(g) = target.and_then(|t| hy.gateway_index(t)) else {
                continue;
            };
            let is_own = hy.gateways[g].vpc.id() == subnet.attrs.text("vpc_id");
            if !is_own || far.is_none() || far_side(p, hy.gateways[g].resource) != far {
                continue;
            }
            add(&mut out, to);
            let conns = hy.conns_of(g);
            let Some(whole) = V4::parse(to) else {
                continue;
            };
            if conns.iter().any(|c| c.carries_statically(to)) {
                continue;
            }
            for part in conns.iter().flat_map(|c| c.statics()) {
                if V4::parse(part).is_some_and(|part| whole.covers(part)) {
                    add(&mut out, part);
                }
            }
        }
    }
    out
}

/// A key for the destination of the route, and one for each other destination that the route is the longest prefix for
/// and that a connection carries. Its hops are all that do: "The health of a tunnel endpoint takes precedence over other
/// routing attributes", so a shorter static route stands in for a longer one whose connection is down.
fn via_gateway(
    p: &mut Pass<'_>,
    subnet: &Resource,
    cidr: &str,
    target: &Resource,
    table: &[(&str, Option<&str>)],
) -> Vec<RouteEntry> {
    let hy = p.hybrid;
    // A gateway with no connection, or none attached: the note is the gateway's.
    let Some((g, far)) = hy.gateway_index(target).zip(far_side(p, target)) else {
        return Vec::new();
    };
    if hy.gateways[g].vpc.id() != subnet.attrs.text("vpc_id") {
        skipped(
            p,
            subnet,
            cidr,
            target,
            "the gateway is attached to another VPC".into(),
        );
        return Vec::new();
    }
    let conns = hy.conns_of(g);
    // The gateway's only connection, and a BGP one: traffic for the route can leave the gateway by no other way. That it
    // is advertised is assumed, and noted.
    let only = match conns.as_slice() {
        [only] if only.is_dynamic() && matches!(only.via, Via::Vpn { .. }) => Some(*only),
        _ => None,
    };
    let entry = |to: &str| {
        let carry = conns.iter().copied().filter(|c| c.carries_statically(to));
        let mut hops: Vec<&Conn> = only.into_iter().chain(carry).collect();
        let dynamic = conns.iter().copied().filter(|c| c.is_dynamic());
        let mut may_add: Vec<&Conn> = dynamic.filter(|_| only.is_none()).collect();
        // An attacker goes by each that may carry it.
        let unread = hops.is_empty() && !may_add.is_empty();
        if unread {
            hops = std::mem::take(&mut may_add);
        }
        let address = |c: &&Conn| c.resource.address.clone();
        RouteEntry {
            key: RouteKey::Cidr {
                far: far.clone(),
                cidr: to.to_string(),
            },
            hops: hops.iter().map(address).map(Identity::Resource).collect(),
            drop: false,
            may_add: may_add.iter().map(address).collect(),
            unread,
        }
    };
    let whole = entry(cidr);
    let proven = |e: &RouteEntry| !e.hops.is_empty() && !e.unread;
    let routes = tgw::routes_by(p.ids, subnet, target, table);
    let net = V4::parse(cidr);
    let is_by_this = |to: V4| {
        let by = V4::longest(routes.iter().copied(), to);
        by.is_some_and(|(by, _)| Some(by) == net)
    };
    let others = destinations(p, target).into_iter();
    let others = others.filter(|(to, n)| to != cidr && is_by_this(*n));
    let others = others.map(|(to, _)| entry(&to));
    let others: Vec<RouteEntry> = others.filter(|e| !e.hops.is_empty()).collect();
    let parts: Vec<&str> = others
        .iter()
        .filter(|e| proven(e))
        .filter_map(|e| match &e.key {
            RouteKey::Cidr { cidr, .. } => Some(cidr.as_str()),
            _ => None,
        })
        .collect();
    let why = match only {
        Some(only) => Some(format!(
            "{} is the gateway's only connection; that it carries the route is assumed",
            only.resource.address
        )),
        None if proven(&whole) => None,
        None if parts.is_empty() => Some("no connection is proven to carry it".into()),
        None => Some(format!(
            "no connection is proven to carry all of it; static routes carry {}",
            parts.join(", ")
        )),
    };
    if let Some(why) = why {
        skipped(p, subnet, cidr, target, why);
    }
    // The destination is written even when no hop is proven, so that a BGP connection can be added to its key by hand.
    let all: Vec<RouteEntry> = [whole].into_iter().chain(others).collect();
    for e in &all {
        if let RouteKey::Cidr { far, cidr } = &e.key {
            p.use_cidr(far, cidr);
        }
    }
    all
}

fn via_peering(
    p: &mut Pass<'_>,
    subnet: &Resource,
    cidr: &str,
    target: &Resource,
) -> Option<RouteEntry> {
    let ids = p.ids;
    let own = subnet.attrs.text("vpc_id");
    let other = sides(ids, target).and_then(|s| match s.accepter {
        _ if own == s.requester.id() => Some(s.accepter),
        Peer::Vpc(a) if own == a.id() => Some(Peer::Vpc(s.requester)),
        _ => None,
    });
    let Some(other) = other else {
        skipped(
            p,
            subnet,
            cidr,
            target,
            "the subnet's VPC is not a side of the peering".into(),
        );
        return None;
    };
    let hop = vec![Identity::Resource(target.address.clone())];
    match other {
        // The peering reaches only the VPC outside the state, so every destination is in it.
        Peer::Outside(id) => Some(RouteEntry {
            key: RouteKey::Foreign(id.to_string()),
            hops: hop,
            drop: false,
            may_add: Vec::new(),
            unread: false,
        }),
        // By longest prefix over the whole table ([`super::prefixes`]).
        Peer::Vpc(_) => None,
    }
}

/// The entries for a Transit Gateway in the component form, whose default route table sends to each attached VPC and
/// nowhere else: a key for each VPC or subnet that the route is the longest prefix for, and no `default`.
fn via_transit_gateway(
    p: &mut Pass<'_>,
    subnet: &Resource,
    cidr: &str,
    target: &Resource,
    table: &[(&str, Option<&str>)],
) -> Vec<RouteEntry> {
    let ids = p.ids;
    let Some(t) = p.hybrid.tgw(target) else {
        return Vec::new();
    };
    let Some(net) = tgw::V4::parse(cidr) else {
        skipped(p, subnet, cidr, target, "not an IPv4 CIDR".into());
        return Vec::new();
    };
    let own = subnet.attrs.text("vpc_id");
    let vpcs = tgw::OnGateway::each(ids, t.per_vpc.iter().map(|(v, _)| *v));
    let routes = tgw::routes_by(ids, subnet, target, table);
    let (keys, decides) = tgw::keys_of(own, net, &routes, &vpcs, false);
    // Why no hop is proven, when none is.
    let zone = subnet.attrs.text("availability_zone");
    let in_zone = |s: &&Resource| zone.is_some() && s.attrs.text("availability_zone") == zone;
    let blocked = match t.per_vpc.iter().find(|(v, _)| Some(*v) == own) {
        // It has said so in a note of its own.
        _ if matches!(t.form, Form::Blocked(_)) => {
            Some("the Transit Gateway's route tables cannot be read; its note says why".to_string())
        }
        None => Some("the subnet's VPC has no attachment".to_string()),
        Some((_, attached)) => (!attached.iter().any(in_zone)).then(|| {
            format!(
                "no attachment subnet in {}, so traffic from this subnet cannot reach it",
                zone.unwrap_or("its zone")
            )
        }),
    };
    let hops = match &blocked {
        Some(_) => Vec::new(),
        None => vec![Identity::Resource(target.address.clone())],
    };
    let why = match blocked {
        Some(why) => Some(why),
        None if net.is_everything() => Some(
            "its default route table sends to each attached VPC; a route of it to other addresses is not in the state"
                .to_string(),
        ),
        None => (keys.is_empty() && !decides).then(|| {
            format!("{cidr} is the longest prefix of no network of another attached VPC in the state")
        }),
    };
    if let Some(why) = why {
        skipped(p, subnet, cidr, target, why);
    }
    let entry = |key| RouteEntry {
        key,
        hops: hops.clone(),
        drop: false,
        may_add: Vec::new(),
        unread: false,
    };
    keys.into_iter().map(entry).collect()
}

/// The ids of the VPN gateways that propagate their routes into the table of `subnet`. One that is attached to another
/// VPC does not: AWS refuses it.
fn propagating<'a>(p: &Pass<'a>, subnet: &Resource) -> BTreeSet<&'a str> {
    let (ids, hy) = (p.ids, p.hybrid);
    let Some(table) = table_of(ids, subnet) else {
        return BTreeSet::new();
    };
    let held = ids.by_id(table);
    let held = held.filter(|t| t.tf_type == "aws_route_table");
    let inside = held.map(|t| t.attrs.texts("propagating_vgws"));
    let beside = ids.of_type("aws_vpn_gateway_route_propagation").iter();
    let beside = beside.filter(|r| r.attrs.text("route_table_id") == Some(table));
    let beside = beside.filter_map(|r| r.attrs.text("vpn_gateway_id"));
    let is_elsewhere = |id: &&str| {
        let gateway = ids.by_id(id).and_then(|r| hy.gateway_index(r));
        gateway.is_some_and(|g| hy.gateways[g].vpc.id() != subnet.attrs.text("vpc_id"))
    };
    let all = inside.into_iter().flatten().chain(beside);
    all.filter(|id| !is_elsewhere(id)).collect()
}

/// The routes that a VPN gateway propagates into the table of `subnet` for the static routes of its connections, each
/// with the id of the gateway. "If the destination of a propagated route is identical to the destination of a static
/// route, the static route takes priority", and "the local route is most preferred even if the propagated routes are
/// more specific". What BGP propagates is not in the state ([`propagation`]).
pub(super) fn propagated<'a>(p: &Pass<'a>, subnet: &Resource) -> Vec<(&'a str, &'a str)> {
    let (ids, hy) = (p.ids, p.hybrid);
    let local = local_of(p, subnet);
    let mut taken: Vec<V4> = (routes_from(ids, subnet).into_iter())
        .filter_map(|r| V4::parse(route_of(r).0.text))
        .collect();
    let mut out = Vec::new();
    for id in propagating(p, subnet) {
        let Some(g) = ids.by_id(id).and_then(|r| hy.gateway_index(r)) else {
            continue;
        };
        for cidr in hy.conns_of(g).into_iter().flat_map(|c| c.statics()) {
            let Some(net) = V4::parse(cidr) else {
                continue;
            };
            if !local.is_some_and(|l| l.covers(net)) && !taken.contains(&net) {
                taken.push(net);
                out.push((*cidr, id));
            }
        }
    }
    out
}

/// The range of the VPC of `subnet`, whose route comes before any that is propagated.
fn local_of(p: &Pass<'_>, subnet: &Resource) -> Option<V4> {
    let own = p.ids.by_id(subnet.attrs.text("vpc_id")?)?;
    V4::parse(own.attrs.text("cidr_block")?)
}

/// Whether the VPN gateway `id` may propagate a route for `net`, or a part of it, into the table of `subnet` that the
/// state does not show.
pub(super) fn may_propagate(p: &Pass<'_>, subnet: &Resource, id: &str, net: V4) -> bool {
    let hy = p.hybrid;
    let gateway = p.ids.by_id(id).and_then(|r| hy.gateway_index(r));
    !local_of(p, subnet).is_some_and(|l| l.covers(net))
        && propagating(p, subnet).contains(id)
        && gateway.is_some_and(|g| hy.conns_of(g).iter().any(|c| c.is_dynamic()))
}

/// For each VPN gateway that propagates into the table of `subnet`, what the state does not show: a connection with BGP,
/// or a dedicated line, may carry any destination behind the gateway, so the whole far side has each as `uncertain(...)`.
/// Notes that, and returns too the hops that a hand-written key behind that side may have: the gateway's connections.
/// Those entries have no hops, so they are never written.
pub(super) fn propagation(p: &mut Pass<'_>, subnet: &Resource) -> Vec<RouteEntry> {
    let (ids, hy) = (p.ids, p.hybrid);
    let mut entries = Vec::new();
    for g in propagating(p, subnet) {
        let resource = ids.by_id(g);
        let gateway = resource.and_then(|r| hy.gateway_index(r));
        let conns = gateway.map(|i| hy.conns_of(i)).unwrap_or_default();
        let address = |c: &&Conn| c.resource.address.clone();
        let dynamic: Vec<Address> =
            (conns.iter().filter(|c| c.is_dynamic()).map(address)).collect();
        if conns.is_empty() || !dynamic.is_empty() {
            let name = resource.map_or_else(|| g.to_string(), |r| r.address.to_string());
            p.note(format!(
                "{}: routes propagated from {name} are not in the state; write their keys by hand",
                subnet.address
            ));
        }
        let Some(far) = gateway.and_then(|i| hy.far_of(i)) else {
            continue;
        };
        let far = far.resource.address.clone();
        let entry = |key, hops: Vec<Identity>, may_add| RouteEntry {
            key,
            unread: !hops.is_empty(),
            hops,
            drop: false,
            may_add,
        };
        if !dynamic.is_empty() {
            let hops = dynamic.into_iter().map(Identity::Resource).collect();
            entries.push(entry(RouteKey::Network(far.clone()), hops, Vec::new()));
        }
        let all = conns.iter().map(address).collect();
        entries.push(entry(RouteKey::Propagated { far }, Vec::new(), all));
    }
    entries
}

/// `Cidr192_168_0_0_16`: the name a destination's network starts from.
fn cidr_name(cidr: &str) -> String {
    let words: Vec<&str> = cidr
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    format!("Cidr{}", words.join("_"))
}

fn camel_word(text: &str) -> String {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let (first, rest) = w.split_at(1);
            format!("{}{rest}", first.to_ascii_uppercase())
        })
        .collect()
}

/// A map of the keys that two entries of one route table share, with the entries.
pub(super) fn merge_keys(entries: Vec<RouteEntry>) -> (Vec<RouteEntry>, Vec<RouteKey>) {
    let mut merged: BTreeMap<usize, RouteEntry> = BTreeMap::new();
    let mut conflicts: Vec<RouteKey> = Vec::new();
    let mut first_at: HashMap<RouteKey, usize> = HashMap::new();
    for (i, e) in entries.into_iter().enumerate() {
        match first_at.get(&e.key) {
            None => {
                first_at.insert(e.key.clone(), i);
                merged.insert(i, e);
            }
            Some(&at) => match merged.get(&at) {
                Some(kept) if kept.hops == e.hops && kept.may_add == e.may_add => {}
                Some(_) => {
                    merged.remove(&at);
                    conflicts.push(e.key.clone());
                }
                // Already a conflict: neither is written.
                None => {}
            },
        }
    }
    (merged.into_values().collect(), conflicts)
}
