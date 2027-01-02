//! Where the table of a subnet sends what is for a network of another VPC, by longest prefix over the whole table: a
//! peering and a NAT gateway take all that is for them, and hand on only what they can (docs/terraform.md, Peerings and
//! NAT gateways by longest prefix).

use super::build::{Ids, Pass, Piece};
use super::hybrid::{self, Peer, Taken};
use super::registry::{default_route, on_gateway, route_of, routes_from, DefaultRoute, Onward};
use super::skeleton::{Identity, RouteEntry, RouteKey};
use super::state::Resource;
use super::tgw::{OnGateway, V4};

/// A network that a packet may be for.
struct Dest {
    key: RouteKey,
    net: V4,
    at: At,
    /// The VPC that `key` is a subnet of, where the state holds it.
    above: Option<(RouteKey, V4)>,
    /// What is there has an address on the Internet too, by which a packet arrives on another way.
    is_public: bool,
}

/// Where a network is, as what hands a packet on knows it.
enum At {
    Vpc(String),
    /// Behind the VPN gateway.
    Behind(String),
}

/// Whether what is sent on gets to a network, for all that the state shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leads {
    Yes,
    No,
    /// The state does not hold, or does not show, a part of the way.
    Unknown,
}

/// The IPv4 routes of a table, and the id that each goes to.
type Table<'a> = Vec<(V4, Option<&'a str>)>;

/// What the routes of `subnet` to peerings between VPCs of the state and to NAT gateways decide beside `settled`, the
/// entries that one route alone settles: a key for each network that they lead to, and `drop` for one that a route takes
/// from a broader one without leading there. Each with the destination of the route that decides it.
pub(super) fn decided(
    subnet: &Resource,
    settled: &[RouteEntry],
    p: &mut Pass<'_>,
) -> Vec<(V4, RouteEntry)> {
    let ids = p.ids;
    let table = table_of(subnet, p);
    let kind = |to: Option<&str>| to.and_then(|id| ids.by_id(id)).map(|r| r.tf_type.as_str());
    let is_here = |(net, to): &(V4, Option<&str>)| match kind(*to) {
        Some("aws_vpc_peering_connection") => true,
        Some("aws_nat_gateway") => true,
        // One that the state does not hold takes what is for it just so.
        None => {
            !net.is_everything()
                && to.is_some_and(|t| t.starts_with("pcx-") || t.starts_with("nat-"))
        }
        _ => false,
    };
    let mut out: Vec<(V4, RouteEntry)> = Vec::new();
    if !table.iter().any(is_here) {
        return out;
    }
    let default_to = table.iter().find(|(n, _)| n.is_everything());
    let default_to = default_to.and_then(|(_, to)| *to);
    let gateway_drops = gateway_drops(default_to, p);
    if gateway_drops {
        p.use_internet();
        p.note(format!(
            "{}: an internet gateway drops what a private NAT gateway sends to it, so the default route does not lead to \
             the Internet: `drop`",
            subnet.address
        ));
        out.push((V4::EVERYTHING, entry(RouteKey::Internet, None)));
    }
    let gets_out = default_to.is_some_and(|to| gets_out(subnet, to, false, &mut Vec::new(), p));

    let mut decided: Vec<V4> = Vec::new();
    for dest in dests(subnet, p) {
        let Some((net, Some(to))) = longest(&table, dest.net) else {
            continue;
        };
        let written = |key: &RouteKey| {
            let mut all = settled.iter().chain(out.iter().map(|(_, e)| e));
            all.find(|e| e.key == *key && (e.drop || !e.hops.is_empty()))
        };
        // What a packet for it goes by without a key of its own, and the route that says so.
        let above = dest
            .above
            .as_ref()
            .filter(|(key, _)| written(key).is_some());
        let broader = match above {
            Some((key, net)) => written(key).zip(longest(&table, *net).and_then(|(_, to)| to)),
            None => written(&RouteKey::Default).zip(default_to),
        };
        let broader = broader.map(|(e, to)| (e.clone(), to));
        let own = written(&dest.key).cloned();
        let leads = carries(subnet, to, &dest, &mut Vec::new(), p);
        // A Transit Gateway and a VPN gateway write their own keys, and so does a hub that the state does not hold.
        let is_own_matter = match kind(Some(to)) {
            Some("aws_vpn_gateway" | "aws_ec2_transit_gateway") => leads == Leads::Yes,
            None => to.starts_with("tgw-") || to.contains(":core-network/"),
            _ => false,
        };
        if is_own_matter {
            continue;
        }
        let broader = broader.filter(|(e, _)| !e.drop);
        // That of its VPC, which says the same of this.
        let is_inherited = broader.as_ref().is_some_and(|(_, by)| *by == to);
        if leads == Leads::Unknown && is_inherited {
            continue;
        }
        // The model would let it through by the broader route.
        let by_broader = broader.as_ref().is_some_and(|(e, by)| {
            let lets = |p| carries(subnet, by, &dest, &mut Vec::new(), p) != Leads::No;
            !is_inherited && (e.unread || lets(p))
        });
        // An entry is for both addresses of what is public.
        let has_other_way = dest.is_public && gets_out;
        let declared = ids.by_id(to).filter(|r| match r.tf_type.as_str() {
            "aws_nat_gateway" => true,
            "aws_vpc_peering_connection" => hybrid::sides(ids, r).is_some(),
            _ => false,
        });
        if leads == Leads::Yes || (leads == Leads::Unknown && !by_broader) {
            decided.push(net);
            // A key that may lead nowhere takes nothing from another way, and a VPC outside the state is no one address.
            let has_unwritten = broader.is_none()
                && (table.iter()).any(|(n, by)| n.covers(dest.net) && *by != Some(to));
            let takes = dest.is_public || has_unwritten || matches!(dest.key, RouteKey::Foreign(_));
            let is_sure = leads == Leads::Yes || !takes;
            let by = declared.map(|r| Identity::Resource(r.address.clone()));
            let Some(by) = by.filter(|_| is_sure) else {
                continue;
            };
            let says_so = |e: &RouteEntry| !e.drop && !e.unread && e.hops == [by.clone()];
            // What BGP may bring hides the broader route, and the packets get there by either.
            let is_hidden = matches!(&dest.at, At::Behind(id) if hybrid::may_propagate(p, subnet, id, dest.net));
            let is_said = !is_hidden && broader.iter().any(|(e, _)| says_so(e));
            if !is_said && !own.iter().any(says_so) {
                out.push((net, entry(dest.key, Some(by))));
            }
            continue;
        }
        let Some((broader, _)) = broader else {
            continue;
        };
        // Or out of the private NAT gateway to its public address.
        let is_let = by_broader || (dest.is_public && gateway_drops);
        if !is_let || has_other_way || matches!(dest.key, RouteKey::Foreign(_)) {
            continue;
        }
        let name = match &dest.key {
            RouteKey::Cidr { cidr, .. } => cidr.clone(),
            key => {
                let identity = key.identity();
                let address = identity.as_ref().and_then(|i| i.terraform());
                address.map(ToString::to_string).unwrap_or_default()
            }
        };
        let by = ids.by_id(to).map_or(to, |r| r.address.as_str());
        let found = match leads {
            // Nobody knows whether it gets there. An attacker may, and no flow does.
            Leads::Yes | Leads::Unknown => {
                p.note(format!(
                    "{}: what is for {name} goes to {by}, and the state does not show whether that leads there: an \
                     attacker is read as getting there as by the broader route, and no flow goes there; an override of \
                     its routes settles it",
                    subnet.address
                ));
                RouteEntry {
                    key: dest.key,
                    unread: true,
                    ..broader
                }
            }
            Leads::No => {
                p.note(format!(
                    "{}: what is for {name} goes to {by}, which does not lead there, and no broader route takes it: `drop`",
                    subnet.address
                ));
                entry(dest.key, None)
            }
        };
        out.push((net, found));
    }
    for (_, e) in &out {
        if let RouteKey::Cidr { far, cidr } = &e.key {
            p.use_cidr(far, cidr);
        }
    }
    for (net, to) in table.iter().filter(|r| is_here(r)) {
        let to = to.and_then(|id| ids.by_id(id));
        let Some(to) = to.filter(|_| !decided.contains(net)) else {
            continue;
        };
        let why = match to.tf_type.as_str() {
            "aws_nat_gateway" if net.is_everything() => continue,
            "aws_nat_gateway" => {
                format!("{net} is the longest prefix of no network in the state that it leads to")
            }
            _ => match hybrid::sides(ids, to).map(|s| (s.requester, s.accepter)) {
                Some((requester, Peer::Vpc(accepter))) => {
                    let is_own = requester.id() == subnet.attrs.text("vpc_id");
                    let peer = if is_own { accepter } else { requester };
                    p.note_pieces(vec![
                        Piece::Text(format!(
                            "{}: route {net} -> {}: {net} is not the CIDR of one network of ",
                            subnet.address, to.address
                        )),
                        Piece::Name(peer.address.clone()),
                        Piece::Text(" in the state".into()),
                    ]);
                    continue;
                }
                _ => continue,
            },
        };
        p.note(format!(
            "{}: route {net} -> {}: {why}",
            subnet.address, to.address
        ));
    }
    out
}

/// A route for `key` by `hop`, or `drop`.
fn entry(key: RouteKey, hop: Option<Identity>) -> RouteEntry {
    RouteEntry {
        key,
        drop: hop.is_none(),
        hops: hop.into_iter().collect(),
        may_add: Vec::new(),
        unread: false,
    }
}

fn table_of<'a>(subnet: &Resource, p: &Pass<'a>) -> Table<'a> {
    let ids = p.ids;
    let own = subnet.attrs.text("vpc_id").and_then(|v| ids.by_id(v));
    let local = own
        .and_then(|v| v.attrs.text("cidr_block"))
        .and_then(V4::parse);
    let routes = routes_from(ids, subnet).into_iter().filter_map(|r| {
        let (to, target) = route_of(r);
        Some((V4::parse(to.text)?, target))
    });
    let propagated = hybrid::propagated(p, subnet).into_iter();
    let propagated = propagated.filter_map(|(to, id)| Some((V4::parse(to)?, Some(id))));
    let local = local.map(|net| (net, None));
    routes.chain(propagated).chain(local).collect()
}

fn longest<'a>(table: &[(V4, Option<&'a str>)], net: V4) -> Option<(V4, Option<&'a str>)> {
    V4::longest(table.iter().copied(), net)
}

/// The networks that the table of a subnet may send to: the VPCs of the state but its own, with their subnets, and what
/// the tables of its own VPC name behind a VPN gateway or a VPC outside the state, which a NAT gateway there leads to.
/// Each VPC comes before its subnets.
fn dests(subnet: &Resource, p: &Pass<'_>) -> Vec<Dest> {
    let ids = p.ids;
    let own = subnet.attrs.text("vpc_id");
    let subnets = ids.of_type("aws_subnet");
    let is_public = |s: &Resource| {
        let out = routes_from(ids, s).into_iter().any(|r| {
            let (to, target) = route_of(r);
            let target = target.and_then(|t| ids.by_id(t));
            to.text == "0.0.0.0/0" && target.is_some_and(|t| t.tf_type == "aws_internet_gateway")
        });
        out.then(|| s.address.clone())
    };
    let public: Vec<_> = subnets.iter().filter_map(|s| is_public(s)).collect();
    let vpcs = ids.of_type("aws_vpc").iter().filter_map(|v| v.id());
    let vpcs = vpcs.chain(subnets.iter().filter_map(|s| s.attrs.text("vpc_id")));
    let mut out = Vec::new();
    for vpc in OnGateway::each(ids, vpcs.filter(|v| Some(*v) != own)) {
        let above = vpc.addresses().map(|(a, net)| (RouteKey::Network(a), net));
        let at = || At::Vpc(vpc.id.clone());
        if let Some((key, net)) = &above {
            out.push(Dest {
                key: key.clone(),
                net: *net,
                at: at(),
                above: None,
                is_public: vpc.subnets().iter().any(|(a, _)| public.contains(a)),
            });
        }
        out.extend(vpc.subnets().iter().map(|(address, net)| Dest {
            key: RouteKey::Network(address.clone()),
            net: *net,
            at: at(),
            above: above.clone(),
            is_public: public.contains(address),
        }));
    }
    let beside = subnets
        .iter()
        .filter(|s| own.is_some() && s.attrs.text("vpc_id") == own);
    let gateways = ids.of_type("aws_vpn_gateway").iter();
    for gateway in gateways.filter(|g| own.is_some() && hybrid::vpc_of(p, g) == own) {
        let Some((far, id)) = hybrid::far_side(p, gateway).zip(gateway.id()) else {
            continue;
        };
        for (cidr, net) in hybrid::destinations(p, gateway) {
            let far = far.clone();
            out.push(Dest {
                key: RouteKey::Cidr { far, cidr },
                net,
                at: At::Behind(id.to_string()),
                above: None,
                is_public: false,
            });
        }
    }
    for route in beside.flat_map(|s| routes_from(ids, s)) {
        let (to, target) = route_of(route);
        let Some((net, target)) = V4::parse(to.text).zip(target.and_then(|t| ids.by_id(t))) else {
            continue;
        };
        let found = match target.tf_type.as_str() {
            "aws_vpc_peering_connection" => {
                hybrid::sides(ids, target).and_then(|s| match s.accepter {
                    Peer::Outside(id) if s.requester.id() == own => {
                        Some((RouteKey::Foreign(id.to_string()), At::Vpc(id.to_string())))
                    }
                    _ => None,
                })
            }
            _ => None,
        };
        let Some((key, at)) = found else {
            continue;
        };
        // The subnets that the state holds of such a VPC stand for it.
        let is_there = |d: &Dest| match (&d.at, &at) {
            (At::Vpc(a), At::Vpc(b)) => a == b && d.key != key,
            _ => false,
        };
        if !out.iter().any(|d| d.key == key && d.net == net) && !out.iter().any(is_there) {
            out.push(Dest {
                key,
                net,
                at,
                above: None,
                is_public: false,
            });
        }
    }
    out
}

/// Whether what `subnet` sends to `to` gets on to `dest`. `seen` are the NAT gateways on the way. One sends on by the
/// table of its own subnet.
fn carries(
    subnet: &Resource,
    to: &str,
    dest: &Dest,
    seen: &mut Vec<String>,
    p: &mut Pass<'_>,
) -> Leads {
    let ids = p.ids;
    let yes_or = |is_so: bool, otherwise: Leads| if is_so { Leads::Yes } else { otherwise };
    let Some(target) = ids.by_id(to) else {
        return match to == "local" || to.starts_with("igw-") {
            true => Leads::No,
            false => Leads::Unknown,
        };
    };
    match target.tf_type.as_str() {
        "aws_internet_gateway" => Leads::No,
        "aws_vpc_peering_connection" => {
            let ends = ["vpc_id", "peer_vpc_id"].map(|a| target.attrs.text(a));
            let At::Vpc(vpc) = &dest.at else {
                return Leads::No;
            };
            // The link is not declared without the requester.
            if hybrid::sides(ids, target).is_none() {
                return Leads::Unknown;
            }
            let own = subnet.attrs.text("vpc_id");
            yes_or(
                ends.contains(&own) && ends.contains(&Some(vpc.as_str())),
                Leads::No,
            )
        }
        "aws_ec2_transit_gateway" => {
            let At::Vpc(vpc) = &dest.at else {
                // By a VPN of the gateway, which the import does not read.
                return Leads::Unknown;
            };
            if hybrid::taken_by(p, subnet, to) == Taken::Not {
                return Leads::No;
            }
            // That a VPC is on it is known only from a route or an attachment.
            let there = on_gateway(Onward::TransitGateway, to, p);
            yes_or(there.iter().any(|v| v.id == *vpc), Leads::Unknown)
        }
        // What is behind may have a way of its own to another VPC.
        "aws_vpn_gateway" => yes_or(
            matches!(&dest.at, At::Behind(id) if id == to),
            Leads::Unknown,
        ),
        "aws_nat_gateway" => {
            if seen.iter().any(|s| s == to) {
                return Leads::No;
            }
            let Some(on) = behind(target, seen, ids) else {
                return Leads::Unknown;
            };
            if on.id() == subnet.id() {
                return Leads::No;
            }
            let leads = match longest(&table_of(on, p), dest.net) {
                Some((_, Some(to))) => carries(on, to, dest, seen, p),
                // Its own VPC, or a route without a target.
                Some((_, None)) => Leads::No,
                None => match default_route(ids, on) {
                    DefaultRoute::Unread => Leads::Unknown,
                    _ => Leads::No,
                },
            };
            // BGP may bring a longer prefix than that of the route there.
            match &dest.at {
                At::Behind(id)
                    if leads == Leads::No && hybrid::may_propagate(p, on, id, dest.net) =>
                {
                    Leads::Unknown
                }
                _ => leads,
            }
        }
        _ => Leads::Unknown,
    }
}

/// The subnet of the NAT gateway `nat`, by whose table it sends on, unless it is in `seen` already, where it is put. None
/// too where the state does not hold it.
fn behind<'a>(nat: &Resource, seen: &mut Vec<String>, ids: &Ids<'a>) -> Option<&'a Resource> {
    let id = nat.id()?;
    if seen.iter().any(|s| s == id) {
        return None;
    }
    let on = ids.by_id(nat.attrs.text("subnet_id")?)?;
    seen.push(id.to_string());
    Some(on)
}

/// The subnets that a packet for `net` passes from the NAT gateway `nat` on, each that of a NAT gateway.
pub(super) fn sent_through<'a>(p: &Pass<'a>, nat: &Resource, net: V4) -> Vec<&'a Resource> {
    let (mut seen, mut out) = (Vec::new(), Vec::new());
    let mut next = behind(nat, &mut seen, p.ids);
    while let Some(on) = next {
        out.push(on);
        let to = longest(&table_of(on, p), net).and_then(|(_, to)| p.ids.by_id(to?));
        let nat = to.filter(|t| t.tf_type == "aws_nat_gateway");
        next = nat.and_then(|nat| behind(nat, &mut seen, p.ids));
    }
    out
}

fn is_private(nat: Option<&str>, ids: &Ids<'_>) -> bool {
    let nat = nat.and_then(|id| ids.by_id(id));
    nat.is_some_and(|n| n.attrs.text("connectivity_type") == Some("private"))
}

/// Whether the default route `to` goes to a private NAT gateway that sends on to an internet gateway. "If you route
/// traffic from the private NAT gateway to the internet gateway, the internet gateway drops the traffic" (audit C9).
fn gateway_drops(to: Option<&str>, p: &Pass<'_>) -> bool {
    let ids = p.ids;
    let nat = to
        .filter(|_| is_private(to, ids))
        .and_then(|id| ids.by_id(id));
    let Some(on) = nat.and_then(|n| behind(n, &mut Vec::new(), ids)) else {
        return false;
    };
    match default_route(ids, on) {
        DefaultRoute::Gateway(_) => true,
        DefaultRoute::Shown => is_gateway(longest(&table_of(on, p), V4::EVERYTHING), ids),
        _ => false,
    }
}

fn is_gateway(route: Option<(V4, Option<&str>)>, ids: &Ids<'_>) -> bool {
    let to = route.and_then(|(_, to)| ids.by_id(to?));
    to.is_some_and(|t| t.tf_type == "aws_internet_gateway")
}

/// Whether the default route `to` of `subnet` may lead to the Internet. `private`: the packet is out of a private NAT
/// gateway.
fn gets_out(
    subnet: &Resource,
    to: &str,
    private: bool,
    seen: &mut Vec<String>,
    p: &Pass<'_>,
) -> bool {
    let Some(target) = p.ids.by_id(to) else {
        return !(private && to.starts_with("igw-"));
    };
    match target.tf_type.as_str() {
        "aws_internet_gateway" => !private,
        "aws_vpc_peering_connection" | "aws_vpn_gateway" => false,
        "aws_ec2_transit_gateway" => !matches!(
            hybrid::taken_by(p, subnet, to),
            Taken::Component | Taken::Not
        ),
        "aws_nat_gateway" => {
            let private = is_private(Some(to), p.ids);
            let Some(on) = behind(target, seen, p.ids) else {
                return !seen.iter().any(|s| s == to);
            };
            if on.id() == subnet.id() {
                return false;
            }
            match longest(&table_of(on, p), V4::EVERYTHING) {
                Some((_, Some(to))) => gets_out(on, to, private, seen, p),
                _ => matches!(default_route(p.ids, on), DefaultRoute::Unread),
            }
        }
        _ => true,
    }
}
