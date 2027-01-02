//! VPC Network Peering of Google Cloud (docs/terraform.md, Peerings of Google Cloud).
//!
//! Each network has a resource of its own for a peering, and it works once both have one. "Subnet routes, except for
//! IPv4 subnet routes using privately used public IPv4 addresses, are always exchanged", and nothing that a network has
//! takes precedence over them, so a subnetwork gets to each subnetwork of the peer whatever its other routes are. What is
//! on the network itself, as a Cloud SQL instance by its private address, is behind another peering and not reached.

use super::build::{path, BuildError, Ids, Pass};
use super::gcp_names::{self, Name, Same, Thing};
use super::skeleton::{Field, Identity, Preset, RouteEntry, RouteKey, Target, Ty};
use super::state::{Address, Resource};
use super::tgw::V4;

const NETWORK: &str = "google_compute_network";
const SUBNETWORK: &str = "google_compute_subnetwork";
const PEERING: &str = "google_compute_network_peering";
const ROUTES_CONFIG: &str = "google_compute_network_peering_routes_config";

/// The ranges that are private to Google Cloud. Any other that a subnetwork has is a "privately used public" one.
const PRIVATE: [&str; 11] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "192.88.99.0/24",
    "198.18.0.0/15",
    "240.0.0.0/4",
];

/// A network of a peering.
#[derive(Clone, Copy)]
enum Net<'a> {
    Held(&'a Resource),
    /// One that the state only names, by its path.
    Outside(&'a str),
}

impl<'a> Net<'a> {
    /// The network `text` names, and whether the state shows that it is that one.
    fn named(ids: &Ids<'a>, text: &'a str) -> (Net<'a>, bool) {
        if let Some(r) = ids.by_id(text).filter(|r| r.tf_type == NETWORK) {
            return (Net::Held(r), true);
        }
        let own = [Name::given(Thing::Network, text, None, None)];
        let mut maybe = None;
        for r in ids.of_type(NETWORK) {
            match gcp_names::same(ids, &own, &gcp_names::names_of(r)) {
                Same::Yes => return (Net::Held(r), true),
                Same::Maybe => maybe = Some(*r),
                Same::No => {}
            }
        }
        match maybe {
            Some(r) => (Net::Held(r), false),
            None => (Net::Outside(path(text)), true),
        }
    }

    fn is(&self, other: &Net<'_>) -> bool {
        match (self, other) {
            (Net::Held(a), Net::Held(b)) => a.address == b.address,
            (Net::Outside(a), Net::Outside(b)) => a == b,
            _ => false,
        }
    }

    fn subnetworks(&self, ids: &Ids<'a>) -> Vec<&'a Resource> {
        let all = ids.of_type(SUBNETWORK).iter().copied();
        let on = |s: &&Resource| {
            let of = s.attrs.text("network").map(|n| Net::named(ids, n));
            of.is_some_and(|(of, sure)| sure && of.is(self))
        };
        all.filter(on).collect()
    }
}

/// A peering between two networks, by the resources of one of them or of both.
pub(super) struct Peering<'a> {
    /// The first resource, which the link is declared for.
    of: &'a Resource,
    /// Each network, with its own resource for the peering.
    sides: [(Net<'a>, Option<&'a Resource>); 2],
    /// The state shows that both networks have set it up.
    is_sure: bool,
}

pub(super) fn analyze<'a>(ids: &Ids<'a>) -> Vec<Peering<'a>> {
    let mut out: Vec<Peering<'a>> = Vec::new();
    for r in ids.of_type(PEERING).iter().copied() {
        let ends = r.attrs.text("network").zip(r.attrs.text("peer_network"));
        let Some((own, peer)) = ends else {
            continue;
        };
        let ((own, own_sure), (peer, peer_sure)) = (Net::named(ids, own), Net::named(ids, peer));
        let is_known = own_sure && peer_sure;
        let same = |p: &&mut Peering<'_>| {
            let [a, b] = &p.sides;
            (a.0.is(&own) && b.0.is(&peer)) || (a.0.is(&peer) && b.0.is(&own))
        };
        if let Some(found) = out.iter_mut().find(same) {
            let side = found.sides.iter_mut().find(|(net, _)| net.is(&own));
            if let Some((_, config @ None)) = side {
                *config = Some(r);
                // Each keeps the state that it had when it was made, which for the first is `INACTIVE`.
                found.is_sure = is_known;
            }
            continue;
        }
        out.push(Peering {
            of: r,
            sides: [(own, Some(r)), (peer, None)],
            is_sure: is_known && r.attrs.text("state") == Some("ACTIVE"),
        });
    }
    out
}

/// What a resource of a peering says of `key`, or the one that changes its routes.
fn flag(ids: &Ids<'_>, config: &Resource, key: &str) -> Option<bool> {
    let changes = ids.of_type(ROUTES_CONFIG).iter().find(|c| {
        let last = |r: &Resource| {
            let net = r.attrs.text("network")?;
            net.rsplit('/').next().map(str::to_string)
        };
        c.attrs.text("peering").is_some()
            && c.attrs.text("peering") == config.attrs.text("name")
            && last(c) == last(config)
    });
    let changed = changes.and_then(|c| c.attrs.flag(key));
    changed.or_else(|| config.attrs.flag(key))
}

/// Whether the peer, by its resource `theirs`, hands the route of `subnet` to the network with the resource `own`.
/// `None`: the state does not show it.
fn is_exchanged(
    ids: &Ids<'_>,
    subnet: &Resource,
    theirs: Option<&Resource>,
    own: Option<&Resource>,
) -> Option<bool> {
    let net = V4::parse(subnet.attrs.text("ip_cidr_range")?)?;
    let mut private = PRIVATE.iter().filter_map(|p| V4::parse(p));
    if private.any(|p| p.covers(net)) {
        return Some(true);
    }
    let exports = theirs.map(|c| flag(ids, c, "export_subnet_routes_with_public_ip"));
    let imports = own.map(|c| flag(ids, c, "import_subnet_routes_with_public_ip"));
    // The defaults: exported, and not imported.
    match (exports, imports) {
        (Some(Some(false)), _) | (_, Some(Some(false) | None)) => Some(false),
        (Some(_), Some(Some(true))) => Some(true),
        _ => None,
    }
}

/// Whether something that runs in the network `net` may be in a part of it that no subnetwork of the state shows, as the
/// machines of a connector with a range of its own.
fn has_loose(p: &Pass<'_>, net: &Resource) -> bool {
    p.compute_gcp.loose.contains(net.address.as_str())
}

/// The `partOf` of what is in the network `id` that the state only names, which is declared once. Where something runs in
/// it, the network has the routes of its peerings: as sure as those of a subnetwork, but where a service is there too,
/// which has no such way.
pub(super) fn outside(p: &mut Pass<'_>, id: &str) -> Field {
    let id = path(id);
    let routes = match p.compute_gcp.loose.contains(id) {
        true => {
            let has_service = p.compute_gcp.services.contains(id);
            let may = |e: RouteEntry| RouteEntry {
                unread: e.unread || (has_service && !e.drop),
                ..e
            };
            let all = routes_from(p, Net::Outside(id)).into_iter();
            all.map(may).collect()
        }
        false => Vec::new(),
    };
    let fields = match routes.is_empty() {
        true => Vec::new(),
        false => vec![Field::Routes(routes)],
    };
    p.part_of_foreign(id, "OutsideNetwork", Preset::VpcNetwork, fields)
}

/// The routes by peerings of what is in the network `net`.
fn routes_from(p: &Pass<'_>, net: Net<'_>) -> Vec<RouteEntry> {
    let ids = p.ids;
    let mut out = Vec::new();
    for peering in &p.gcp.peerings {
        let [a, b] = &peering.sides;
        let (own, peer) = match () {
            _ if a.0.is(&net) => (a, b),
            _ if b.0.is(&net) => (b, a),
            _ => continue,
        };
        let by = Identity::Resource(peering.of.address.clone());
        let lead = |key: RouteKey, is_sure: bool| RouteEntry {
            key,
            hops: vec![by.clone()],
            drop: false,
            may_add: Vec::new(),
            unread: !is_sure,
        };
        let whole = match peer.0 {
            // The range of a machine whose subnetwork the state does not hold may be one that is not exchanged.
            Net::Outside(id) => {
                let compute = p.compute_gcp;
                // Nor does a peering get to a service there.
                let may_not = compute.loose.contains(id) || compute.services.contains(id);
                let is_sure = peering.is_sure && !may_not;
                Some(lead(RouteKey::Foreign(id.to_string()), is_sure))
            }
            // Also what no peering gets to is there, so no flow goes by it.
            Net::Held(n) if has_loose(p, n) => {
                Some(lead(RouteKey::Network(n.address.clone()), false))
            }
            Net::Held(_) => None,
        };
        let has_whole = whole.is_some();
        out.extend(whole);
        for subnet in peer.0.subnetworks(ids) {
            let key = RouteKey::Network(subnet.address.clone());
            match is_exchanged(ids, subnet, peer.1, own.1) {
                Some(true) => out.push(lead(key, peering.is_sure)),
                None => out.push(lead(key, false)),
                // The key of the whole network would take it.
                Some(false) if has_whole => out.push(RouteEntry {
                    hops: Vec::new(),
                    drop: true,
                    unread: false,
                    ..lead(key, true)
                }),
                Some(false) => {}
            }
        }
    }
    out
}

/// The routes of a subnetwork to the networks that its own is peered with.
pub(super) fn routes(p: &Pass<'_>, subnet: &Resource) -> Vec<RouteEntry> {
    let net = subnet.attrs.text("network").map(|n| Net::named(p.ids, n));
    match net {
        Some((net, true)) => routes_from(p, net),
        _ => Vec::new(),
    }
}

/// The same of a network, for what may be in no subnetwork of the state. A Cloud SQL instance is on the network too and
/// has no such way, so each is `uncertain(...)`.
pub(super) fn routes_of_network(p: &Pass<'_>, net: &Resource) -> Vec<RouteEntry> {
    if !has_loose(p, net) {
        return Vec::new();
    }
    let all = routes_from(p, Net::Held(net)).into_iter();
    let may = |e: RouteEntry| RouteEntry {
        unread: !e.drop,
        ..e
    };
    all.map(may).collect()
}

/// The networks of the state that `net` is peered with.
pub(super) fn peers<'p>(peerings: &'p [Peering<'_>], net: &Address) -> Vec<&'p Address> {
    let mut out = Vec::new();
    for peering in peerings {
        let [Net::Held(a), Net::Held(b)] = peering.sides.each_ref().map(|s| s.0) else {
            continue;
        };
        if a.address == *net {
            out.push(&b.address);
        } else if b.address == *net {
            out.push(&a.address);
        }
    }
    out
}

/// One link for the resources of both networks.
pub(super) fn peering(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let gcp = p.gcp;
    for (key, what) in [
        ("import_custom_routes", "imports"),
        ("export_custom_routes", "exports"),
    ] {
        if flag(p.ids, r, key) == Some(true) {
            p.note(format!(
                "{}: it {what} custom routes, which are not read: what is behind a VPN, an interconnect or a static \
                 route of the peer is not seen as reached",
                r.address
            ));
        }
    }
    let Some(found) = gcp.peerings.iter().find(|f| std::ptr::eq(f.of, r)) else {
        return Ok(());
    };
    if !found.is_sure {
        p.note(format!(
            "{}: the state does not show that both networks have set it up, so its routes are `uncertain(...)`: \
             an attacker goes by it, and no flow does; an override of the routes settles it",
            r.address
        ));
    }
    let mut ends = Vec::new();
    for (net, _) in &found.sides {
        ends.push(match net {
            Net::Held(n) => Target::Resource(n.address.clone()),
            Net::Outside(id) => {
                outside(p, id);
                Target::Foreign(id.to_string())
            }
        });
    }
    p.declare(
        r,
        Ty::Link,
        vec![Field::Type("peering"), Field::Between(ends)],
    );
    Ok(())
}
