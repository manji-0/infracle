//! The route tables of a Transit Gateway (docs/tgw-route-tables.md, P41).
//!
//! A Transit Gateway whose default route table is proven to connect every attachment to every
//! other stays one component ([`Form::Proven`], docs/terraform.md#route-rules). One with route
//! tables, routes, associations or propagations of its own, or whose default-table flags are not
//! all on, is written in the network form: the gateway a `Network`, each route table a `Network`
//! `partOf` it, each VPC attachment a `Link` `partOf` it, all copied per zone. [`analyze`] reads
//! what the state says of the tables once; [`declare`] writes them, and [`subnet_routes`] the
//! routes of a subnet that names the gateway.

use super::build::{base_name, Ids, Pass};
use super::registry::{on_gateway, onward, Onward};
use super::skeleton::{Field, Identity, Preset, RouteEntry, RouteKey, Target, Ty};
use super::state::{Address, Resource};
use std::collections::BTreeSet;

/// An IPv4 prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct V4 {
    addr: u32,
    len: u8,
}

impl V4 {
    pub(super) const EVERYTHING: V4 = V4 { addr: 0, len: 0 };

    pub(super) fn parse(text: &str) -> Option<V4> {
        let (ip, len) = text.split_once('/')?;
        let len: u8 = len.parse().ok()?;
        if len > 32 {
            return None;
        }
        let octets: Vec<u8> = ip
            .split('.')
            .map(|o| o.parse().ok())
            .collect::<Option<_>>()?;
        let [a, b, c, d] = octets[..] else {
            return None;
        };
        let addr = u32::from_be_bytes([a, b, c, d]);
        Some(V4 {
            addr: addr & mask(len),
            len,
        })
    }

    /// Whether it is `0.0.0.0/0`.
    pub(super) fn is_everything(self) -> bool {
        self.len == 0
    }

    /// The longest of the prefixes `table` that has every address of `net`, with what is beside it.
    pub(super) fn longest<T>(table: impl Iterator<Item = (V4, T)>, net: V4) -> Option<(V4, T)> {
        table
            .filter(|(r, _)| r.covers(net))
            .max_by_key(|(r, _)| r.len)
    }

    /// Every address of `other` is in `self`.
    pub(super) fn covers(self, other: V4) -> bool {
        self.len <= other.len && other.addr & mask(self.len) == self.addr
    }
}

impl std::fmt::Display for V4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", std::net::Ipv4Addr::from(self.addr), self.len)
    }
}

fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len)
    }
}

/// How the import writes a Transit Gateway.
pub(super) enum Form<'a> {
    /// The plain default route table connects every attachment to every other: one component
    /// that routes name.
    Proven,
    /// The network form is called for, but the state cannot say where a packet goes: the
    /// component form, and no route names it.
    Blocked(String),
    Network(Tables<'a>),
}

/// What a route table entry does with a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
enum To {
    /// Sends it to this VPC attachment, by its index.
    Att(usize),
    /// A blackhole.
    Drop,
    /// Sends it somewhere the import does not write; the reason is in a note. An attacker may go there.
    Unwritable,
}

struct Entry {
    net: V4,
    /// A static route; else a propagated one.
    fixed: bool,
    to: To,
}

impl Entry {
    /// Whether it decides before a propagated route of the length `len` for the same addresses.
    fn beats(&self, len: u8) -> bool {
        self.net.len > len || (self.fixed && self.net.len == len)
    }
}

enum Which<'a> {
    /// The default route table, which the gateway resource makes.
    Default,
    Resource(&'a Resource),
}

struct Table<'a> {
    which: Which<'a>,
    entries: Vec<Entry>,
}

struct Att<'a> {
    resource: &'a Resource,
    vpc: &'a Resource,
    /// The attachment's subnets in the state, with their zones.
    subnets: Vec<(&'a Resource, &'a str)>,
    /// `appliance_mode_support = "enable"`: no zone affinity, one declaration.
    appliance: bool,
    /// The route table it is associated with.
    table: usize,
}

impl Att<'_> {
    fn zones(&self) -> BTreeSet<&str> {
        self.subnets.iter().map(|(_, z)| *z).collect()
    }

    /// Its declarations: one per zone, or one with no zone in appliance mode.
    fn copies(&self) -> Vec<Identity> {
        if self.appliance {
            return vec![self.copy(None)];
        }
        self.zones()
            .into_iter()
            .map(|z| self.copy(Some(z)))
            .collect()
    }

    fn copy(&self, zone: Option<&str>) -> Identity {
        Identity::Copy {
            of: self.resource.address.clone(),
            zone: zone.map(str::to_string),
        }
    }

    /// What a packet in a table copy for `zone` goes through to reach this attachment: its copy
    /// for the zone, or every copy when it has no subnet there (AWS picks one).
    fn hops_from(&self, zone: &str) -> Vec<Identity> {
        if !self.appliance && self.zones().contains(zone) {
            vec![self.copy(Some(zone))]
        } else {
            self.copies()
        }
    }
}

/// The route tables of a Transit Gateway in the network form, as the state gives them.
pub(super) struct Tables<'a> {
    gateway: &'a Resource,
    atts: Vec<Att<'a>>,
    tables: Vec<Table<'a>>,
}

const ROUTE: &str = "aws_ec2_transit_gateway_route";
const TABLE: &str = "aws_ec2_transit_gateway_route_table";
const ASSOCIATION: &str = "aws_ec2_transit_gateway_route_table_association";
const PROPAGATION: &str = "aws_ec2_transit_gateway_route_table_propagation";

/// Reads how the state routes through the Transit Gateway `gateway`, whose VPC attachments are
/// `attachments`. Notes on routes the import cannot write go into `notes`.
pub(super) fn analyze<'a>(
    ids: &Ids<'a>,
    gateway: &'a Resource,
    attachments: &[&'a Resource],
    notes: &mut Vec<String>,
) -> Form<'a> {
    let id = gateway.id();
    let enabled = |attr: &str| gateway.attrs.text(attr) == Some("enable");
    let flagged = |a: &Resource, attr: &str| a.attrs.flag(attr) == Some(true);
    let flags_on = enabled("default_route_table_association")
        && enabled("default_route_table_propagation")
        && attachments.iter().all(|a| {
            flagged(a, "transit_gateway_default_route_table_association")
                && flagged(a, "transit_gateway_default_route_table_propagation")
        });

    let own_tables: Vec<&'a Resource> = ids
        .of_type(TABLE)
        .iter()
        .copied()
        .filter(|t| {
            t.attrs.text("transit_gateway_id").is_some() && t.attrs.text("transit_gateway_id") == id
        })
        .collect();
    let default_exists =
        enabled("default_route_table_association") || enabled("default_route_table_propagation");
    let default_ids: Vec<&str> = [
        "association_default_route_table_id",
        "propagation_default_route_table_id",
    ]
    .iter()
    .filter_map(|a| gateway.attrs.text(a))
    .collect();
    let mut tables: Vec<Table<'a>> = Vec::new();
    if default_exists {
        tables.push(Table {
            which: Which::Default,
            entries: Vec::new(),
        });
    }
    for t in &own_tables {
        tables.push(Table {
            which: Which::Resource(t),
            entries: Vec::new(),
        });
    }
    let offset = usize::from(default_exists);
    let table_of = |tid: Option<&str>| -> Option<usize> {
        let tid = tid?;
        if let Some(i) = own_tables.iter().position(|t| t.id() == Some(tid)) {
            return Some(offset + i);
        }
        (default_exists && default_ids.contains(&tid)).then_some(0)
    };
    // The attachments of the gateway the state shows: its VPC attachments and the VPN
    // connections that end on it.
    let mut att_ids: BTreeSet<&str> = attachments.iter().filter_map(|a| a.id()).collect();
    for c in ids.of_type("aws_vpn_connection") {
        if id.is_some() && c.attrs.text("transit_gateway_id") == id {
            att_ids.extend(c.attrs.text("transit_gateway_attachment_id"));
        }
    }
    let own = |r: &Resource| {
        table_of(r.attrs.text("transit_gateway_route_table_id")).is_some()
            || r.attrs
                .text("transit_gateway_attachment_id")
                .is_some_and(|a| att_ids.contains(a))
    };
    let routes: Vec<&'a Resource> = ids
        .of_type(ROUTE)
        .iter()
        .copied()
        .filter(|r| own(r))
        .collect();
    let associations: Vec<&'a Resource> = ids
        .of_type(ASSOCIATION)
        .iter()
        .copied()
        .filter(|r| own(r))
        .collect();
    let propagations: Vec<&'a Resource> = ids
        .of_type(PROPAGATION)
        .iter()
        .copied()
        .filter(|r| own(r))
        .collect();
    let custom = !own_tables.is_empty()
        || !routes.is_empty()
        || !associations.is_empty()
        || !propagations.is_empty();
    if !custom && flags_on {
        return Form::Proven;
    }

    // A route, an association or a propagation of the gateway's that names a table the state
    // does not have: where its packets go cannot be read.
    for r in routes.iter().chain(&associations).chain(&propagations) {
        let tid = r.attrs.text("transit_gateway_route_table_id");
        if table_of(tid).is_none() {
            return Form::Blocked(format!(
                "{} names the route table {}, which is not in the state",
                r.address,
                tid.unwrap_or("(none)")
            ));
        }
    }

    let mut atts: Vec<Att<'a>> = Vec::new();
    for a in attachments {
        let vpc = a
            .attrs
            .text("vpc_id")
            .and_then(|v| ids.by_id(v))
            .filter(|v| v.tf_type == "aws_vpc");
        let Some(vpc) = vpc else {
            return Form::Blocked(format!("{}: its VPC is not in the state", a.address));
        };
        let subnets: Vec<(&'a Resource, &'a str)> = a
            .attrs
            .texts("subnet_ids")
            .into_iter()
            .filter_map(|s| ids.by_id(s))
            .filter(|s| s.tf_type == "aws_subnet")
            .filter_map(|s| Some((s, s.attrs.text("availability_zone")?)))
            .collect();
        // By zone, so the copies and an appliance attachment's landings read in zone order.
        let mut subnets = subnets;
        subnets.sort_by_key(|(_, z)| *z);
        if subnets.is_empty() {
            return Form::Blocked(format!(
                "{}: none of its subnets is in the state",
                a.address
            ));
        }
        let mut associated: BTreeSet<usize> = associations
            .iter()
            .filter(|r| r.attrs.text("transit_gateway_attachment_id") == a.id() && a.id().is_some())
            .filter_map(|r| table_of(r.attrs.text("transit_gateway_route_table_id")))
            .collect();
        if enabled("default_route_table_association")
            && flagged(a, "transit_gateway_default_route_table_association")
        {
            associated.insert(0);
        }
        let table = match associated.iter().collect::<Vec<_>>()[..] {
            [only] => *only,
            [] => return Form::Blocked(format!("{} is associated with no route table", a.address)),
            _ => {
                return Form::Blocked(format!(
                    "{} is associated with more than one route table",
                    a.address
                ))
            }
        };
        atts.push(Att {
            resource: a,
            vpc,
            subnets,
            appliance: a.attrs.text("appliance_mode_support") == Some("enable"),
            table,
        });
    }
    let att_of = |aid: Option<&str>| {
        aid.and_then(|aid| atts.iter().position(|a| a.resource.id() == Some(aid)))
    };
    let vpc_cidr = |i: usize| atts[i].vpc.attrs.text("cidr_block").and_then(V4::parse);

    for r in &routes {
        let t = table_of(r.attrs.text("transit_gateway_route_table_id")).expect("checked above");
        let Some(cidr) = r.attrs.text("destination_cidr_block") else {
            notes.push(format!(
                "{}: only an IPv4 destination maps to a key; the route is not modeled",
                r.address
            ));
            continue;
        };
        let Some(net) = V4::parse(cidr) else {
            notes.push(format!(
                "{}: {cidr} is not an IPv4 CIDR; the route is not modeled",
                r.address
            ));
            continue;
        };
        let to = if r.attrs.flag("blackhole") == Some(true) {
            To::Drop
        } else {
            let aid = r.attrs.text("transit_gateway_attachment_id");
            match att_of(aid) {
                Some(i) => To::Att(i),
                None => {
                    notes.push(format!(
                        "{}: {cidr} -> {}: an attachment the import does not model; no flow goes \
                         to a network it is the longest prefix for",
                        r.address,
                        aid.unwrap_or("(no attachment)")
                    ));
                    To::Unwritable
                }
            }
        };
        tables[t].entries.push(Entry {
            net,
            fixed: true,
            to,
        });
    }
    let mut propagated: Vec<(usize, usize, Option<&Address>)> = Vec::new();
    for r in &propagations {
        let t = table_of(r.attrs.text("transit_gateway_route_table_id")).expect("checked above");
        let aid = r.attrs.text("transit_gateway_attachment_id");
        match att_of(aid) {
            Some(i) => propagated.push((t, i, Some(&r.address))),
            None => notes.push(format!(
                "{}: routes propagated from {} are not in the state",
                r.address,
                aid.unwrap_or("(no attachment)")
            )),
        }
    }
    if enabled("default_route_table_propagation") {
        for (i, a) in atts.iter().enumerate() {
            if flagged(
                a.resource,
                "transit_gateway_default_route_table_propagation",
            ) {
                propagated.push((0, i, None));
            }
        }
    }
    for (t, i, by) in propagated {
        match vpc_cidr(i) {
            Some(net) => tables[t].entries.push(Entry {
                net,
                fixed: false,
                to: To::Att(i),
            }),
            None => notes.push(format!(
                "{}: the VPC {} has no IPv4 cidr_block in the state; its propagated route is not \
                 modeled",
                by.unwrap_or(&atts[i].resource.address),
                atts[i].vpc.address
            )),
        }
    }
    Form::Network(Tables {
        gateway,
        atts,
        tables,
    })
}

/// A network a table can name as a key, with its CIDR and the key network it is part of.
struct Keyable {
    key: RouteKey,
    net: V4,
    parent: Option<usize>,
    /// How notes name it.
    shown: String,
    /// The state does not hold the attachment that leads there, which may propagate a route of this length to any table.
    unshown: Option<u8>,
}

/// What a table does with a packet bound for a network or for every destination.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Decision {
    None,
    Hop(usize),
    Drop,
    /// Somewhere that the import does not write.
    Unread,
}

/// The entry that decides for `net`: among those whose prefix covers it, the longest; a static
/// route before a propagated one. `Err` when two that tie send it to different places.
fn longest(entries: &[Entry], net: V4) -> Result<Option<&Entry>, ()> {
    let covering: Vec<&Entry> = entries.iter().filter(|e| e.net.covers(net)).collect();
    let Some(len) = covering.iter().map(|e| e.net.len).max() else {
        return Ok(None);
    };
    let top: Vec<&Entry> = covering.into_iter().filter(|e| e.net.len == len).collect();
    let fixed: Vec<&Entry> = top.iter().copied().filter(|e| e.fixed).collect();
    let best = if fixed.is_empty() { top } else { fixed };
    if best.iter().any(|e| e.to != best[0].to) {
        return Err(());
    }
    Ok(Some(best[0]))
}

fn decision(to: &To) -> Decision {
    match to {
        To::Att(i) => Decision::Hop(*i),
        To::Drop => Decision::Drop,
        To::Unwritable => Decision::Unread,
    }
}

/// The name the copy for `zone` gets: the base, and the zone's last letter in upper case.
fn suffixed(base: &str, zone: Option<&str>) -> String {
    match zone.and_then(|z| z.chars().last()) {
        Some(c) => format!("{base}{}", c.to_ascii_uppercase()),
        None => base.to_string(),
    }
}

/// Declares the gateway, its route tables and its VPC attachments in the network form.
pub(super) fn declare(
    p: &mut Pass<'_>,
    r: &Resource,
    t: &Tables<'_>,
    region: super::skeleton::Place,
    multi_az: bool,
) {
    let preset = if multi_az {
        Preset::TransitGatewayMultiAzNetwork
    } else {
        Preset::TransitGatewayNetwork
    };
    let gateway_name = p.declare(r, Ty::Preset(preset), vec![Field::In(vec![region])]);
    let gateway = &t.gateway.address;

    // The networks a table can name: the attached VPCs and their subnets, and the destinations
    // behind a VPN gateway.
    let mut keyable: Vec<Keyable> = Vec::new();
    let mut vpcs: Vec<&Resource> = Vec::new();
    for a in &t.atts {
        if !vpcs.iter().any(|v| std::ptr::eq(*v, a.vpc)) {
            vpcs.push(a.vpc);
        }
    }
    for vpc in vpcs {
        let Some(net) = vpc.attrs.text("cidr_block").and_then(V4::parse) else {
            continue;
        };
        let at = keyable.len();
        keyable.push(Keyable {
            key: RouteKey::Network(vpc.address.clone()),
            net,
            parent: None,
            shown: vpc.address.to_string(),
            unshown: None,
        });
        for s in p.ids.of_type("aws_subnet") {
            if s.attrs.text("vpc_id").is_some() && s.attrs.text("vpc_id") == vpc.id() {
                if let Some(net) = s.attrs.text("cidr_block").and_then(V4::parse) {
                    keyable.push(Keyable {
                        key: RouteKey::Network(s.address.clone()),
                        net,
                        parent: Some(at),
                        shown: s.address.to_string(),
                        unshown: None,
                    });
                }
            }
        }
    }
    for (far, cidr) in p.cidr_keys().to_vec() {
        if let Some(net) = V4::parse(&cidr) {
            keyable.push(Keyable {
                key: RouteKey::Cidr {
                    far: far.clone(),
                    cidr: cidr.clone(),
                },
                net,
                parent: None,
                shown: format!("{cidr} behind {far}"),
                unshown: None,
            });
        }
    }
    let on = match t.gateway.id() {
        Some(id) => on_gateway(Onward::TransitGateway, id, p),
        None => Vec::new().into(),
    };
    for vpc in without_attachment(p.ids, t.gateway.id().unwrap_or_default(), &on) {
        p.note(format!(
            "{gateway}: {} sends to it, and the state does not hold its attachment: an attacker may get there by each \
             table of the gateway, and no flow does",
            vpc.id
        ));
        let held = vpc.held.as_ref();
        // No route is longer than that of a VPC whose addresses the state does not show.
        let len = held.and_then(|(_, net)| *net).map_or(33, |net| net.len);
        let keyed = |address: &Address, net: V4, parent| Keyable {
            key: RouteKey::Network(address.clone()),
            net,
            parent,
            shown: address.to_string(),
            unshown: Some(len),
        };
        let whole = held.and_then(|(a, net)| Some(keyed(a, (*net)?, None)));
        let parent = whole.is_some().then_some(keyable.len());
        keyable.extend(whole);
        let inside = vpc.subnets.iter();
        keyable.extend(inside.map(|(a, net)| keyed(a, *net, parent)));
    }

    let zones_of_table = |ti: usize| -> BTreeSet<&str> {
        t.atts
            .iter()
            .filter(|a| a.table == ti)
            .flat_map(|a| a.zones())
            .collect()
    };
    let table_copy = |ti: usize, zone: &str| -> Identity {
        match t.tables[ti].which {
            Which::Default => Identity::DefaultTable {
                gateway: gateway.clone(),
                zone: zone.to_string(),
            },
            Which::Resource(res) => Identity::Copy {
                of: res.address.clone(),
                zone: Some(zone.to_string()),
            },
        }
    };

    for (ti, table) in t.tables.iter().enumerate() {
        let shown = match table.which {
            Which::Default => format!("{gateway} (default route table)"),
            Which::Resource(res) => res.address.to_string(),
        };
        let zones = zones_of_table(ti);
        if zones.is_empty() {
            p.note(format!(
                "{shown}: no attachment is associated with it, so no packet is looked up in it; \
                 it is not written"
            ));
            continue;
        }
        // The decision for every destination, then for each network a key can name.
        let mut dropped: Vec<String> = Vec::new();
        let any = V4 { addr: 0, len: 0 };
        let default = match longest(&table.entries, any) {
            Ok(Some(e)) if e.net.len == 0 => decision(&e.to),
            Ok(_) => Decision::None,
            Err(()) => {
                dropped.push(
                    "every destination: two routes of 0.0.0.0/0 go to different attachments".into(),
                );
                Decision::Unread
            }
        };
        let mut decided: Vec<Decision> = Vec::new();
        for (ki, k) in keyable.iter().enumerate() {
            let mut d = match longest(&table.entries, k.net) {
                Ok(e)
                    if k.unshown
                        .is_some_and(|len| !e.is_some_and(|e| e.beats(len))) =>
                {
                    Decision::Unread
                }
                Ok(Some(e)) => {
                    if e.to == To::Unwritable {
                        dropped.push(format!("{}: its longest prefix goes to an attachment the import does not model", k.shown));
                    }
                    decision(&e.to)
                }
                Ok(None) => Decision::None,
                Err(()) => {
                    dropped.push(format!(
                        "{}: two routes of one prefix go to different attachments",
                        k.shown
                    ));
                    Decision::Unread
                }
            };
            // A route inside the network that no network part of it stands for, and that sends
            // elsewhere: part of the network goes another way, which no key can say.
            let partial = table.entries.iter().any(|e| {
                k.net.covers(e.net)
                    && e.net != k.net
                    && decision(&e.to) != d
                    && !keyable.iter().enumerate().any(|(di, dk)| {
                        di != ki && descends(&keyable, di, ki) && dk.net.covers(e.net)
                    })
            });
            if partial && d != Decision::Unread {
                dropped.push(format!("{}: a route covers only part of it", k.shown));
                d = Decision::Unread;
            }
            decided.push(d);
        }
        for why in dropped {
            p.note(format!(
                "{shown}: {why}; no flow goes there, and an attacker may"
            ));
        }
        let is_open = default == Decision::Unread || decided.contains(&Decision::Unread);
        let beyond = t.gateway.id().filter(|_| is_open);
        let beyond = beyond.map(|id| onward(t.gateway, Onward::TransitGateway, id, p));

        let label_zone = |z: &str| match table.which {
            Which::Default => format!("{gateway} default route table ({z})"),
            Which::Resource(res) => format!("{} ({z})", res.address),
        };
        let base = match table.which {
            Which::Default => format!("{}DefaultTable", gateway_name.as_str()),
            Which::Resource(res) => base_name(res),
        };
        for zone in &zones {
            let hops = |d: &Decision| -> Option<RouteEntry> {
                match d {
                    Decision::None => None,
                    Decision::Drop => Some(RouteEntry {
                        key: RouteKey::Default,
                        hops: Vec::new(),
                        drop: true,
                        may_add: Vec::new(),
                        unread: false,
                    }),
                    Decision::Unread => Some(RouteEntry {
                        key: RouteKey::Default,
                        hops: beyond.iter().cloned().collect(),
                        drop: false,
                        may_add: Vec::new(),
                        unread: true,
                    }),
                    Decision::Hop(i) => Some(RouteEntry {
                        key: RouteKey::Default,
                        hops: t.atts[*i].hops_from(zone),
                        drop: false,
                        may_add: Vec::new(),
                        unread: false,
                    }),
                }
            };
            let mut entries: Vec<RouteEntry> = Vec::new();
            entries.extend(hops(&default));
            for (ki, k) in keyable.iter().enumerate() {
                let inherited = match k.parent {
                    Some(pi) => &decided[pi],
                    None => &default,
                };
                if decided[ki] == *inherited {
                    continue;
                }
                if let Some(mut e) = hops(&decided[ki]) {
                    e.key = k.key.clone();
                    entries.push(e);
                }
            }
            let mut fields = vec![Field::PartOf(gateway.clone())];
            if !entries.is_empty() {
                fields.push(Field::Routes(entries));
            }
            p.declare_identity(
                table_copy(ti, zone),
                suffixed(&base, Some(zone)),
                Ty::Network,
                label_zone(zone),
                fields,
            );
        }
    }

    for a in &t.atts {
        let table_zones = zones_of_table(a.table);
        let lands = |zone: Option<&str>| -> Vec<Identity> {
            let mut out: Vec<Identity> = match zone {
                Some(z) => vec![table_copy(a.table, z)],
                None => table_zones.iter().map(|z| table_copy(a.table, z)).collect(),
            };
            out.extend(
                a.subnets
                    .iter()
                    .filter(|(_, z)| zone.is_none_or(|zone| zone == *z))
                    .map(|(s, _)| Identity::Resource(s.address.clone())),
            );
            out
        };
        let base = base_name(a.resource);
        let copies: Vec<Option<&str>> = if a.appliance {
            vec![None]
        } else {
            a.zones().into_iter().map(Some).collect()
        };
        for zone in copies {
            let label = match zone {
                Some(z) => format!("{} ({z})", a.resource.address),
                None => a.resource.address.to_string(),
            };
            p.declare_identity(
                a.copy(zone),
                suffixed(&base, zone),
                Ty::Link,
                label,
                vec![
                    Field::Type("attachment"),
                    Field::PartOf(gateway.clone()),
                    Field::Between(vec![
                        Target::Resource(a.vpc.address.clone()),
                        Target::Resource(gateway.clone()),
                    ]),
                    Field::EntersAt(lands(zone)),
                ],
            );
        }
    }
}

/// Whether the keyable network `d` is part of `k`, through its parents.
fn descends(keyable: &[Keyable], d: usize, k: usize) -> bool {
    let mut at = keyable[d].parent;
    while let Some(p) = at {
        if p == k {
            return true;
        }
        at = keyable[p].parent;
    }
    false
}

/// Those of `on`, the VPCs on the Transit Gateway `id`, whose attachment the state does not hold: their routes show that
/// there is one.
pub(super) fn without_attachment<'v>(
    ids: &Ids<'_>,
    id: &str,
    on: &'v [OnGateway],
) -> impl Iterator<Item = &'v OnGateway> {
    let links = ids.of_type("aws_ec2_transit_gateway_vpc_attachment").iter();
    let links = links.filter(|a| a.attrs.text("transit_gateway_id") == Some(id));
    let held: BTreeSet<String> = links
        .filter_map(|a| a.attrs.text("vpc_id").map(str::to_string))
        .collect();
    on.iter().filter(move |v| !held.contains(&v.id))
}

/// A VPC on a Transit Gateway, with what a route can name in it.
#[derive(Clone, Debug)]
pub(super) struct OnGateway {
    pub id: String,
    /// Its address and its addresses, where the state holds it.
    held: Option<(Address, Option<V4>)>,
    subnets: Vec<(Address, V4)>,
}

impl OnGateway {
    /// Its address and its addresses, where the state holds both.
    pub(super) fn addresses(&self) -> Option<(Address, V4)> {
        let (address, net) = self.held.as_ref()?;
        Some((address.clone(), (*net)?))
    }

    pub(super) fn subnets(&self) -> &[(Address, V4)] {
        &self.subnets
    }

    /// Those of the VPCs `vpcs` that the state holds, or of which it holds a subnet, once each.
    pub(super) fn each<'i>(ids: &Ids<'_>, vpcs: impl Iterator<Item = &'i str>) -> Vec<OnGateway> {
        let net = |r: &Resource| r.attrs.text("cidr_block").and_then(V4::parse);
        let mut out: Vec<OnGateway> = Vec::new();
        for id in vpcs {
            if out.iter().any(|v| v.id == id) {
                continue;
            }
            let held = ids.by_id(id).filter(|v| v.tf_type == "aws_vpc");
            let inside = ids.of_type("aws_subnet").iter();
            let mut inside = inside
                .filter(|s| s.attrs.text("vpc_id") == Some(id))
                .peekable();
            if held.is_none() && inside.peek().is_none() {
                continue;
            }
            out.push(OnGateway {
                id: id.to_string(),
                held: held.map(|v| (v.address.clone(), net(v))),
                subnets: inside
                    .filter_map(|s| Some((s.address.clone(), net(s)?)))
                    .collect(),
            });
        }
        out
    }
}

/// What the route to `net`, one of `routes` of a table in the VPC `own`, decides by longest prefix: `default` for
/// `0.0.0.0/0`, and each of `vpcs` and their subnets that no broader key of the same gateway says. And whether it decides
/// for any network, even where a broader key already says the same. `routes` has whether each goes to that gateway, and
/// `by_default` whether `default` may be a key of it.
pub(super) fn keys_of(
    own: Option<&str>,
    net: V4,
    routes: &[(V4, bool)],
    vpcs: &[OnGateway],
    by_default: bool,
) -> (Vec<RouteKey>, bool) {
    // Whether the longest prefix of `n` goes to the gateway, and is this route.
    let via = |n: V4| -> (bool, bool) {
        let covering = routes.iter().filter(|(r, _)| r.covers(n));
        match covering.max_by_key(|(r, _)| r.len) {
            Some((r, to_gateway)) => (*to_gateway, *to_gateway && *r == net),
            None => (false, false),
        }
    };
    let mut keys: Vec<RouteKey> = Vec::new();
    if by_default && net.len == 0 {
        keys.push(RouteKey::Default);
    }
    let default_via = by_default && routes.iter().any(|(r, g)| r.len == 0 && *g);
    let mut decides = net.len == 0;
    for vpc in vpcs.iter().filter(|v| Some(v.id.as_str()) != own) {
        let vpc_via = match &vpc.held {
            Some((address, net)) => {
                let Some((vpc_via, vpc_mine)) = net.map(via) else {
                    continue;
                };
                decides |= vpc_mine;
                if vpc_mine && !default_via {
                    keys.push(RouteKey::Network(address.clone()));
                }
                vpc_via
            }
            None => default_via,
        };
        for (address, net) in &vpc.subnets {
            let (_, mine) = via(*net);
            decides |= mine;
            if mine && !vpc_via {
                keys.push(RouteKey::Network(address.clone()));
            }
        }
    }
    (keys, decides)
}

/// The IPv4 routes `table` of `subnet`, with the local route of its VPC, and whether each goes to `gateway`.
pub(super) fn routes_by(
    ids: &Ids<'_>,
    subnet: &Resource,
    gateway: &Resource,
    table: &[(&str, Option<&str>)],
) -> Vec<(V4, bool)> {
    let own = subnet.attrs.text("vpc_id").and_then(|v| ids.by_id(v));
    let local = own
        .and_then(|v| v.attrs.text("cidr_block"))
        .and_then(V4::parse);
    table
        .iter()
        .filter_map(|(c, to)| Some((V4::parse(c)?, to.is_some() && *to == gateway.id())))
        .chain(local.map(|net| (net, false)))
        .collect()
}

/// The entries of the route table of `subnet` for its route `cidr -> gateway` when the gateway
/// is in the network form: by longest prefix among the table's routes `table` (the local route
/// of the subnet's VPC included), a key for each network of another attached VPC the route is the
/// longest prefix for, and `default` for `0.0.0.0/0`. The hop is the subnet's VPC's attachment
/// copy for its zone.
pub(super) fn subnet_routes(
    p: &mut Pass<'_>,
    subnet: &Resource,
    cidr: &str,
    target: &Resource,
    t: &Tables<'_>,
    table: &[(&str, Option<&str>)],
) -> Vec<RouteEntry> {
    let skipped = |p: &mut Pass<'_>, why: String| {
        p.note(format!(
            "{}: route {cidr} -> {}: {why}",
            subnet.address, target.address
        ))
    };
    let Some(net) = V4::parse(cidr) else {
        skipped(p, "not an IPv4 CIDR".into());
        return Vec::new();
    };
    let own = subnet.attrs.text("vpc_id");
    let ids = p.ids;
    let routes = routes_by(ids, subnet, target, table);
    let gateway_id = target.id();
    let vpcs = match gateway_id {
        Some(id) => on_gateway(Onward::TransitGateway, id, p),
        None => Vec::new().into(),
    };
    let (keys, decides) = keys_of(own, net, &routes, &vpcs, true);
    if keys.is_empty() {
        if decides {
            return Vec::new();
        }
        skipped(
            p,
            format!(
                "{cidr} is the longest prefix of no network of another attached VPC in the state"
            ),
        );
        return Vec::new();
    }
    // The hop: the subnet's VPC's attachment copy for its zone.
    let zone = subnet.attrs.text("availability_zone");
    let hops = match t.atts.iter().find(|a| own.is_some() && a.vpc.id() == own) {
        None => {
            skipped(p, "the subnet's VPC has no attachment".into());
            Vec::new()
        }
        // Only a subnet in a zone the attachment has a subnet in reaches the gateway, in
        // appliance mode too: that mode only chooses the destination's zone.
        Some(a) => match zone.filter(|z| a.zones().contains(z)) {
            Some(_) if a.appliance => a.copies(),
            Some(z) => vec![a.copy(Some(z))],
            None => {
                skipped(
                    p,
                    format!(
                        "no attachment subnet in {}, so traffic from this subnet cannot reach it",
                        zone.unwrap_or("its zone")
                    ),
                );
                Vec::new()
            }
        },
    };
    keys.into_iter()
        .map(|key| RouteEntry {
            key,
            hops: hops.clone(),
            drop: false,
            may_add: Vec::new(),
            unread: false,
        })
        .collect()
}
