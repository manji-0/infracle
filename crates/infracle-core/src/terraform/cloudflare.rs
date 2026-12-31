//! The rules for Cloudflare (docs/cloudflare.md, C2): a zone is a component and the role of its
//! edge; a load balancer and a proxied host name are roles that require the edge, whose members
//! are their origins. An origin is the declaration of the resource of the state with its
//! address, or a component of its own when the state has none or more than one.

use super::build::{camel, BuildError, Pass};
use super::skeleton::{
    Decl, DeclName, Field, Fulfil, Identity, Origin, Preset, Proof, Target, Ty, Wrap,
};
use super::state::{Attrs, Resource};
use crate::check::serves_without_two;

const ZONE: &str = "cloudflare_zone";
const POOL: &str = "cloudflare_load_balancer_pool";
const LOAD_BALANCER: &str = "cloudflare_load_balancer";
const RECORD: &str = "cloudflare_dns_record";

/// The record types Cloudflare proxies to an origin.
const PROXIED_TYPES: [&str; 3] = ["A", "AAAA", "CNAME"];

/// The resources an origin's address may name, and the attributes that hold their addresses
/// (docs/cloudflare.md, Origin resolution).
const ORIGIN_TYPES: [&str; 6] = [
    "aws_lb",
    "aws_instance",
    "aws_eip",
    "google_compute_global_forwarding_rule",
    "google_compute_forwarding_rule",
    "google_compute_instance",
];

/// A host name or an IP address as compared: lower case, without a trailing dot.
pub(super) fn normal(address: &str) -> String {
    address.strip_suffix('.').unwrap_or(address).to_lowercase()
}

/// The address `address` resolves to through the records of the state that Cloudflare does not
/// proxy: a proxied record or a pool origin that names a DNS-only record of the state reaches
/// what that record points to, not an origin outside the state (audit C8). A name only one
/// such record has is followed, up to a few steps; a name several records share is not.
fn through_dns_only(p: &mut Pass<'_>, owner: &Resource, address: &str) -> String {
    let mut at = address.to_string();
    let mut seen = vec![normal(&at)];
    for _ in 0..4 {
        let records: Vec<&Resource> = p
            .ids
            .of_type(RECORD)
            .iter()
            .copied()
            .filter(|r| {
                r.attrs.flag("proxied") != Some(true)
                    && r.attrs
                        .text("type")
                        .is_some_and(|t| PROXIED_TYPES.contains(&t))
                    && r.attrs
                        .text("name")
                        .is_some_and(|n| normal(n) == normal(&at))
            })
            .collect();
        let [record] = records.as_slice() else {
            break;
        };
        let Some(next) = record.attrs.text("content") else {
            break;
        };
        if seen.contains(&normal(next)) {
            break;
        }
        p.note(format!(
            "{}: {at} is the DNS-only record {}, so the origin is {next}",
            owner.address, record.address
        ));
        seen.push(normal(next));
        at = next.to_string();
    }
    at
}

/// An origin no resource of the state stands for, declared after every declaration of a
/// resource.
struct External {
    host: String,
    name: DeclName,
    roles: Vec<Identity>,
}

/// The origins outside the state, in the order they are found.
#[derive(Default)]
pub(super) struct Origins {
    list: Vec<External>,
}

impl Origins {
    pub(super) fn into_decls(self) -> Vec<Decl> {
        self.list
            .into_iter()
            .map(|o| Decl {
                name: o.name,
                ty: Ty::Component,
                label: o.host.clone(),
                identity: Identity::Origin(o.host.clone()),
                fields: vec![
                    Field::Type("origin"),
                    Field::Scope("external"),
                    Field::Attaches(vec![Target::Internet(Proof::Proven)]),
                    Field::Fulfils(
                        o.roles
                            .into_iter()
                            .map(|role| Fulfil {
                                role,
                                wrap: Wrap::Plain,
                            })
                            .collect(),
                    ),
                    Field::Address(o.host),
                ],
            })
            .collect()
    }
}

/// A zone is one component, typed by its plan, and the role of its edge, which the component
/// fulfils alone.
pub(super) fn zone(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let plan = r.attrs.block("plan").and_then(|b| b.text("legacy_id"));
    let mut fields = Vec::new();
    let ty = match plan {
        Some("business") => Ty::Preset(Preset::BusinessProxy),
        Some("enterprise") => Ty::Preset(Preset::EnterpriseProxy),
        other => {
            if other.is_none() {
                p.note(format!(
                    "{}: the state has no plan.legacy_id; the zone is a Component, with no SLA",
                    r.address
                ));
            }
            fields.push(Field::Type("cdn"));
            Ty::Component
        }
    };
    let edge = Identity::Edge(r.address.clone());
    fields.push(Field::Scope("global"));
    fields.push(Field::Attaches(vec![Target::Internet(Proof::Proven)]));
    fields.push(Field::Fulfils(vec![Fulfil {
        role: edge.clone(),
        wrap: Wrap::Plain,
    }]));
    p.use_internet();
    p.choose_among(r, Preset::PROXIES);
    let name = p.declare(r, ty, fields);
    p.declare_identity(
        edge,
        format!("{}Edge", name.as_str()),
        Ty::Role,
        format!("{} (edge)", r.address),
        vec![Field::Needs(1)],
    );
    Ok(())
}

/// The edge of the zone `owner` names by `zone_id`, with a note when the state has no such zone.
fn edge_of(p: &mut Pass<'_>, owner: &Resource) -> Option<Identity> {
    match p.resolve(owner, "zone_id", ZONE) {
        Some(zone) => Some(Identity::Edge(zone.address.clone())),
        None => {
            if owner.attrs.text("zone_id").is_none() {
                p.note(format!(
                    "{}: names no zone; the role requires no edge",
                    owner.address
                ));
            }
            None
        }
    }
}

/// The origins of a pool that may receive traffic: not disabled, and not of weight 0.
fn usable(pool: &Resource) -> Vec<&super::state::Attrs> {
    pool.attrs
        .blocks("origins")
        .into_iter()
        .filter(|o| o.flag("enabled") != Some(false) && o.int("weight") != Some(0))
        .collect()
}

/// A pool's `minimum_origins`; 1, the provider's default, when the state has none.
fn minimum(pool: &Resource) -> u32 {
    pool.attrs
        .int("minimum_origins")
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n >= 1)
        .unwrap_or(1)
}

/// A load balancer is the role of the origins of the pools it uses (docs/cloudflare.md,
/// Load balancer members).
pub(super) fn load_balancer(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    if r.attrs.flag("enabled") == Some(false) {
        p.note(format!(
            "{}: the load balancer is disabled, so it sends to no origin; no role",
            r.address
        ));
        return Ok(());
    }
    for attr in ["region_pools", "pop_pools", "country_pools"] {
        if r.attrs.block(attr).is_some_and(|b| !b.is_empty()) {
            p.note(format!(
                "{}: {attr} steer some clients only, so they are not counted",
                r.address
            ));
        }
    }
    let (default_ids, fallback_id) = match rules(r, p) {
        Some(pools) => pools,
        None => return Ok(()),
    };
    let defaults: Vec<&Resource> = default_ids
        .into_iter()
        .filter_map(|id| p.resolve_id(r, "default_pools", id, POOL))
        .collect();
    let fallback = fallback_id.and_then(|id| p.resolve_id(r, "fallback_pool", id, POOL));
    let mut used: Vec<&Resource> = Vec::new();
    for pool in defaults.into_iter().chain(fallback) {
        if pool.attrs.flag("enabled") != Some(false)
            && !used.iter().any(|u| u.address == pool.address)
        {
            used.push(pool);
        }
    }
    // The first pool used is the first of `default_pools` that is enabled, or the fallback.
    enum Choice {
        None,
        Unmonitored,
        Union,
        First,
    }
    let choice = if used.is_empty() {
        Choice::None
    } else if used.iter().any(|u| u.attrs.text("monitor").is_none()) {
        Choice::Unmonitored
    } else if used.len() == 1 || used.iter().all(|u| minimum(u) == 1) {
        Choice::Union
    } else {
        Choice::First
    };
    let counted: Vec<&Resource> = match choice {
        Choice::None => Vec::new(),
        Choice::Union => used.clone(),
        Choice::Unmonitored | Choice::First => vec![used[0]],
    };
    let role = Identity::Resource(r.address.clone());
    let mut members: Vec<Origin> = Vec::new();
    for pool in &counted {
        for o in usable(pool) {
            let Some(address) = o.text("address") else {
                p.note(format!("{}: an origin has no address", pool.address));
                continue;
            };
            let member = origin(p, pool, address, &role);
            if !members.contains(&member) {
                members.push(member);
            }
        }
    }
    let needs = match choice {
        Choice::None => {
            p.note(format!(
                "{}: no pool it sends to is enabled; the role has no member",
                r.address
            ));
            1
        }
        Choice::Unmonitored => {
            let bare = used
                .iter()
                .find(|u| u.attrs.text("monitor").is_none())
                .expect("a pool has no monitor");
            p.note(format!(
                "{}: {} has no monitor, so traffic is steered without health; only the first \
                 pool {} counts, and needs is the number of its origins",
                r.address, bare.address, used[0].address
            ));
            u32::try_from(members.len()).unwrap_or(u32::MAX).max(1)
        }
        // With one pool, the role is that pool. With more, each is healthy while one origin is.
        Choice::Union if used.len() == 1 => minimum(used[0]),
        Choice::Union => 1,
        Choice::First => {
            p.note(format!(
                "{}: a pool needs more than one origin, which a role cannot write across pools; \
                 only the first pool {} counts, so the other pools add no redundancy",
                r.address, used[0].address
            ));
            minimum(used[0])
        }
    };
    let mut fields = vec![Field::Needs(needs)];
    // Any origin of a pool does the same work. Said only where `check` would ask
    // (`QuorumUnstated`), so that no other generated file changes.
    if serves_without_two(needs, members.len()) {
        fields.push(Field::Interchangeable);
    }
    if let Some(edge) = edge_of(p, r) {
        fields.push(Field::Requires(vec![edge]));
    }
    fields.push(Field::Origins(members));
    p.declare(r, Ty::Role, fields);
    Ok(())
}

/// The pool ids every request of the load balancer `r` is steered by, `default_pools` and
/// `fallback_pool`, after its rules (docs/cloudflare.md, Load balancer rules); `None` when a rule
/// answers every request itself, and then the load balancer makes no role. Enabled rules apply in
/// the order of `priority`. A rule with an empty `condition` applies to every request: a
/// `fixed_response` answers it without a pool, and `overrides` of the pools replace the load
/// balancer's. Any other rule applies to some requests only and is not counted, with a note.
fn rules<'r>(r: &'r Resource, p: &mut Pass<'_>) -> Option<(Vec<&'r str>, Option<&'r str>)> {
    let mut defaults = r.attrs.texts("default_pools");
    let mut fallback = r.attrs.text("fallback_pool");
    let mut rules: Vec<&Attrs> = r
        .attrs
        .blocks("rules")
        .into_iter()
        .filter(|rule| rule.flag("disabled") != Some(true))
        .collect();
    rules.sort_by_key(|rule| rule.int("priority").unwrap_or(0));
    let mut overridden = false;
    for rule in rules {
        let name = rule.text("name").unwrap_or("(no name)");
        if let Some(condition) = rule.text("condition") {
            p.note(format!(
                "{}: rule {name} applies only to the requests that match `{condition}`, so it is \
                 not counted",
                r.address
            ));
            continue;
        }
        if rule.is_set("fixed_response") {
            p.note(format!(
                "{}: rule {name} answers every request with a fixed response, so the load \
                 balancer sends to no origin; no role",
                r.address
            ));
            return None;
        }
        let overrides = rule
            .block("overrides")
            .or_else(|| rule.blocks("overrides").into_iter().next());
        if let Some(o) = overrides {
            let pools = o.texts("default_pools");
            let pool = o.text("fallback_pool");
            if !pools.is_empty() || pool.is_some() {
                if overridden {
                    p.note(format!(
                        "{}: rule {name} overrides the pools again, and how two rules combine \
                         is not known; only the first is counted",
                        r.address
                    ));
                } else {
                    p.note(format!(
                        "{}: rule {name} overrides the pools of every request; its pools are \
                         counted",
                        r.address
                    ));
                    if !pools.is_empty() {
                        defaults = pools;
                    }
                    fallback = pool.or(fallback);
                    overridden = true;
                }
            }
            for attr in ["region_pools", "pop_pools", "country_pools"] {
                if o.block(attr).is_some_and(|b| !b.is_empty()) {
                    p.note(format!(
                        "{}: rule {name}'s {attr} steer some clients only, so they are not \
                         counted",
                        r.address
                    ));
                }
            }
        }
        if rule.flag("terminates") == Some(true) {
            break;
        }
    }
    Some((defaults, fallback))
}

/// Whether Cloudflare proxies the record to an origin.
fn proxies(record: &Resource) -> bool {
    record.attrs.flag("proxied") == Some(true)
        && record
            .attrs
            .text("type")
            .is_some_and(|t| PROXIED_TYPES.contains(&t))
}

/// Whether `r` is in the zone `zone` and has the host name `host`.
fn named(r: &Resource, zone: Option<&str>, host: &str) -> bool {
    r.attrs.text("zone_id") == zone && r.attrs.text("name").map(normal).as_deref() == Some(host)
}

/// The proxied records of one host name are one role, written by the first of them in the
/// state (docs/cloudflare.md, Proxied records). A host name a load balancer has is the
/// load balancer's.
pub(super) fn dns_record(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    if !proxies(r) {
        p.not_modeled(r);
        return Ok(());
    }
    let Some(name) = r.attrs.text("name") else {
        p.note(format!("{}: the record has no name; no role", r.address));
        return Ok(());
    };
    let host = normal(name);
    let zone = r.attrs.text("zone_id");
    let ids = p.ids;
    if let Some(lb) = ids
        .of_type(LOAD_BALANCER)
        .iter()
        .find(|lb| named(lb, zone, &host))
    {
        p.note(format!(
            "{}: {} has the host name {host} too and takes precedence; no role",
            r.address, lb.address
        ));
        return Ok(());
    }
    let group: Vec<&Resource> = ids
        .of_type(RECORD)
        .iter()
        .copied()
        .filter(|o| proxies(o) && named(o, zone, &host))
        .collect();
    // The first record of the host name writes the role; the others are in it.
    if group.first().map(|g| &g.address) != Some(&r.address) {
        return Ok(());
    }
    let role = Identity::Resource(r.address.clone());
    let mut members: Vec<Origin> = Vec::new();
    for record in &group {
        let Some(content) = record.attrs.text("content") else {
            p.note(format!("{}: the record has no content", record.address));
            continue;
        };
        let member = origin(p, record, content, &role);
        if !members.contains(&member) {
            members.push(member);
        }
    }
    // Cloudflare does not steer the records of a host name by health: any one failing fails
    // some requests.
    let needs = u32::try_from(members.len()).unwrap_or(u32::MAX).max(1);
    let mut fields = vec![Field::Needs(needs)];
    if let Some(edge) = edge_of(p, r) {
        fields.push(Field::Requires(vec![edge]));
    }
    fields.push(Field::Origins(members));
    let name = p.declare(r, Ty::Role, fields);
    for other in &group[1..] {
        p.note(format!(
            "{}: has the host name {host} of {}; {} stands for both",
            other.address,
            r.address,
            name.as_str()
        ));
    }
    Ok(())
}

pub(super) fn r2_bucket(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    p.declare(r, Ty::Preset(Preset::R2), vec![Field::Scope("global")]);
    Ok(())
}

/// The addresses a resource answers on, by the attributes of docs/cloudflare.md.
fn addresses_of(r: &Resource) -> Vec<&str> {
    match r.tf_type.as_str() {
        "aws_lb" => r.attrs.text("dns_name").into_iter().collect(),
        "aws_instance" => ["public_ip", "public_dns"]
            .iter()
            .filter_map(|a| r.attrs.text(a))
            .collect(),
        "aws_eip" => r.attrs.text("public_ip").into_iter().collect(),
        "google_compute_global_forwarding_rule" | "google_compute_forwarding_rule" => {
            r.attrs.text("ip_address").into_iter().collect()
        }
        "google_compute_instance" => r
            .attrs
            .blocks("network_interface")
            .into_iter()
            .flat_map(|nic| nic.blocks("access_config"))
            .filter_map(|c| c.text("nat_ip"))
            .collect(),
        _ => Vec::new(),
    }
}

/// The member an origin's address makes of `role`. When one resource of the state has the
/// address, its declaration fulfils the role; an elastic IP stands for the instance it is
/// associated with. Otherwise the origin is a component of its own, with a note.
fn origin(p: &mut Pass<'_>, owner: &Resource, address: &str, role: &Identity) -> Origin {
    let address = through_dns_only(p, owner, address);
    let host = normal(&address);
    let ids = p.ids;
    // The resources whose declarations the address names, and the elastic IPs that name none.
    let mut found: Vec<&Resource> = Vec::new();
    let mut loose: Vec<&Resource> = Vec::new();
    for r in ids.of_types(&ORIGIN_TYPES) {
        if !addresses_of(r).into_iter().any(|a| normal(a) == host) {
            continue;
        }
        let target = if r.tf_type == "aws_eip" {
            match r
                .attrs
                .text("instance")
                .and_then(|id| ids.by_id(id))
                .filter(|i| i.tf_type == "aws_instance")
            {
                Some(instance) => instance,
                None => {
                    loose.push(r);
                    continue;
                }
            }
        } else {
            r
        };
        if p.name_of(&target.address).is_some()
            && !found.iter().any(|f| f.address == target.address)
        {
            found.push(target);
        }
    }
    let why = match (found.as_slice(), loose.as_slice()) {
        ([one], []) => {
            p.add_fulfil(&one.address, role.clone());
            return Origin::Resource(one.address.clone());
        }
        ([], []) => "is no resource of the state".to_string(),
        ([], [eip]) => format!(
            "is the address of {}, which is associated with no instance of the state",
            eip.address
        ),
        _ => format!(
            "is the address of {}, so none of them is chosen",
            found
                .iter()
                .chain(&loose)
                .map(|r| r.address.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    if let Some(known) = p.origins.list.iter_mut().find(|o| o.host == host) {
        if !known.roles.contains(role) {
            known.roles.push(role.clone());
        }
        return Origin::External(host);
    }
    let name = p.claim(format!("CfOrigin{}", camel(&host)), &host);
    p.note(format!(
        "{}: origin {host} {why}; {} stands for it",
        owner.address,
        name.as_str()
    ));
    p.use_internet();
    p.origins.list.push(External {
        host: host.clone(),
        name,
        roles: vec![role.clone()],
    });
    Origin::External(host)
}

/// The zones' `forwardsTo` (docs/compromise.md, S2c generation): each zone forwards to the roles of
/// its proxied load balancers, then of its records, each in the order of the state. A role C2
/// did not make (a disabled load balancer, a record that is not proxied, a host name another
/// one took) is not forwarded to. Returns the notes, which follow those of S2b.
pub(super) fn relays(p: &mut Pass<'_>) -> Vec<String> {
    let ids = p.ids;
    let mut notes = Vec::new();
    let mut forwards: Vec<(&Resource, Vec<super::state::Address>)> =
        ids.of_type(ZONE).iter().map(|z| (*z, Vec::new())).collect();
    for kind in [LOAD_BALANCER, RECORD] {
        for r in ids.of_type(kind) {
            if p.index_of(&r.address).is_none() {
                continue;
            }
            let zone = r
                .attrs
                .text("zone_id")
                .and_then(|id| forwards.iter().position(|(z, _)| z.id() == Some(id)));
            let Some(zone) = zone else {
                notes.push(format!(
                    "{}: its zone is not in the state, so nothing forwards to it through \
                     Cloudflare; the path through Cloudflare is not modeled",
                    r.address
                ));
                continue;
            };
            if kind == LOAD_BALANCER && r.attrs.flag("proxied") != Some(true) {
                notes.push(format!(
                    "{}: the load balancer is not proxied; clients connect to its origins \
                     directly, not through {}",
                    r.address, forwards[zone].0.address
                ));
                continue;
            }
            forwards[zone].1.push(r.address.clone());
        }
    }
    for (zone, roles) in forwards {
        p.compare_relay(zone);
        if roles.is_empty() {
            continue;
        }
        if let Some(i) = p.index_of(&zone.address) {
            let roles = roles.into_iter().map(Identity::Resource).collect();
            p.add_fields(i, vec![Field::ForwardsTo(roles)]);
        }
    }
    notes
}
