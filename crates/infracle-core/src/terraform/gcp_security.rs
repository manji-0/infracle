//! The security of a Google Cloud state (docs/compromise.md, S2b): a `Firewall` for each
//! enabled ingress rule that allows, with the sources it allows; `guardedBy` on the instances,
//! or the implied deny of their network when no rule admits them; `forwardsTo` (and
//! `passthrough` for a passthrough load balancer) on the forwarding rules; and the notes. It runs
//! after AWS's security groups ([`super::security::run`]), which declares the external sources
//! both add to.
//!
//! References are resolved as the prototype (`gfw_import.py`) resolves them: a resource of the
//! types whose `self_link` or `id` is the reference, else the one resource of the types whose
//! name is the last segment of the reference.

use super::build::{Ids, Pass};
use super::security::{single_host, whole, Block, Cloudflare, Networks, Range, Sources};
use super::skeleton::{Field, Identity, Ty};
use super::state::{Address, Attrs, Resource};
use std::collections::BTreeSet;

const NETWORK: [&str; 1] = ["google_compute_network"];
const SUBNETWORK: &str = "google_compute_subnetwork";
const FIREWALL: &str = "google_compute_firewall";
const INSTANCE: &str = "google_compute_instance";
const TEMPLATES: [&str; 2] = [
    "google_compute_instance_template",
    "google_compute_region_instance_template",
];
const POLICY_ASSOCIATIONS: [&str; 2] = [
    "google_compute_network_firewall_policy_association",
    "google_compute_region_network_firewall_policy_association",
];
const BACKEND_SERVICES: [&str; 2] = [
    "google_compute_backend_service",
    "google_compute_region_backend_service",
];
const URL_MAPS: [&str; 2] = ["google_compute_url_map", "google_compute_region_url_map"];
/// The proxies: HTTP(S), whose URL map names the backend services, then TCP and SSL, which name
/// one.
const HTTP_PROXIES: [&str; 4] = [
    "google_compute_target_http_proxy",
    "google_compute_target_https_proxy",
    "google_compute_region_target_http_proxy",
    "google_compute_region_target_https_proxy",
];
const TCP_PROXIES: [&str; 3] = [
    "google_compute_target_tcp_proxy",
    "google_compute_target_ssl_proxy",
    "google_compute_region_target_tcp_proxy",
];
const GLOBAL_RULE: &str = "google_compute_global_forwarding_rule";
const FORWARDING_RULES: [&str; 2] = [GLOBAL_RULE, "google_compute_forwarding_rule"];
/// The ranges Google's front ends and health checks connect from.
const GOOGLE_FRONT_ENDS: [&str; 2] = ["130.211.0.0/22", "35.191.0.0/16"];
/// The range Identity-Aware Proxy's TCP forwarding connects from.
const IAP: &str = "35.235.240.0/20";
/// The purposes of a proxy-only subnetwork.
const PROXY_PURPOSES: [&str; 3] = [
    "REGIONAL_MANAGED_PROXY",
    "INTERNAL_HTTPS_LOAD_BALANCER",
    "GLOBAL_MANAGED_PROXY",
];

/// The collection and the name a reference ends with: `.../targetPools/web` is
/// (`targetPools`, `web`).
fn tail(reference: &str) -> (Option<&str>, Option<&str>) {
    let parts: Vec<&str> = reference.split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [] => (None, None),
        [name] => (None, Some(name)),
        [.., kind, name] => (Some(kind), Some(name)),
    }
}

/// The resource of one of `types` that `reference` names: by its `self_link` or `id`, else
/// the one of them named as the reference ends.
fn resolve<'a>(ids: &Ids<'a>, reference: Option<&str>, types: &[&str]) -> Option<&'a Resource> {
    let reference = reference?;
    let candidates = ids.of_types(types);
    if let Some(r) = candidates.iter().find(|r| {
        r.attrs.text("self_link") == Some(reference) || r.attrs.text("id") == Some(reference)
    }) {
        return Some(r);
    }
    let name = tail(reference).1?;
    let mut named = candidates
        .into_iter()
        .filter(|r| r.attrs.text("name") == Some(name));
    match (named.next(), named.next()) {
        (Some(r), None) => Some(r),
        _ => None,
    }
}

fn network_of<'a>(ids: &Ids<'a>, reference: Option<&str>) -> Option<&'a Address> {
    resolve(ids, reference, &NETWORK).map(|r| &r.address)
}

/// An instance, or an instance template: the networks of its interfaces (`None` for one the
/// state does not have), its network tags and its service accounts.
struct Machine<'a> {
    resource: &'a Resource,
    networks: Vec<Option<&'a Address>>,
    tags: BTreeSet<&'a str>,
    accounts: BTreeSet<&'a str>,
}

impl<'a> Machine<'a> {
    fn of(ids: &Ids<'a>, r: &'a Resource) -> Self {
        Machine {
            resource: r,
            networks: r
                .attrs
                .blocks("network_interface")
                .into_iter()
                .map(|nic| network_of(ids, nic.text("network")))
                .collect(),
            tags: r.attrs.texts("tags").into_iter().collect(),
            accounts: r
                .attrs
                .blocks("service_account")
                .into_iter()
                .filter_map(|s| s.text("email"))
                .collect(),
        }
    }

    fn on(&self, network: Option<&Address>) -> bool {
        self.networks.contains(&network)
    }

    /// Whether the rule `rule` applies to it: it carries one of the target tags, else one of the
    /// target service accounts, and every instance of the network when the rule names neither.
    fn targeted_by(&self, rule: &Attrs) -> bool {
        let tags = rule.texts("target_tags");
        let accounts = rule.texts("target_service_accounts");
        if !tags.is_empty() {
            tags.iter().any(|t| self.tags.contains(t))
        } else if !accounts.is_empty() {
            accounts.iter().any(|a| self.accounts.contains(a))
        } else {
            true
        }
    }
}

/// A forwarding rule whose target is a proxy in the state: what a proxy-only subnetwork or the
/// ranges of Google's front ends stand for.
struct ProxyBalancer<'a> {
    address: &'a Address,
    scheme: &'a str,
    /// The region of a regional rule; `None` for a global one.
    region: Option<&'a str>,
    network: Option<&'a Address>,
}

/// A proxy-only subnetwork.
struct ProxySubnet<'a> {
    block: Block,
    address: &'a Address,
    purpose: &'a str,
    region: Option<&'a str>,
    network: Option<&'a Address>,
}

/// What the sources of a firewall rule are read against.
struct Reader<'a> {
    networks: Networks,
    proxy_subnets: Vec<ProxySubnet<'a>>,
    balancers: Vec<ProxyBalancer<'a>>,
    front_ends: Vec<Block>,
    iap: Block,
}

impl Reader<'_> {
    /// What `cidr`, a source of the rule `rule`, allows (docs/compromise.md, S2b, Source rules).
    fn of(&self, cidr: &str, rule: &Address, notes: &mut Vec<String>) -> Sources {
        let Some(net) = whole(cidr, rule, notes) else {
            return Sources::All;
        };
        // 2. Google's front ends: the global external load balancers.
        if self.front_ends.iter().any(|g| net.within(*g)) {
            let found: Vec<Identity> = self
                .balancers
                .iter()
                .filter(|b| {
                    b.region.is_none() && matches!(b.scheme, "EXTERNAL" | "EXTERNAL_MANAGED")
                })
                .map(|b| Identity::Resource(b.address.clone()))
                .collect();
            if found.is_empty() {
                notes.push(format!(
                    "{rule}: {cidr} is a range of Google's front ends and health checks, and no \
                     global external load balancer is in the state; nothing is allowed, and a \
                     load balancer outside the state is not seen"
                ));
            }
            return Sources::These(found);
        }
        // 3. Identity-Aware Proxy.
        if net.within(self.iap) {
            notes.push(format!(
                "{rule}: {cidr} is the range of Identity-Aware Proxy TCP forwarding; the path \
                 through IAP is not modeled and nothing is allowed"
            ));
            return Sources::These(Vec::new());
        }
        // 4. The proxy-only subnetworks it overlaps: the load balancers that use them.
        let mut found = Vec::new();
        let mut inside_proxy = false;
        for s in &self.proxy_subnets {
            if !(s.block.within(net) || net.within(s.block)) {
                continue;
            }
            let users = self.users(s);
            if users.is_empty() {
                notes.push(format!(
                    "{rule}: {cidr} reaches the proxy-only subnet {}, and no load balancer of \
                     the state uses it; nothing is allowed for it",
                    s.address
                ));
            }
            found.extend(users);
            inside_proxy |= net.within(s.block);
        }
        if inside_proxy {
            return Sources::These(found);
        }
        // 5. S2a's rules.
        self.networks.ladder(net, cidr, rule, found, notes)
    }

    /// The load balancers that use the proxy-only subnetwork `s`: the forwarding rules of its
    /// network with a proxy target and a managed scheme, global for a global subnetwork, of its
    /// region for any other.
    fn users(&self, s: &ProxySubnet<'_>) -> Vec<Identity> {
        self.balancers
            .iter()
            .filter(|b| matches!(b.scheme, "INTERNAL_MANAGED" | "EXTERNAL_MANAGED"))
            .filter(|b| {
                let place = if s.purpose == "GLOBAL_MANAGED_PROXY" {
                    b.region.is_none()
                } else {
                    b.region == s.region
                };
                place && b.network == s.network
            })
            .map(|b| Identity::Resource(b.address.clone()))
            .collect()
    }
}

/// The backend services the URL map `map` names, in the order of docs/compromise.md (S2b generation):
/// its default, then each path matcher's default, path rules and route rules. A route action is
/// a note.
fn services_of_url_map<'a>(map: &'a Resource, notes: &mut Vec<String>) -> Vec<Option<&'a str>> {
    let a = &map.attrs;
    let action_note = || {
        format!(
            "{}: a route action's weighted backend services are not read",
            map.address
        )
    };
    let mut out = vec![a.text("default_service")];
    for matcher in a.blocks("path_matcher") {
        out.push(matcher.text("default_service"));
        let paths = matcher.blocks("path_rule");
        let routes = matcher.blocks("route_rules");
        out.extend(paths.iter().map(|r| r.text("service")));
        out.extend(routes.iter().map(|r| r.text("service")));
        if paths
            .iter()
            .chain(&routes)
            .any(|r| r.is_set("route_action"))
            || matcher.is_set("default_route_action")
        {
            notes.push(action_note());
        }
    }
    if a.is_set("default_route_action") {
        notes.push(action_note());
    }
    out.into_iter().filter(Option::is_some).collect()
}

/// Declares the firewalls and the implied denies of the state and writes `guardedBy`,
/// `forwardsTo` and `passthrough`. Adds the CIDRs of the external sources to `externals`, and
/// returns the notes, in the order of docs/compromise.md (S2b, Order).
pub(super) fn gcp(
    p: &mut Pass<'_>,
    externals: &mut BTreeSet<String>,
    shared: &mut Vec<String>,
) -> Vec<String> {
    let ids = p.ids;
    let mut notes: Vec<String> = Vec::new();
    let policy_on: BTreeSet<&Address> = ids
        .of_types(&POLICY_ASSOCIATIONS)
        .into_iter()
        .filter_map(|r| network_of(ids, r.attrs.text("attachment_target")))
        .collect();
    let instances: Vec<Machine> = ids
        .of_type(INSTANCE)
        .iter()
        .map(|r| Machine::of(ids, r))
        .collect();
    let templates: Vec<Machine> = ids
        .of_types(&TEMPLATES)
        .into_iter()
        .map(|r| Machine::of(ids, r))
        .collect();

    // ---- what the forwarding rules forward to ----
    let mut balancers: Vec<ProxyBalancer> = Vec::new();
    for r in ids.of_types(&FORWARDING_RULES) {
        let Some(i) = p.index_of(&r.address) else {
            continue;
        };
        p.compare_relay(r);
        let a = &r.attrs;
        let mut services: Vec<Option<&str>> = Vec::new();
        let mut passthrough = false;
        if let Some(service) = a.text("backend_service") {
            services.push(Some(service));
            passthrough = true;
        } else if let Some(target) = a.text("target") {
            let all: Vec<&str> = HTTP_PROXIES.iter().chain(&TCP_PROXIES).copied().collect();
            match resolve(ids, Some(target), &all) {
                None => notes.push(match tail(target).0 {
                    Some("targetPools" | "targetInstances") => format!(
                        "{}: target {target} is a target pool or a target instance; it is not read",
                        r.address
                    ),
                    _ => format!("{}: target {target} is not in the state", r.address),
                }),
                Some(proxy) => {
                    if TCP_PROXIES.contains(&proxy.tf_type.as_str()) {
                        services.push(proxy.attrs.text("backend_service"));
                    } else {
                        let url_map = proxy.attrs.text("url_map");
                        match resolve(ids, url_map, &URL_MAPS) {
                            Some(map) => services.extend(services_of_url_map(map, &mut notes)),
                            None => notes.push(format!(
                                "{}: URL map {} is not in the state",
                                proxy.address,
                                url_map.unwrap_or("(none)")
                            )),
                        }
                    }
                    balancers.push(ProxyBalancer {
                        address: &r.address,
                        scheme: a.text("load_balancing_scheme").unwrap_or("EXTERNAL"),
                        region: if r.tf_type == GLOBAL_RULE {
                            None
                        } else {
                            a.text("region")
                        },
                        network: network_of(ids, a.text("network")),
                    });
                }
            }
        }
        let mut roles: Vec<Address> = Vec::new();
        for service in services {
            match resolve(ids, service, &BACKEND_SERVICES) {
                Some(b) if p.name_of(&b.address).is_some() => {
                    if !roles.contains(&b.address) {
                        roles.push(b.address.clone());
                    }
                }
                Some(_) => {}
                None => notes.push(format!(
                    "{}: backend service {} is not in the state",
                    r.address,
                    service.unwrap_or("(none)")
                )),
            }
        }
        if !roles.is_empty() {
            let mut fields = vec![Field::ForwardsTo(roles)];
            if passthrough {
                fields.push(Field::Passthrough);
            }
            p.add_fields(i, fields);
        }
    }

    // ---- what the sources of a rule are read against ----
    let block = |c: &str| Block::parse(c).expect("a constant CIDR");
    let subnetworks = ids.of_type(SUBNETWORK);
    let is_proxy = |r: &Resource| {
        r.attrs
            .text("purpose")
            .is_some_and(|p| PROXY_PURPOSES.contains(&p))
    };
    let sources = Reader {
        networks: Networks::new(
            p,
            subnetworks
                .iter()
                .filter(|r| !is_proxy(r))
                .map(|r| (*r, r.attrs.text("ip_cidr_range"))),
            instances.iter().flat_map(|m| {
                m.resource
                    .attrs
                    .blocks("network_interface")
                    .into_iter()
                    .filter_map(|nic| Some((&m.resource.address, nic.text("network_ip")?)))
            }),
        ),
        proxy_subnets: subnetworks
            .iter()
            .filter(|r| is_proxy(r))
            .filter_map(|r| {
                Some(ProxySubnet {
                    block: Block::parse(r.attrs.text("ip_cidr_range")?)?,
                    address: &r.address,
                    purpose: r.attrs.text("purpose")?,
                    region: r.attrs.text("region"),
                    network: network_of(ids, r.attrs.text("network")),
                })
            })
            .collect(),
        balancers,
        front_ends: GOOGLE_FRONT_ENDS.iter().map(|c| block(c)).collect(),
        iap: block(IAP),
    };

    // ---- the firewalls ----
    // The rules that are firewalls, with their network.
    let mut firewalls: Vec<(&Resource, Option<&Address>)> = Vec::new();
    for r in ids.of_type(FIREWALL) {
        let a = &r.attrs;
        if a.text("direction").unwrap_or("INGRESS") != "INGRESS" {
            continue;
        }
        if a.is_set("disabled") {
            notes.push(format!(
                "{}: the rule is disabled and not enforced; it is not read",
                r.address
            ));
            continue;
        }
        if a.is_set("deny") {
            notes.push(format!(
                "{}: a deny rule is not read; every allow rule is counted as if no deny rule \
                 took precedence",
                r.address
            ));
            continue;
        }
        if !a.is_set("allow") {
            continue;
        }
        let network = network_of(ids, a.text("network"));
        let mut allows_all = false;
        let mut allows: Vec<Identity> = Vec::new();
        let mut cloudflare = Cloudflare::default();
        for cidr in a.texts("source_ranges") {
            let cidr = single_host(cidr);
            let cidr = cidr.as_str();
            match cloudflare.read(cidr) {
                Some(Range::Within) => {
                    allows.push(Identity::Internet);
                    continue;
                }
                Some(Range::Wider) => allows.push(Identity::Internet),
                None => {}
            }
            match sources.of(cidr, &r.address, &mut notes) {
                Sources::All => allows_all = true,
                Sources::These(found) => allows.extend(found),
                Sources::External => {
                    externals.insert(cidr.to_string());
                    allows.push(Identity::External(cidr.to_string()));
                }
            }
        }
        for (attr, word) in [
            ("source_tags", "tag"),
            ("source_service_accounts", "service account"),
        ] {
            let wanted: BTreeSet<&str> = a.texts(attr).into_iter().collect();
            if wanted.is_empty() {
                continue;
            }
            let carried = |m: &Machine| -> Vec<String> {
                let have = if attr == "source_tags" {
                    &m.tags
                } else {
                    &m.accounts
                };
                have.intersection(&wanted).map(|s| s.to_string()).collect()
            };
            for m in &instances {
                if m.on(network) && !carried(m).is_empty() {
                    allows.push(Identity::Resource(m.resource.address.clone()));
                }
            }
            for t in &templates {
                let found = carried(t);
                if t.on(network) && !found.is_empty() {
                    notes.push(format!(
                        "{}: the instances of {} carry the source {word} {} and are not in the \
                         state; they are not allowed",
                        r.address,
                        t.resource.address,
                        found.join(", ")
                    ));
                }
            }
        }
        if !allows_all {
            cloudflare.notes(&r.address, shared);
        }
        let fields = if allows_all {
            vec![Field::AllowsAll]
        } else if allows.is_empty() {
            Vec::new()
        } else {
            vec![Field::Allows(allows)]
        };
        p.declare_security(r, Ty::Firewall, fields);
        firewalls.push((r, network));
    }

    // ---- what guards the instances ----
    // The networks a rule of the state is on, whatever the rule.
    let ruled: BTreeSet<Option<&Address>> = ids
        .of_type(FIREWALL)
        .iter()
        .map(|r| network_of(ids, r.attrs.text("network")))
        .collect();
    enum Guard<'a> {
        Rules(Vec<&'a Resource>),
        Deny(Vec<&'a Address>),
    }
    let mut guards: Vec<(&Address, Guard)> = Vec::new();
    let mut denied: BTreeSet<&Address> = BTreeSet::new();
    for m in &instances {
        let address = &m.resource.address;
        p.compare_guard(&m.resource.address);
        let unwritten = "no guardedBy is written and anyone the routes carry can connect";
        if m.networks.iter().any(Option::is_none) {
            notes.push(format!(
                "{address}: its network is not in the state, so the firewall rules that apply \
                 are unknown; {unwritten}"
            ));
            continue;
        }
        let networks: Vec<&Address> = m.networks.iter().flatten().copied().collect();
        let join = |list: Vec<&Address>| {
            list.iter()
                .map(|a| a.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let with_policy: Vec<&Address> = networks
            .iter()
            .copied()
            .filter(|n| policy_on.contains(n))
            .collect();
        if !with_policy.is_empty() {
            notes.push(format!(
                "{address}: a firewall policy is associated with {} and is not read; {unwritten}",
                join(with_policy)
            ));
            continue;
        }
        let unruled: Vec<&Address> = networks
            .iter()
            .copied()
            .filter(|n| !ruled.contains(&Some(*n)))
            .collect();
        if !unruled.is_empty() {
            notes.push(format!(
                "{address}: no firewall rule of the state is on {}, so its rules are unknown; \
                 {unwritten}",
                join(unruled)
            ));
            continue;
        }
        let hits: Vec<&Resource> = firewalls
            .iter()
            .filter(|(rule, network)| m.on(*network) && m.targeted_by(&rule.attrs))
            .map(|(rule, _)| *rule)
            .collect();
        if !hits.is_empty() {
            guards.push((address, Guard::Rules(hits)));
            continue;
        }
        let mut deny: Vec<&Address> = Vec::new();
        for n in networks {
            if !deny.contains(&n) {
                deny.push(n);
            }
            if denied.insert(n) {
                notes.push(format!(
                    "{n}: no rule of the state admits {address}, which is counted as refusing \
                     every connection; a rule made outside the state is not seen"
                ));
            }
        }
        guards.push((address, Guard::Deny(deny)));
    }
    for (rule, network) in &firewalls {
        let a = &rule.attrs;
        if a.texts("target_tags").is_empty() && a.texts("target_service_accounts").is_empty() {
            continue;
        }
        for t in &templates {
            if t.on(*network) && t.targeted_by(a) {
                notes.push(format!(
                    "{}: it applies to the instances of {}, which are not in the state",
                    rule.address, t.resource.address
                ));
            }
        }
    }

    // ---- the implied denies, then `guardedBy` by name ----
    let mut declared: BTreeSet<&Address> = BTreeSet::new();
    for n in ids.of_type(NETWORK[0]) {
        if !denied.contains(&n.address) {
            continue;
        }
        let Some(network) = p.name_of(&n.address) else {
            continue;
        };
        let base = format!("{}ImpliedDeny", network.as_str());
        p.declare_security_identity(
            Identity::ImpliedDeny(n.address.clone()),
            base,
            Ty::Firewall,
            implied_deny_label(&n.address),
            Vec::new(),
        );
        declared.insert(&n.address);
    }
    for (address, guard) in guards {
        let firewalls: Vec<Identity> = match guard {
            Guard::Rules(rules) => {
                let mut named: Vec<(String, Identity)> = rules
                    .into_iter()
                    .filter_map(|r| {
                        let name = p.name_of(&r.address)?.as_str().to_string();
                        Some((name, Identity::Resource(r.address.clone())))
                    })
                    .collect();
                named.sort();
                named.dedup();
                named.into_iter().map(|(_, identity)| identity).collect()
            }
            Guard::Deny(networks) => networks
                .into_iter()
                .filter(|n| declared.contains(n))
                .map(|n| Identity::ImpliedDeny(n.clone()))
                .collect(),
        };
        if let Some(i) = p.index_of(address) {
            p.add_fields(i, vec![Field::GuardedBy(firewalls)]);
        }
    }
    notes
}

/// The label of the implied deny of the network `network`, by which `drift` compares it.
pub(super) fn implied_deny_label(network: &Address) -> String {
    format!("{network} (implied deny)")
}
