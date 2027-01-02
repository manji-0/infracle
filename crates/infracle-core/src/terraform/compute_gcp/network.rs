//! The networks and the firewall rules of the compute of Google Cloud (docs/compute-roles.md, Implemented (P51f)).
//!
//! A machine without an external address is reached from no Internet, whatever its network; what the state does not
//! say of its network is then read as open to everybody else. A network or a subnetwork is resolved within the
//! project of who names it.

use super::super::gcp::Gcp;
use super::super::gcp_names::{self, Same};
use super::super::gcp_security::Machine;
use super::super::position::{At, Block, Door, From, Guard};
use super::super::pubsub::first;
use super::super::skeleton::Stand;
use super::super::state::Attrs;
use super::*;
use std::collections::BTreeSet;
use std::rc::Rc;

const NETWORK: &str = "google_compute_network";
const SUBNETWORK: &str = "google_compute_subnetwork";
const CONNECTOR: &str = "google_vpc_access_connector";
const NARROW: &str = "an override of its attaches and its guardedBy narrows it";
const OUTSIDE: &str =
    "it runs in no network of yours: it gets to the Internet, and nothing connects to it";

/// Where a network interface is.
struct Card<'a> {
    at: At<'a>,
    /// The networks whose rules apply to it. `None`: one that the state does not hold.
    networks: Vec<Option<&'a Address>>,
    /// Its subnetwork, where the state shows which.
    subnet: Option<&'a Address>,
    /// It has no external address.
    private: bool,
}

/// What reads the networks of a state.
pub(super) struct Nets<'a, 'b> {
    pub ids: &'a Ids<'a>,
    pub gcp: &'b Gcp<'a>,
}

impl<'a> Nets<'a, '_> {
    /// The resources of a type that `text`, an attribute of `by`, names: the one it is, or each that it may be.
    fn named(&self, ty: &str, text: &'a str, by: &'a Resource) -> (Vec<&'a Resource>, bool) {
        let own = gcp_names::Thing::of(ty).map(|thing| {
            let mut name = gcp_names::Name::given(thing, text, None, Some(by));
            name.place_if_none(region_of(by));
            name
        });
        let own: Vec<_> = own.into_iter().collect();
        let mut maybe = Vec::new();
        for r in self.ids.of_type(ty).iter().copied() {
            let link = r.attrs.text("self_link");
            if r.id() == Some(text) && text.contains('/')
                || link.is_some_and(|l| path(l) == path(text))
            {
                return (vec![r], true);
            }
            match gcp_names::same(self.ids, &own, &gcp_names::names_of(r)) {
                Same::Yes => return (vec![r], true),
                Same::Maybe => maybe.push(r),
                Same::No => {}
            }
        }
        (maybe, false)
    }

    /// The networks that something in a project may be in.
    fn near(&self, by: &'a Resource) -> Vec<&'a Resource> {
        let of = gcp_names::project_of(self.ids, by);
        let all = self.ids.of_type(NETWORK).iter().copied();
        all.filter(|n| {
            let theirs = gcp_names::projects_written(n);
            gcp_names::same_project(self.ids, of, &theirs) != Same::No
        })
        .collect()
    }

    /// The name of a network that `text` of `by` gives.
    fn network_name(text: &'a str, by: &'a Resource) -> [gcp_names::Name<'a>; 1] {
        [gcp_names::Name::given(
            gcp_names::Thing::Network,
            text,
            None,
            Some(by),
        )]
    }

    /// The id of the network `text` that the state does not hold, as the subnetworks of it write it.
    fn outside_id(&self, text: &'a str, by: &'a Resource) -> String {
        let own = Self::network_name(text, by);
        let subnets = self.ids.of_type(SUBNETWORK).iter().copied();
        let mut theirs = subnets.filter_map(|s| Some((s.attrs.text("network")?, s)));
        let same = theirs
            .find(|(t, s)| gcp_names::same(self.ids, &own, &Self::network_name(t, s)) == Same::Yes);
        if let Some((theirs, _)) = same {
            return path(theirs).to_string();
        }
        let (bare, project) = (path(text), gcp_names::project_of(self.ids, by));
        match project.filter(|_| !bare.contains('/')) {
            Some(project) => format!("projects/{project}/global/networks/{bare}"),
            None => bare.to_string(),
        }
    }

    /// Beside the networks of the state: the one that `network` names, where `is_unheld`, and the subnetworks of each that
    /// it may mean.
    fn beyond(
        &self,
        at: &mut At<'a>,
        network: Option<&'a str>,
        subnetwork: Option<&'a str>,
        by: &'a Resource,
        is_unheld: bool,
    ) {
        let project = subnetwork
            .map(|s| gcp_names::Name::read(gcp_names::Thing::Subnetwork, s))
            .and_then(|s| s.project())
            .or_else(|| gcp_names::project_of(self.ids, by));
        for s in self.ids.of_type(SUBNETWORK).iter().copied() {
            let Some(text) = s.attrs.text("network") else {
                continue;
            };
            let theirs = Self::network_name(text, s);
            let same = match network {
                Some(n) => gcp_names::same(self.ids, &Self::network_name(n, by), &theirs),
                None => {
                    let of: Vec<&str> = theirs[0].project().into_iter().collect();
                    gcp_names::same_project(self.ids, project, &of).min(Same::Maybe)
                }
            };
            if same == Same::Maybe {
                at.on(&s.address, false);
            }
        }
        if let Some(n) = network.filter(|_| is_unheld) {
            at.on_outside(self.outside_id(n, by), true);
        }
    }

    /// Where a service is that is in the network `text` by a peering of its own, as Cloud SQL by a private address.
    pub(super) fn service(&self, text: &'a str, by: &'a Resource) -> At<'a> {
        let mut at = At::default();
        let (found, sure) = self.named(NETWORK, text, by);
        for n in &found {
            at.on(&n.address, sure);
        }
        if found.is_empty() {
            at.on_outside(self.outside_id(text, by), true);
        }
        at
    }

    /// The same where the state does not say the network: it may be in each, also in one of another project, as that of a
    /// Shared VPC.
    pub(super) fn service_somewhere(&self) -> At<'a> {
        let mut at = At::default();
        for n in self.ids.of_type(NETWORK) {
            at.on(&n.address, false);
        }
        for s in self.ids.of_type(SUBNETWORK).iter().copied() {
            let lacking = s.attrs.text("network");
            let lacking = lacking.filter(|n| self.named(NETWORK, n, s).0.is_empty());
            if let Some(n) = lacking {
                at.on_outside(self.outside_id(n, s), false);
            }
        }
        at
    }

    /// Where a network interface of an instance, or an internal forwarding rule, is whose subnetwork the state does not
    /// hold.
    pub(super) fn interface(&self, nic: &'a Attrs, by: &'a Resource) -> At<'a> {
        let (network, subnetwork) = (nic.text("network"), nic.text("subnetwork"));
        self.card(network, subnetwork, Some(false), by).at
    }

    /// The interface with this network and this subnetwork. `address`: whether it has an external one.
    fn card(
        &self,
        network: Option<&'a str>,
        subnetwork: Option<&'a str>,
        address: Option<bool>,
        by: &'a Resource,
    ) -> Card<'a> {
        let mut out = Card {
            at: At::default(),
            networks: Vec::new(),
            subnet: None,
            private: address == Some(false),
        };
        let (subnets, is_one) =
            subnetwork.map_or((Vec::new(), false), |s| self.named(SUBNETWORK, s, by));
        let mut networks: Vec<(&'a Resource, bool)> = Vec::new();
        let elsewhere;
        if let (true, [subnet]) = (is_one, &subnets[..]) {
            out.at.on(&subnet.address, true);
            out.subnet = Some(&subnet.address);
            match subnet.attrs.text("network") {
                Some(n) => {
                    let (found, sure) = self.named(NETWORK, n, subnet);
                    elsewhere = !sure;
                    networks.extend(found.into_iter().map(|n| (n, sure)));
                }
                None => {
                    elsewhere = true;
                    networks.extend(self.near(subnet).into_iter().map(|n| (n, false)));
                }
            }
        } else {
            match network {
                Some(n) => {
                    let (found, sure) = self.named(NETWORK, n, by);
                    elsewhere = !sure;
                    networks.extend(found.into_iter().map(|n| (n, sure)));
                }
                None => {
                    elsewhere = true;
                    networks.extend(self.near(by).into_iter().map(|n| (n, false)));
                }
            }
            self.beyond(&mut out.at, network, subnetwork, by, networks.is_empty());
            for (n, sure) in &networks {
                out.at.on(&n.address, *sure);
                for s in self.ids.of_type(SUBNETWORK).iter().copied() {
                    let of = s.attrs.text("network").map(|t| self.named(NETWORK, t, s).0);
                    if of.is_none_or(|of| of.iter().any(|o| o.address == n.address)) {
                        out.at.on(&s.address, false);
                    }
                }
            }
            for s in &subnets {
                out.at.on(&s.address, false);
            }
            out.at.adrift = true;
            let lack = match (subnetwork, network) {
                (Some(s), _) => format!("the state does not hold the subnetwork {}", path(s)),
                (None, Some(n)) if !elsewhere => {
                    format!("it names no subnetwork of the network {}", path(n))
                }
                (None, Some(n)) => format!("the state does not hold the network {}", path(n)),
                (None, None) => "the state does not give its network".to_string(),
            };
            let is_outside = out.at.outside.iter().any(|(_, sure)| *sure);
            out.at.say(if is_outside {
                format!(
                    "{lack}; it is written as on that network alone, where it gets to all that is there, and all gets to \
                     it; {NARROW}"
                )
            } else {
                format!(
                "{lack}; it is written as uncertain(...) in each network and subnetwork of the state that it may be in, which an \
                 attacker uses and no flow does; {NARROW}"
            )});
        }
        out.networks
            .extend(networks.iter().map(|(n, _)| Some(&n.address)));
        if elsewhere {
            out.networks.push(None);
            out.at.unseen = true;
        }
        // Without an external address it still may get to the Internet by a NAT that the state does not show.
        if elsewhere {
            out.at.on_internet(false);
        } else if address != Some(false)
            && networks.iter().any(|(n, _)| self.gcp.reaches_internet(n))
        {
            out.at.on_internet(address == Some(true));
        }
        if address.is_none() {
            out.at.say(format!(
                "the state does not say whether it has an external address; it is read as having one; {NARROW}"
            ));
        }
        out
    }

    /// A machine with these interfaces, and the rules that apply to it.
    fn machine(&self, cards: Vec<Card<'a>>, machine: Machine<'a>, sure: bool) -> At<'a> {
        let mut out = At::default();
        let mut networks = Vec::new();
        let mut private = true;
        for card in cards {
            networks.extend(card.networks);
            private &= card.private;
            out.add(card.at);
        }
        out.unsaid = machine.unsaid;
        let machine = Machine {
            networks,
            private,
            ..machine
        };
        out.guards.push((Guard::Rules(Rc::new(machine)), true));
        out.proved_if(sure)
    }

    /// Something of which the state does not say the network, nor whom it lets in.
    fn unknown_place(&self, by: &'a Resource, lack: &str) -> At<'a> {
        let mut card = self.card(None, None, None, by);
        card.at.notes.clear();
        let mut out = self.machine(vec![card], Machine::unsaid(by), false);
        out.open();
        out.say(format!(
            "{lack}; it is read as in each network and subnetwork of its project that the state holds and on the \
             Internet, and as open to anyone the routes carry; {NARROW}"
        ));
        out
    }

    // ---- managed instance groups -------------------------------------------------------------------------------

    /// The machines that a template makes.
    pub(super) fn template_place(
        &self,
        group: &'a Resource,
        t: &'a Resource,
        sure: bool,
    ) -> At<'a> {
        let cards = t.attrs.blocks("network_interface");
        if cards.is_empty() || t.attrs.is_partial("network_interface") {
            return self.unknown_place(
                group,
                "the state does not give the network interfaces of its template",
            );
        }
        let cards = cards.into_iter().enumerate().map(|(n, nic)| {
            let kept = self.keeps_address(group, &format!("nic{n}"));
            let address = match (Block::of(nic, "access_config"), Block::of(nic, "ipv6_access_config")) {
                (Block::Given(_), _) | (_, Block::Given(_)) => Some(true),
                _ if kept == Some(true) => Some(true),
                (Block::None, Block::None) => kept,
                _ => None,
            };
            let mut card = self.card(nic.text("network"), nic.text("subnetwork"), address, t);
            if nic.text("network_attachment").is_some() {
                card.networks.push(None);
                card.at.unseen = true;
                card.at.on_internet(false);
                card.at.say("an interface of it is in the network of a network attachment, which is not read");
            }
            card
        });
        let mut machine = Machine::made(group, &t.attrs, "tags");
        machine.template = Some(&t.address);
        match of_machine(t) {
            Some(runs) => machine.runs(runs),
            None => machine.unsaid = true,
        }
        self.machine(cards.collect(), machine, sure)
    }

    /// Whether the group gives the interface `nic` of its machines an external address that the template does not:
    /// "For existing instances without external IP addresses, the MIG assigns and reserves static IP addresses".
    fn keeps_address(&self, group: &'a Resource, nic: &str) -> Option<bool> {
        let names = |of: &Attrs, key: &str| match Block::of(of, key) {
            Block::None => Some(false),
            Block::Unsaid => None,
            Block::Given(_) => {
                let blocks = of.blocks(key);
                // "nic0" is the default.
                let mut named = blocks.iter().map(|b| b.text("interface_name"));
                Some(named.any(|n| n.unwrap_or("nic0") == nic))
            }
        };
        let mut all = vec![names(&group.attrs, "stateful_external_ip")];
        for config in self.ids.of_types(&PER_INSTANCE) {
            if !of_group(config, group) {
                continue;
            }
            all.push(match Block::of(&config.attrs, "preserved_state") {
                Block::Given(state) => names(state, "external_ip"),
                Block::None => Some(false),
                Block::Unsaid => None,
            });
        }
        if all.contains(&Some(true)) {
            return Some(true);
        }
        (!all.contains(&None)).then_some(false)
    }

    pub(super) fn lacks_template(&self, group: &'a Resource) -> At<'a> {
        self.unknown_place(
            group,
            "the state does not show each template of its machines",
        )
    }

    // ---- Cloud Run jobs ------------------------------------------------------------------------------------------

    /// "Jobs: Egress only" (Direct VPC), and a connector takes no connection back to what uses it.
    pub(super) fn job_place(&self, r: &'a Resource) -> At<'a> {
        let inner = first(&r.attrs, "template").and_then(|t| first(t, "template"));
        let mut machine = Machine::unsaid(r);
        machine.unsaid = false;
        let access = match inner.map(|t| Block::of(t, "vpc_access")) {
            Some(Block::Given(a)) => a,
            Some(Block::None) => {
                let mut out = At::outside();
                out.say(OUTSIDE);
                return out;
            }
            _ => {
                let mut out =
                    self.unknown_place(r, "the state does not say which network its tasks get to");
                let networks = self.near(r).into_iter().map(|n| Some(&n.address));
                let networks = networks.chain([None]).collect();
                let machine = Machine {
                    networks,
                    ..Machine::unsaid(r)
                };
                self.no_inbound(&mut out, machine);
                return out;
            }
        };
        let mut cards: Vec<Card<'a>> = Vec::new();
        if let Some(name) = access.text("connector") {
            let (found, sure) = self.named(CONNECTOR, name, r);
            // "Every connector has two network tags: `vpc-connector` and `vpc-connector-REGION-CONNECTOR_NAME`".
            machine.tags.insert("vpc-connector");
            machine.connector = Some((region_of(r), name.rsplit('/').next().unwrap_or(name)));
            for c in &found {
                cards.push(match Block::of(&c.attrs, "subnet") {
                    Block::Given(s) => self.card(None, s.text("name"), Some(false), c),
                    Block::None => self.connected(c),
                    Block::Unsaid => self.card(None, None, Some(false), c),
                });
            }
            if !sure {
                cards.push(self.card(None, None, Some(false), r));
            }
        } else {
            for nic in access.blocks("network_interfaces") {
                let stands = Machine::made(r, nic, "tags");
                machine.tags.extend(stands.tags);
                machine.unsaid |= stands.unsaid;
                cards.push(self.card(nic.text("network"), nic.text("subnetwork"), Some(false), r));
            }
            if cards.is_empty() {
                cards.push(self.card(None, None, Some(false), r));
                machine.unsaid = true;
            }
        }
        let mut out = At::default();
        let mut networks = Vec::new();
        for card in cards {
            networks.extend(card.networks);
            out.add(card.at);
        }
        machine.networks = networks;
        // "PRIVATE_RANGES_ONLY" sends the rest past the network.
        match access.text("egress") {
            Some("ALL_TRAFFIC") => {}
            Some(_) => out.on_internet(true),
            None => out.on_internet(false),
        }
        self.no_inbound(&mut out, machine);
        out
    }

    /// A connector with a range of its own, which no subnetwork of the state has.
    fn connected(&self, c: &'a Resource) -> Card<'a> {
        let (found, sure) = match c.attrs.text("network") {
            Some(n) => self.named(NETWORK, n, c),
            None => (self.near(c), false),
        };
        let mut at = At::default();
        self.beyond(&mut at, c.attrs.text("network"), None, c, found.is_empty());
        for n in &found {
            at.on(&n.address, sure);
        }
        at.adrift = true;
        // It gets to the Internet by a NAT of the network, which only the subnetworks of the file show.
        at.on_internet(false);
        let mut networks: Vec<Option<&'a Address>> =
            found.iter().map(|n| Some(&n.address)).collect();
        if !sure {
            networks.push(None);
            at.unseen = true;
            at.say(format!(
                "the state does not hold the network of its connector; {NARROW}"
            ));
        }
        Card {
            at,
            networks,
            subnet: None,
            private: true,
        }
    }

    /// Nothing connects to it, and the rules that let in its tags let it in elsewhere.
    fn no_inbound(&self, at: &mut At<'a>, machine: Machine<'a>) {
        at.guards.clear();
        at.unsaid = machine.unsaid;
        at.guards.push((Guard::Source(Rc::new(machine)), true));
        at.behind(Guard::Stand(Stand::Shut), true);
    }

    // ---- Composer ---------------------------------------------------------------------------------------------------

    /// The nodes of an environment, in the user's network before the third generation and in one of Google's in it,
    /// and its web server. "If unspecified, no network-level access restrictions are applied."
    pub(super) fn composer_place(&self, r: &'a Resource) -> At<'a> {
        let Some(config) = first(&r.attrs, "config") else {
            return self.unknown_place(r, "the state does not give its configuration");
        };
        let image = first(config, "software_config").and_then(|s| s.text("image_version"));
        let third = image.is_some_and(|v| v.starts_with("composer-3"));
        let mut out = match first(config, "node_config") {
            None => self.unknown_place(r, "the state does not give the network of its nodes"),
            Some(node) => {
                let (network, subnetwork) = (node.text("network"), node.text("subnetwork"));
                let detached = third
                    && ["network", "subnetwork", "composer_network_attachment"]
                        .iter()
                        .all(|k| node.is_null(k) || node.has(k));
                let attachment = node.text("composer_network_attachment").is_some();
                let machine = Machine::made(r, node, "tags");
                if third {
                    let private = config.flag("enable_private_environment");
                    let mut at = if network.is_none()
                        && subnetwork.is_none()
                        && detached
                        && !attachment
                    {
                        let mut at = At::outside();
                        at.internet = None;
                        at.say(
                                "the state gives it no network of yours: its nodes run in one of Google's, and \
                                 nothing of yours is read as reached from them but by the Internet",
                            );
                        at
                    } else {
                        let card = self.card(network, subnetwork, Some(false), r);
                        let mut at = card.at;
                        self.no_inbound(
                            &mut at,
                            Machine {
                                networks: card.networks,
                                ..machine
                            },
                        );
                        at
                    };
                    if private != Some(true) {
                        at.on_internet(private == Some(false));
                    }
                    at
                } else {
                    let address = match Block::of(config, "private_environment_config") {
                        Block::Given(_) => Some(false),
                        Block::None => Some(true),
                        Block::Unsaid => None,
                    };
                    let card = self.card(network, subnetwork, address, r);
                    let door = node_rules(&[card.subnet]);
                    let mut at = self.machine(vec![card], machine, true);
                    at.adrift = true;
                    at.behind(door.unwrap_or(Guard::Stand(Stand::Within)), true);
                    at.say("the endpoint of the cluster that it runs in is not read");
                    at
                }
            }
        };
        let ranges = first(config, "web_server_network_access_control")
            .map(|c| c.blocks("allowed_ip_range"));
        let cidrs: Vec<From<'a>> = ranges
            .into_iter()
            .flatten()
            .filter_map(|b| b.text("value"))
            .map(From::Cidr)
            .collect();
        out.on_internet(true);
        if cidrs.is_empty() {
            out.behind(Guard::Stand(Stand::Open), true);
            out.say("its web server lets in every address, by what the state gives; whoever connects still has to log in");
        } else {
            let name = "web server";
            out.behind(Guard::Own(Door { name, from: cidrs }), true);
        }
        out
    }

    // ---- GKE ----------------------------------------------------------------------------------------------------------

    /// Whether the nodes of a cluster have an external address.
    fn nodes_address(&self, c: &'a Resource) -> Option<bool> {
        match Block::of(&c.attrs, "private_cluster_config") {
            Block::Given(p) => p.flag("enable_private_nodes").map(|private| !private),
            Block::None => Some(true),
            Block::Unsaid => None,
        }
    }

    fn cluster_card(&self, c: &'a Resource, address: Option<bool>) -> Card<'a> {
        self.card(
            c.attrs.text("network"),
            c.attrs.text("subnetwork"),
            address,
            c,
        )
    }

    /// The nodes that the cluster itself gives, and its endpoints.
    pub(super) fn cluster_place(&self, c: &'a Resource) -> At<'a> {
        let base = self.nodes_address(c);
        let mut cards = vec![self.cluster_card(c, base)];
        let mut machine = Machine::unsaid(c);
        machine.unsaid = false;
        let mut configs: Vec<&'a Attrs> = c.attrs.blocks("node_config");
        for pool in c.attrs.blocks("node_pool") {
            configs.extend(pool.blocks("node_config"));
            for net in pool.blocks("network_config") {
                let address = own_address(net, base);
                if net.text("subnetwork").is_some() || address != base {
                    let subnetwork = net.text("subnetwork").or(c.attrs.text("subnetwork"));
                    cards.push(self.card(c.attrs.text("network"), subnetwork, address, c));
                }
                cards.extend(self.more_cards(net, c));
            }
        }
        for config in configs {
            let made = Machine::made(c, config, "tags");
            machine.tags.extend(made.tags);
            machine.unsaid |= made.unsaid;
            machine.runs(gke::node(config, c));
        }
        // The nodes that it makes by itself, as `gke` reads what they run as.
        let autopilot = c.attrs.flag("enable_autopilot") == Some(true);
        for auto in c.attrs.blocks("cluster_autoscaling") {
            if auto.flag("enabled") == Some(false) && !autopilot {
                continue;
            }
            let defaults = auto.blocks("auto_provisioning_defaults");
            machine.by_default |= defaults.is_empty();
            for config in defaults {
                machine.runs(gke::node(config, c));
            }
        }
        machine.unsaid |= !c.attrs.has("cluster_autoscaling");
        for auto in c.attrs.blocks("node_pool_auto_config") {
            for tags in auto.blocks("network_tags") {
                machine.tags.extend(tags.texts("tags"));
            }
        }
        for more in c.attrs.blocks("ip_allocation_policy") {
            for one in more.blocks("additional_ip_ranges_config") {
                cards.push(self.card(c.attrs.text("network"), one.text("subnetwork"), base, c));
            }
        }
        machine.node_of = Some(c.attrs.text("name").unwrap_or_default());
        let subnets: Vec<Option<&'a Address>> = cards.iter().map(|x| x.subnet).collect();
        let mut out = self.machine(cards, machine, true);
        out.adrift = true;
        let door = node_rules(&subnets);
        let has_door = door.is_some();
        if let Some(door) = door {
            out.behind(door, true);
        }

        // ---- the control plane ----
        let private = Block::of(&c.attrs, "private_cluster_config");
        let authorized = Block::of(&c.attrs, "master_authorized_networks_config");
        let points = Block::of(&c.attrs, "control_plane_endpoints_config");
        if let Block::Given(p) = &private {
            if let Some(s) = p.text("private_endpoint_subnetwork") {
                out.add(
                    self.card(c.attrs.text("network"), Some(s), Some(false), c)
                        .at,
                );
            }
        }
        // Whom the endpoints let in by their addresses. `None`: anybody.
        let cidrs: Option<Vec<From<'a>>> = match &authorized {
            Block::Given(a) if a.has("cidr_blocks") => Some(
                a.blocks("cidr_blocks")
                    .into_iter()
                    .filter_map(|b| b.text("cidr_block"))
                    .map(From::Cidr)
                    .collect(),
            ),
            _ => None,
        };
        let flag = |key: &str| match &authorized {
            Block::Given(a) => a.flag(key),
            _ => None,
        };
        let door = |from: Vec<From<'a>>| {
            Guard::Own(Door {
                name: "control plane",
                from,
            })
        };
        match (&cidrs, flag("private_endpoint_enforcement_enabled")) {
            (Some(from), Some(true)) if has_door => out.behind(door(from.clone()), true),
            _ => out.behind(Guard::Stand(Stand::Within), true),
        }
        let off = matches!(&points, Block::Given(p) if first(p, "ip_endpoints_config").and_then(|i| i.flag("enabled")) == Some(false));
        let public = match &private {
            _ if off => Some(false),
            Block::None => Some(true),
            Block::Given(p) => p.flag("enable_private_endpoint").map(|private| !private),
            Block::Unsaid => None,
        };
        if public != Some(false) {
            out.on_internet(public == Some(true));
            // "Google Cloud external IP addresses" are those of any customer.
            match (cidrs, flag("gcp_public_cidrs_access_enabled")) {
                (Some(from), Some(false)) => out.behind(door(from), true),
                _ => {
                    let settled = public.is_some() && !matches!(authorized, Block::Unsaid);
                    out.behind(Guard::Stand(Stand::Open), settled);
                    out.say(
                        "its public endpoint lets in every address, or every one of Google Cloud, or the state does \
                         not say that it does not; whoever connects to it still has to be let in by the cluster",
                    );
                }
            }
        }
        // "The DNS-based endpoint" is limited by IAM and not by the authorized networks.
        let by_name = match &points {
            Block::None => Some(false),
            Block::Unsaid => None,
            Block::Given(p) => match Block::of(p, "dns_endpoint_config") {
                Block::None => Some(false),
                Block::Unsaid => None,
                Block::Given(d) => d.flag("allow_external_traffic"),
            },
        };
        if by_name != Some(false) {
            out.on_internet(by_name == Some(true));
            out.behind(Guard::Stand(Stand::Open), by_name == Some(true));
            out.say(match by_name {
                Some(_) => "its endpoint by a DNS name lets in every address; whoever connects to it still needs IAM",
                None => {
                    "the state does not say whether its endpoint by a DNS name lets in traffic from outside; it is \
                     read as open to everybody; an override of its attaches and its guardedBy narrows it"
                }
            });
        }
        out.say(
            "what its services and ingresses expose, with the rules that GKE makes for them, is in the cluster and not \
             in the state",
        );
        out
    }

    fn more_cards(&self, net: &'a Attrs, by: &'a Resource) -> Vec<Card<'a>> {
        let more = net.blocks("additional_node_network_configs").into_iter();
        more.map(|n| self.card(n.text("network"), n.text("subnetwork"), Some(false), by))
            .collect()
    }

    /// The nodes of a pool, in the network of its cluster.
    pub(super) fn pool_place(&self, n: &'a Resource, cluster: Option<&'a Resource>) -> At<'a> {
        let Some(c) = cluster else {
            return self.unknown_place(
                n,
                "the state does not settle its cluster, nor the network of that",
            );
        };
        let base = self.nodes_address(c);
        let (network, own) = (c.attrs.text("network"), c.attrs.text("subnetwork"));
        let of_cluster = self.cluster_card(c, base);
        let mut subnets = vec![of_cluster.subnet];
        let mut cards = Vec::new();
        match Block::of(&n.attrs, "network_config") {
            Block::None => cards.push(of_cluster),
            Block::Unsaid => {
                cards.push(of_cluster);
                cards.push(self.card(network, None, None, c));
            }
            Block::Given(net) => {
                let address = own_address(net, base);
                let subnetwork = net.text("subnetwork").or(own);
                cards.push(self.card(network, subnetwork, address, c));
                cards.extend(self.more_cards(net, c));
            }
        }
        let mut machine = Machine::unsaid(n);
        machine.unsaid = false;
        let configs = n.attrs.blocks("node_config");
        for config in &configs {
            let made = Machine::made(n, config, "tags");
            machine.tags.extend(made.tags);
            machine.unsaid |= made.unsaid;
            machine.runs(gke::node(config, n));
        }
        machine.unsaid |= configs.is_empty();
        machine.node_of = Some(c.attrs.text("name").unwrap_or_default());
        subnets.extend(cards.iter().map(|x| x.subnet));
        let mut out = self.machine(cards, machine, true);
        out.adrift = true;
        out.behind(
            node_rules(&subnets).unwrap_or(Guard::Stand(Stand::Within)),
            true,
        );
        out.say(
            "what the services and ingresses of its cluster expose on it is in the cluster and not in the state",
        );
        out
    }
}

/// Whether the nodes of a pool with this `network_config` have an external address. The provider writes what the API
/// gives, so null is not that it takes the setting of the cluster, `base`.
fn own_address(net: &Attrs, base: Option<bool>) -> Option<bool> {
    let private = net.flag("enable_private_nodes");
    private
        .map(|private| !private)
        .or(base.filter(|public| *public))
}

/// The rules that GKE makes for the nodes of a cluster: "The node IP address range or a superset of this node IP address
/// range" gets to them. `None` where the state does not show each subnetwork.
fn node_rules<'a>(subnets: &[Option<&'a Address>]) -> Option<Guard<'a>> {
    let known: BTreeSet<&'a Address> = subnets.iter().copied().collect::<Option<_>>()?;
    let from = known.into_iter().map(From::Network).collect();
    let name = "node rules";
    Some(Guard::Own(Door { name, from }))
}
