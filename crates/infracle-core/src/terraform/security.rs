//! The security of an AWS state (docs/compromise.md, S2a): a `Firewall` for each security group,
//! with the sources its ingress rules allow; `guardedBy` on what the groups guard; `forwardsTo`
//! and `keepsSource` on load balancers; a component for each external CIDR a rule allows; and
//! the notes. It runs once every mapping has declared what it declares, because a rule names
//! instances, networks and roles, and its declarations go after every other.

use super::build::Pass;
use super::channels::apis::LINK_V2;
use super::position::{declare_stands, At, From, Guard};
use super::skeleton::{Field, Identity, Kind, Proof, Stand, Target, Ty};
use super::state::{Address, Attrs, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The three forms of an ingress rule, by resource type.
pub(super) const RULE_TYPES: [&str; 2] = [
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
];

/// Writes the security of the state into the pass: the fields of the declarations already made,
/// and the firewalls, the implied denies, the external sources and the notes, which go last. The
/// firewalls are AWS's groups, then Google Cloud's rules, each in the order of the state; the
/// external sources, one per CIDR as written, are shared; the notes of S2a come before those of
/// S2b, and those of S2c (the zones, then the rules that allow Cloudflare's ranges) after.
pub(super) fn run(p: &mut Pass<'_>) {
    let mut externals: BTreeSet<String> = BTreeSet::new();
    let mut shared: Vec<String> = Vec::new();
    let mut stands: BTreeSet<Stand> = BTreeSet::new();
    let mut notes = aws(p, &mut externals, &mut shared, &mut stands);
    notes.extend(super::gcp_security::gcp(
        p,
        &mut externals,
        &mut shared,
        &mut stands,
    ));
    let (aws, gcp) = (p.compute, p.compute_gcp);
    let placed = (aws.list.iter().map(|c| (&c.of.address, &c.position)))
        .chain(gcp.list.iter().map(|c| (&c.of.address, &c.position)));
    let unseen: Vec<Identity> = placed
        .filter(|(_, position)| position.at().is_some_and(|at| at.unseen))
        .map(|(address, _)| Identity::Resource(address.clone()))
        .collect();
    declare_stands(p, &stands, &unseen);
    notes.extend(super::cloudflare::relays(p));
    if !externals.is_empty() || !shared.is_empty() {
        p.use_internet();
    }
    notes.extend(shared);
    for cidr in externals {
        let base = format!(
            "External{}",
            cidr.chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>()
                .trim_matches('_')
        );
        p.declare_security_identity(
            Identity::External(cidr.clone()),
            base,
            Ty::Component,
            cidr,
            vec![
                Field::Type("external"),
                Field::Scope("external"),
                Field::Attaches(vec![Target::Internet(Proof::Proven)]),
                Field::Compromisable(true),
            ],
        );
    }
    let mut seen = BTreeSet::new();
    notes.retain(|n| seen.insert(n.clone()));
    p.security_notes(notes);
}

/// The security groups of AWS (S2a): declares their firewalls and writes `guardedBy`,
/// `forwardsTo` and `keepsSource`. Adds the CIDRs of the external sources to `externals` and the
/// notes of Cloudflare's ranges to `shared`, and returns the other notes.
fn aws(
    p: &mut Pass<'_>,
    externals: &mut BTreeSet<String>,
    shared: &mut Vec<String>,
    stands: &mut BTreeSet<Stand>,
) -> Vec<String> {
    let ids = p.ids;
    let groups: Vec<&Resource> = ids.of_type("aws_security_group").to_vec();
    let by_id: HashMap<&str, &Resource> =
        groups.iter().filter_map(|g| Some((g.id()?, *g))).collect();
    let mut notes: Vec<String> = Vec::new();

    // ---- what the groups guard ----
    // The declarations that carry each group, by its id, whether the state has the group or not.
    let mut carriers: HashMap<&str, Vec<Identity>> = HashMap::new();
    let guarded: [(&str, &str); 5] = [
        ("aws_instance", "vpc_security_group_ids"),
        ("aws_lb", "security_groups"),
        ("aws_db_instance", "vpc_security_group_ids"),
        ("aws_rds_cluster", "vpc_security_group_ids"),
        ("aws_elasticache_replication_group", "security_group_ids"),
    ];
    for (tf_type, attr) in guarded {
        for r in ids.of_type(tf_type) {
            // A database or a cache is guarded on its members, not on its role. A member that is
            // a resource of its own (an Aurora instance) has its `guardedBy` compared there.
            let mut targets: Vec<(usize, Identity)> = p.members_of(&r.address);
            p.compare_guard(&r.address);
            for (_, identity) in &targets {
                if let Identity::Resource(member) = identity {
                    p.compare_guard(member);
                }
            }
            let mut gids = r.attrs.texts(attr);
            if gids.is_empty() {
                continue;
            }
            gids.sort_unstable();
            gids.dedup();
            // A role with no member has nothing to guard.
            let role = matches!(p.decl_kind(&r.address), Some(Kind::Role));
            if targets.is_empty() && !role {
                if let Some(i) = p.index_of(&r.address) {
                    targets.push((i, Identity::Resource(r.address.clone())));
                }
            }
            let missing: Vec<&str> = gids
                .iter()
                .copied()
                .filter(|g| !by_id.contains_key(g))
                .collect();
            for (i, identity) in targets {
                for g in &gids {
                    carriers.entry(g).or_default().push(identity.clone());
                }
                if missing.is_empty() {
                    let groups = gids
                        .iter()
                        .map(|g| Identity::Resource(by_id[g].address.clone()))
                        .collect();
                    p.add_fields(i, vec![Field::GuardedBy(groups)]);
                }
            }
            if !missing.is_empty() {
                notes.push(format!(
                    "{}: security group {} is no security group of the state, so its rules are \
                     unknown; no guardedBy is written and anyone the routes carry can connect",
                    r.address,
                    missing.join(", ")
                ));
            }
        }
    }

    // A VPC link is declared later, and a rule may allow its groups by an id that the state does not hold.
    for link in ids.of_type(LINK_V2) {
        for g in link.attrs.texts("security_group_ids") {
            let own = Identity::Resource(link.address.clone());
            carriers.entry(g).or_default().push(own);
        }
    }

    let compute = p.compute;
    let placed: Vec<(&Address, &At<'_>)> = compute
        .list
        .iter()
        .filter_map(|c| Some((&c.of.address, c.position.at()?)))
        .collect();
    let mut adrift: Vec<(Identity, &At<'_>)> = Vec::new();
    let mut unsaid: Vec<Identity> = Vec::new();
    for (address, at) in &placed {
        p.compare_guard(address);
        let identity = Identity::Resource((*address).clone());
        let mut own: Vec<(Identity, bool)> = Vec::new();
        for (guard, sure) in &at.guards {
            match guard {
                Guard::Group(id) => {
                    carriers.entry(id).or_default().push(identity.clone());
                    // What the state does not hold is in the guards by its stand.
                    if let Some(g) = by_id.get(id) {
                        own.push((Identity::Resource(g.address.clone()), *sure));
                    }
                }
                Guard::Stand(stand) => own.push((Identity::Stand(*stand), *sure)),
                Guard::Own(door) => own.push((door.identity(address), *sure)),
                Guard::Rules(_) | Guard::Source(_) => {}
            }
        }
        p.guard_compute(address, own, stands);
        adrift.extend(at.adrift.then(|| (identity.clone(), *at)));
        unsaid.extend(at.unsaid.then_some(identity));
    }

    // ---- the firewalls ----
    let networks = Networks::of(p);
    let vpcs = p.ids.of_type("aws_vpc");
    // Who may have an address of `net`, a source of a rule in the VPC `vpc`, that no subnet of the state shows.
    let others = |net: Block, vpc: Option<&str>| -> Vec<Identity> {
        let mut subnets = p.ids.of_type("aws_subnet").iter();
        let theirs = |s: &&&Resource| vpc.is_some() && s.attrs.text("vpc_id") == vpc;
        if subnets.any(|s| theirs(&s) && net.is_in(s.attrs.text("cidr_block"))) {
            return Vec::new();
        }
        let home = vpcs.iter().find(|v| vpc.is_some() && v.id() == vpc);
        let holds = |v: &Resource| net.is_in(v.attrs.text("cidr_block"));
        let local = home.is_some_and(|v| holds(v));
        let may = |at: &At<'_>| {
            let on = |v: &Resource| at.networks.iter().any(|(n, _)| **n == v.address);
            home.is_some_and(|v| on(v))
                || (!local && (at.unseen || vpcs.iter().any(|v| holds(v) && on(v))))
        };
        let may = adrift.iter().filter(|(_, at)| may(at));
        may.map(|(i, _)| i.clone()).collect()
    };
    let mut firewalls: Vec<(&Resource, Vec<Field>)> = Vec::new();
    for g in &groups {
        let mut admits = Admits::default();
        for rule in rules_of(g, p) {
            for cidr in &rule.cidrs {
                let read =
                    |cidr: &str, notes: &mut Vec<String>| networks.sources(cidr, &g.address, notes);
                let others = |net| others(net, g.attrs.text("vpc_id"));
                admits.cidr(cidr, read, others, &mut notes);
            }
            for s in &rule.groups {
                match by_id.get(s.as_str()) {
                    Some(source) => admits
                        .allows
                        .push(Identity::Resource(source.address.clone())),
                    None => {
                        // A group outside the state: the components that carry it, or may.
                        let carry = carriers.get(s.as_str()).into_iter().flatten();
                        admits.allows.extend(carry.chain(&unsaid).cloned());
                        notes.push(format!(
                            "{}: source security group {s} is no security group of the state; \
                             the components that carry it are allowed",
                            g.address
                        ));
                    }
                }
            }
            if rule.itself {
                admits.allows.push(Identity::Resource(g.address.clone()));
            }
            if !rule.prefix_lists.is_empty() {
                admits.all = true;
                notes.push(format!(
                    "{}: prefix list {} is not read; it is counted as allowing every source",
                    g.address,
                    rule.prefix_lists.join(", ")
                ));
            }
        }
        let fields = admits.fields(&g.address, externals, shared);
        firewalls.push((g, fields));
    }

    // ---- what the load balancers forward to ----
    let tg_by_arn: HashMap<&str, &Resource> = ids
        .of_type("aws_lb_target_group")
        .iter()
        .filter_map(|t| Some((t.arn()?, *t)))
        .collect();
    let lb_by_arn: HashMap<&str, &Resource> = ids
        .of_type("aws_lb")
        .iter()
        .filter_map(|l| Some((l.arn()?, *l)))
        .collect();
    let mut forwards: BTreeMap<&Address, Vec<&Resource>> = BTreeMap::new();
    let mut listener_lb: HashMap<&str, &Address> = HashMap::new();
    for l in ids.of_type("aws_lb_listener") {
        let Some(lb) = l
            .attrs
            .text("load_balancer_arn")
            .and_then(|a| lb_by_arn.get(a))
        else {
            continue;
        };
        if let Some(arn) = l.arn() {
            listener_lb.insert(arn, &lb.address);
        }
        let found = targets(&l.attrs.blocks("default_action"), l, &tg_by_arn, &mut notes);
        forwards.entry(&lb.address).or_default().extend(found);
    }
    for rule in ids.of_type("aws_lb_listener_rule") {
        let Some(lb) = rule
            .attrs
            .text("listener_arn")
            .and_then(|a| listener_lb.get(a))
        else {
            continue;
        };
        let found = targets(&rule.attrs.blocks("action"), rule, &tg_by_arn, &mut notes);
        forwards.entry(lb).or_default().extend(found);
    }
    for lb in ids.of_type("aws_lb") {
        p.compare_relay(lb);
        let Some(tgs) = forwards.get(&lb.address) else {
            continue;
        };
        let mut roles: Vec<Identity> = Vec::new();
        for t in tgs {
            let role = Identity::Resource(t.address.clone());
            if !roles.contains(&role) {
                roles.push(role);
            }
        }
        if roles.is_empty() {
            continue;
        }
        let keeps = lb.attrs.text("load_balancer_type") == Some("network")
            && tgs.iter().any(|t| !disables_client_ip(&t.attrs));
        let mut fields = vec![Field::ForwardsTo(roles)];
        if keeps {
            fields.push(Field::KeepsSource);
        }
        if let Some(i) = p.index_of(&lb.address) {
            p.add_fields(i, fields);
        }
    }

    // ---- the declarations that go last ----
    for (g, fields) in firewalls {
        p.declare_security(g, Ty::Firewall, fields);
    }
    for (address, at) in placed {
        for (guard, _) in &at.guards {
            let Guard::Own(door) = guard else {
                continue;
            };
            let mut admits = Admits::default();
            for from in &door.from {
                match from {
                    From::Cidr(cidr) => {
                        let read = |cidr: &str, notes: &mut Vec<String>| {
                            networks.sources(cidr, address, notes)
                        };
                        // AWS takes no private range for a door of these kinds.
                        admits.cidr(cidr, read, |_| Vec::new(), &mut notes);
                    }
                    From::Group(id) => match by_id.get(id) {
                        Some(g) => {
                            let group = Identity::Resource(g.address.clone());
                            admits.allows.push(group);
                        }
                        None => {
                            let carry = carriers.get(id).into_iter().flatten();
                            admits.allows.extend(carry.chain(&unsaid).cloned());
                            notes.push(format!(
                                "{address}: security group {id}, which may connect to it, is no security group of \
                                 the state; the components that carry it are allowed"
                            ));
                        }
                    },
                    From::Network(n) => admits.allows.push(Identity::Resource((*n).clone())),
                }
            }
            let fields = admits.fields(address, externals, shared);
            p.declare_door(address, door, fields);
        }
    }
    notes
}

/// Whom one firewall lets in, as its rules are read.
#[derive(Default)]
pub(super) struct Admits {
    pub all: bool,
    pub allows: Vec<Identity>,
    externals: Vec<String>,
    cloudflare: Cloudflare,
}

impl Admits {
    /// A CIDR of a rule. `read` gives what it allows, and `others` who may have an address in it that no network
    /// of the state shows.
    pub(super) fn cidr(
        &mut self,
        cidr: &str,
        read: impl Fn(&str, &mut Vec<String>) -> Sources,
        others: impl Fn(Block) -> Vec<Identity>,
        notes: &mut Vec<String>,
    ) {
        let cidr = &single_host(cidr);
        match self.cloudflare.read(cidr) {
            Some(Range::Within) => {
                self.allows.push(Identity::Internet);
                return;
            }
            Some(Range::Wider) => self.allows.push(Identity::Internet),
            None => {}
        }
        match read(cidr, notes) {
            Sources::All => self.all = true,
            Sources::These(found) => self.allows.extend(found),
            Sources::External => {
                self.externals.push(cidr.clone());
                self.allows.push(Identity::External(cidr.clone()));
            }
        }
        if let Some(net) = Block::parse(cidr).filter(|net| net.is_private()) {
            self.allows.extend(others(net));
        }
    }

    /// The field of the firewall of `owner`, with its external sources and the notes of Cloudflare's ranges.
    pub(super) fn fields(
        self,
        owner: &Address,
        externals: &mut BTreeSet<String>,
        shared: &mut Vec<String>,
    ) -> Vec<Field> {
        externals.extend(self.externals);
        if self.all {
            return vec![Field::AllowsAll];
        }
        self.cloudflare.notes(owner, shared);
        if self.allows.is_empty() {
            Vec::new()
        } else {
            vec![Field::Allows(self.allows)]
        }
    }
}

/// `preserve_client_ip` is `"false"`: the target group shows the balancer's address. The provider
/// writes it as a string; any other value, or none, keeps the client's.
fn disables_client_ip(tg: &Attrs) -> bool {
    tg.text("preserve_client_ip")
        .is_some_and(|t| t.eq_ignore_ascii_case("false"))
        || tg.flag("preserve_client_ip") == Some(false)
}

/// The target groups the `forward` actions of a listener or a listener rule name: the
/// `target_group_arn` of the action and those of its `forward` block. A forward action that
/// names none, or names one the state does not have, has a note.
fn targets<'a>(
    actions: &[&Attrs],
    owner: &Resource,
    tg_by_arn: &HashMap<&str, &'a Resource>,
    notes: &mut Vec<String>,
) -> Vec<&'a Resource> {
    let mut out = Vec::new();
    for a in actions {
        if a.text("type") != Some("forward") {
            continue;
        }
        let mut arns: Vec<&str> = a.text("target_group_arn").into_iter().collect();
        for f in a.blocks("forward") {
            arns.extend(
                f.blocks("target_group")
                    .iter()
                    .filter_map(|t| t.text("arn")),
            );
        }
        if arns.is_empty() {
            notes.push(format!(
                "{}: a forward action names no target group the state has",
                owner.address
            ));
        }
        for arn in arns {
            match tg_by_arn.get(arn) {
                Some(tg) => out.push(*tg),
                None => notes.push(format!(
                    "{}: target group {arn} is not in the state",
                    owner.address
                )),
            }
        }
    }
    out
}

/// One ingress rule, in any of its three forms.
struct Rule {
    cidrs: Vec<String>,
    /// The groups it names as sources, by id.
    groups: Vec<String>,
    /// `self`: the group itself.
    itself: bool,
    prefix_lists: Vec<String>,
}

/// Every ingress rule of the group `g`: its `ingress` blocks, then the `aws_security_group_rule`
/// of `type = "ingress"` and the `aws_vpc_security_group_ingress_rule` that name it. A refreshed
/// state has a rule of another resource in the group's `ingress` too; the sources are a set.
fn rules_of(g: &Resource, p: &Pass<'_>) -> Vec<Rule> {
    let texts = |a: &Attrs, names: &[&str]| -> Vec<String> {
        names
            .iter()
            .flat_map(|n| a.texts(n))
            .map(String::from)
            .collect()
    };
    let one = |a: &Attrs, names: &[&str]| -> Vec<String> {
        names
            .iter()
            .filter_map(|n| a.text(n))
            .map(String::from)
            .collect()
    };
    let mut out: Vec<Rule> = g
        .attrs
        .blocks("ingress")
        .into_iter()
        .map(|r| Rule {
            cidrs: texts(r, &["cidr_blocks", "ipv6_cidr_blocks"]),
            groups: texts(r, &["security_groups"]),
            itself: r.flag("self") == Some(true),
            prefix_lists: texts(r, &["prefix_list_ids"]),
        })
        .collect();
    let Some(gid) = g.id() else {
        return out;
    };
    for r in p.ids.of_type(RULE_TYPES[0]) {
        let a = &r.attrs;
        if a.text("type") == Some("ingress") && a.text("security_group_id") == Some(gid) {
            out.push(Rule {
                cidrs: texts(a, &["cidr_blocks", "ipv6_cidr_blocks"]),
                groups: one(a, &["source_security_group_id"]),
                itself: a.flag("self") == Some(true),
                prefix_lists: texts(a, &["prefix_list_ids"]),
            });
        }
    }
    for r in p.ids.of_type(RULE_TYPES[1]) {
        let a = &r.attrs;
        if a.text("security_group_id") == Some(gid) {
            out.push(Rule {
                cidrs: one(a, &["cidr_ipv4", "cidr_ipv6"]),
                groups: one(a, &["referenced_security_group_id"]),
                itself: false,
                prefix_lists: one(a, &["prefix_list_id"]),
            });
        }
    }
    out
}

/// Cloudflare's IP ranges (docs/compromise.md, S2c generation), from
/// <https://www.cloudflare.com/ips-v4> and <https://www.cloudflare.com/ips-v6>, read 2026-12-06.
/// The document lists the same 22; change both in one commit.
const CLOUDFLARE: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// How a source CIDR stands to Cloudflare's ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Range {
    /// Inside one: it allows `Internet`, and no other rule reads it.
    Within,
    /// Holds one and more: it allows `Internet` as well as what the other rules give.
    Wider,
}

/// The CIDRs of one firewall that are or hold ranges of Cloudflare, for its notes. Every
/// Cloudflare customer sends from these ranges, so a rule that allows them allows anyone on the
/// Internet (docs/compromise.md, Reading Cloudflare).
#[derive(Default)]
pub(super) struct Cloudflare {
    within: BTreeSet<String>,
    wider: BTreeSet<String>,
}

impl Cloudflare {
    /// How `cidr` (with a length; see [`single_host`]) stands to Cloudflare's ranges, kept for
    /// the notes. `0.0.0.0/0` and `::/0` allow every source before this rule and are `None`, as
    /// is a value that is no CIDR block.
    pub(super) fn read(&mut self, cidr: &str) -> Option<Range> {
        let net = Block::parse(cidr).filter(|n| n.len != 0)?;
        let ranges = || CLOUDFLARE.iter().filter_map(|c| Block::parse(c));
        let range = if ranges().any(|c| net.within(c)) {
            Range::Within
        } else if ranges().any(|c| c.within(net)) {
            Range::Wider
        } else {
            return None;
        };
        match range {
            Range::Within => self.within.insert(cidr.to_string()),
            Range::Wider => self.wider.insert(cidr.to_string()),
        };
        Some(range)
    }

    /// The notes of the firewall `owner`, when it does not allow every source anyway: one for
    /// the CIDRs inside Cloudflare's ranges, one for each that holds them.
    pub(super) fn notes(self, owner: &Address, out: &mut Vec<String>) {
        if !self.within.is_empty() {
            let verb = if self.within.len() == 1 { "is" } else { "are" };
            out.push(format!(
                "{owner}: {} {verb} within the IP ranges of Cloudflare, which every Cloudflare \
                 customer shares; read as allowing Internet",
                self.within.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        for cidr in self.wider {
            out.push(format!(
                "{owner}: {cidr} holds IP ranges of Cloudflare, which every Cloudflare customer \
                 shares; read as allowing Internet as well as what it holds besides"
            ));
        }
    }
}

/// What a CIDR of a rule allows.
pub(super) enum Sources {
    /// `0.0.0.0/0`, `::/0`: every source.
    All,
    These(Vec<Identity>),
    /// No network or instance of the model: the external source of the CIDR.
    External,
}

/// A CIDR block: its family, its network address with the host bits cleared, and its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Block {
    v6: bool,
    bits: u128,
    len: u32,
}

impl Block {
    /// A CIDR as `ipaddress.ip_network(text, strict=False)` reads it: host bits are dropped.
    pub(super) fn parse(text: &str) -> Option<Block> {
        let (addr, len) = text.split_once('/')?;
        let len: u32 = len.parse().ok()?;
        let (v6, bits) = match addr.parse::<Ipv4Addr>() {
            Ok(a) => (false, u128::from(u32::from(a))),
            Err(_) => (true, u128::from(addr.parse::<Ipv6Addr>().ok()?)),
        };
        let width = if v6 { 128 } else { 32 };
        if len > width {
            return None;
        }
        Some(Block {
            v6,
            bits: mask(bits, len, width),
            len,
        })
    }

    fn width(self) -> u32 {
        if self.v6 {
            128
        } else {
            32
        }
    }

    /// `self` is inside `other`, or is it.
    pub(super) fn within(self, other: Block) -> bool {
        self.v6 == other.v6
            && self.len >= other.len
            && mask(self.bits, other.len, self.width()) == other.bits
    }

    /// Whether it is a range of private addresses, which a machine in a network of the user's may have.
    fn is_private(self) -> bool {
        const PRIVATE: [&str; 5] = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "fc00::/7",
        ];
        let mut all = PRIVATE.iter().filter_map(|p| Block::parse(p));
        all.any(|p| self.within(p))
    }

    /// Whether it lies in the CIDR `outer`.
    pub(super) fn is_in(self, outer: Option<&str>) -> bool {
        outer.and_then(Block::parse).is_some_and(|o| self.within(o))
    }

    fn is_host(self) -> bool {
        self.len == self.width()
    }
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.v6 {
            write!(f, "{}/{}", Ipv6Addr::from(self.bits), self.len)
        } else {
            write!(f, "{}/{}", Ipv4Addr::from(self.bits as u32), self.len)
        }
    }
}

/// `bits` with all but the first `len` of `width` bits cleared.
fn mask(bits: u128, len: u32, width: u32) -> u128 {
    if len == 0 {
        return 0;
    }
    let keep = u128::MAX << (128 - len);
    (bits << (128 - width) & keep) >> (128 - width)
}

/// The networks of the model that have a CIDR, and the instances by private IP.
pub(super) struct Networks {
    /// The networks of the state with a CIDR (AWS: VPCs and subnets with their `cidr_block`;
    /// Google Cloud: the subnetworks that are not proxy-only), then the networks T2 wrote a
    /// `cidr` for, with the name of their declaration.
    list: Vec<(Block, Identity, String)>,
    instances: HashMap<u128, Address>,
}

impl Networks {
    /// The networks of the state `with` gives, by the CIDR attribute `attr`, then those T2 wrote
    /// a `cidr` for; and the instances by their address, the later one of two with the same.
    pub(super) fn new<'r>(
        p: &Pass<'_>,
        with: impl IntoIterator<Item = (&'r Resource, Option<&'r str>)>,
        instances: impl IntoIterator<Item = (&'r Address, &'r str)>,
    ) -> Self {
        let mut list = Vec::new();
        for (r, cidr) in with {
            let (Some(block), Some(name)) = (cidr.and_then(Block::parse), p.name_of(&r.address))
            else {
                continue;
            };
            list.push((
                block,
                Identity::Resource(r.address.clone()),
                name.as_str().to_string(),
            ));
        }
        for d in p.decls() {
            let Some(block) = d.fields.iter().find_map(|f| match f {
                Field::Cidr(c) => Block::parse(c),
                _ => None,
            }) else {
                continue;
            };
            list.push((block, d.identity.clone(), d.name.as_str().to_string()));
        }
        let instances = instances
            .into_iter()
            .filter_map(|(a, ip)| {
                let ip = ip.parse::<Ipv4Addr>().ok()?;
                Some((u128::from(u32::from(ip)), a.clone()))
            })
            .collect();
        Networks { list, instances }
    }

    /// The VPCs and subnets of AWS, and its instances by `private_ip`.
    fn of(p: &Pass<'_>) -> Self {
        let ids = p.ids;
        let with = ids
            .of_type("aws_vpc")
            .iter()
            .chain(ids.of_type("aws_subnet"))
            .map(|r| (*r, r.attrs.text("cidr_block")));
        let instances = ids
            .of_type("aws_instance")
            .iter()
            .filter_map(|r| Some((&r.address, r.attrs.text("private_ip")?)));
        Networks::new(p, with, instances)
    }

    /// What `cidr`, a source of a rule of `group`, allows (docs/compromise.md, S2a, Source rules).
    fn sources(&self, cidr: &str, group: &Address, notes: &mut Vec<String>) -> Sources {
        match whole(cidr, group, notes) {
            Some(net) => self.ladder(net, cidr, group, Vec::new(), notes),
            None => Sources::All,
        }
    }

    /// The rules 1 to 4 of S2a's Source rules for `net`, the block of `cidr`, a source of a
    /// rule of `group`. `found` is what an earlier rule of Google Cloud allows for it (the load
    /// balancers of a proxy-only subnetwork it overlaps): the networks inside it are added to
    /// them, and when there are none, `found` is the answer.
    pub(super) fn ladder(
        &self,
        net: Block,
        cidr: &str,
        group: &Address,
        mut found: Vec<Identity>,
        notes: &mut Vec<String>,
    ) -> Sources {
        // 1. The widest networks inside it: a narrower one is part of a wider one.
        let inside: Vec<&(Block, Identity, String)> =
            self.list.iter().filter(|(n, _, _)| n.within(net)).collect();
        if !inside.is_empty() {
            found.extend(
                inside
                    .iter()
                    .filter(|(n, _, _)| !inside.iter().any(|(m, _, _)| m != n && n.within(*m)))
                    .map(|(_, identity, _)| identity.clone()),
            );
            return Sources::These(found);
        }
        if !found.is_empty() {
            return Sources::These(found);
        }
        // 2. One address: the instance that has it.
        if net.is_host() && !net.v6 {
            if let Some(instance) = self.instances.get(&net.bits) {
                return Sources::These(vec![Identity::Resource(instance.clone())]);
            }
        }
        // 3. The narrowest network it is part of, which allows more than the rule.
        let mut holder: Option<&(Block, Identity, String)> = None;
        for entry in self.list.iter().filter(|(n, _, _)| net.within(*n)) {
            if holder.is_none_or(|h| entry.0.len > h.0.len) {
                holder = Some(entry);
            }
        }
        if let Some((n, identity, name)) = holder {
            notes.push(format!(
                "{group}: {cidr} is part of {n}; the whole of {name} is allowed"
            ));
            return Sources::These(vec![identity.clone()]);
        }
        // 4. Nothing of the model: a source outside it.
        Sources::External
    }
}

/// `source` with the length of one host when it is a bare address (`10.0.16.2` is
/// `10.0.16.2/32`, `2001:db8::1` is `2001:db8::1/128`); anything else as it is. The rest of the
/// generator then sees what the same block written with its length would give, the name of the
/// external source included.
pub(super) fn single_host(source: &str) -> String {
    match source.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => format!("{source}/32"),
        Ok(IpAddr::V6(_)) => format!("{source}/128"),
        Err(_) => source.to_string(),
    }
}

/// The block of a CIDR of a rule of `owner`, or `None` when it allows every source:
/// `0.0.0.0/0`, `::/0`, and, with a note, a value that is no CIDR block.
pub(super) fn whole(cidr: &str, owner: &Address, notes: &mut Vec<String>) -> Option<Block> {
    let Some(net) = Block::parse(cidr) else {
        notes.push(format!(
            "{owner}: {cidr} is not a CIDR block; it is counted as allowing every source"
        ));
        return None;
    };
    (net.len != 0).then_some(net)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_drops_its_host_bits_and_knows_what_it_is_inside() {
        let b = |t: &str| Block::parse(t).unwrap();
        assert_eq!(b("10.0.0.10/16").to_string(), "10.0.0.0/16");
        assert!(b("10.0.1.0/24").within(b("10.0.0.0/16")));
        assert!(!b("10.0.0.0/16").within(b("10.0.1.0/24")));
        assert!(b("10.0.0.0/16").within(b("10.0.0.0/16")));
        assert!(!b("10.1.0.0/24").within(b("10.0.0.0/16")));
        assert!(b("2001:db8:1::/48").within(b("2001:db8::/32")));
        assert!(
            !b("2001:db8::/32").within(b("0.0.0.0/0")),
            "families differ"
        );
        assert_eq!(b("2001:db8::1/32").to_string(), "2001:db8::/32");
        assert!(b("10.0.0.10/32").is_host() && b("::1/128").is_host());
        assert_eq!(b("0.0.0.0/0").len, 0);
        assert_eq!(single_host("10.0.16.2"), "10.0.16.2/32");
        assert_eq!(single_host("2001:db8::1"), "2001:db8::1/128");
        for same in ["10.0.16.2/32", "10.0.0.0/8", "x", "10.0.0.0/33", ""] {
            assert_eq!(single_host(same), same);
        }
        for bad in ["10.0.0.0", "10.0.0.0/33", "x/8", "::/129"] {
            assert_eq!(Block::parse(bad), None, "{bad}");
        }
    }
}
