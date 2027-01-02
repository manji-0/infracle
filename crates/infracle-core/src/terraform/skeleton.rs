//! What a state generates, as typed data: the declarations with their fields as references to
//! resource addresses. `import` writes it as text ([`render`](super::render)); `drift` compares
//! it with a model ([`drift`](super::drift)). Neither knows a Terraform resource type.

use super::state::Address;
use std::collections::{BTreeMap, BTreeSet};

/// The built-in types the generator uses (docs/presets.md), of the `aws`, the `gcp` and the
/// `cloudflare` module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Preset {
    Vpc,
    Subnet,
    InternetGateway,
    NatGateway,
    Ec2Instance,
    RdsMultiAz,
    RdsSingleAz,
    AuroraMultiAz,
    AuroraSingleAz,
    ElastiCacheMultiAz,
    ElastiCacheSingleAz,
    SiteToSiteVpn,
    DirectConnect,
    TransitGateway,
    TransitGatewayMultiAz,
    TransitGatewayNetwork,
    TransitGatewayMultiAzNetwork,
    Lambda,
    VpcNetwork,
    Subnetwork,
    CloudNat,
    GceInstance,
    GceMemoryOptimizedInstance,
    CloudLoadBalancing,
    CloudLoadBalancingStandardTier,
    CloudSqlEnterpriseHa,
    CloudSqlEnterprisePlusHa,
    MemorystoreRedisStandardHa,
    AlloyDbHa,
    AlloyDbReadPool,
    CloudRun,
    CloudFunctions,
    BusinessProxy,
    EnterpriseProxy,
    R2,
}

/// The modules of the presets, in the order the `import` lines are written.
pub const MODULES: [&str; 3] = ["aws", "gcp", "cloudflare"];

impl Preset {
    pub const ALL: [Preset; 35] = [
        Preset::Vpc,
        Preset::Subnet,
        Preset::InternetGateway,
        Preset::NatGateway,
        Preset::Ec2Instance,
        Preset::RdsMultiAz,
        Preset::RdsSingleAz,
        Preset::AuroraMultiAz,
        Preset::AuroraSingleAz,
        Preset::ElastiCacheMultiAz,
        Preset::ElastiCacheSingleAz,
        Preset::SiteToSiteVpn,
        Preset::DirectConnect,
        Preset::TransitGateway,
        Preset::TransitGatewayMultiAz,
        Preset::TransitGatewayNetwork,
        Preset::TransitGatewayMultiAzNetwork,
        Preset::Lambda,
        Preset::VpcNetwork,
        Preset::Subnetwork,
        Preset::CloudNat,
        Preset::GceInstance,
        Preset::GceMemoryOptimizedInstance,
        Preset::CloudLoadBalancing,
        Preset::CloudLoadBalancingStandardTier,
        Preset::CloudSqlEnterpriseHa,
        Preset::CloudSqlEnterprisePlusHa,
        Preset::MemorystoreRedisStandardHa,
        Preset::AlloyDbHa,
        Preset::AlloyDbReadPool,
        Preset::CloudRun,
        Preset::CloudFunctions,
        Preset::BusinessProxy,
        Preset::EnterpriseProxy,
        Preset::R2,
    ];

    /// The types of a Cloudflare zone by its plan. A plan with no SLA page is a root
    /// `Component`, which is the default of the group: `drift` reads a zone written with a
    /// root type as right only when the state's plan has no type.
    pub const PROXIES: &'static [Preset] = &[Preset::BusinessProxy, Preset::EnterpriseProxy];

    /// The type of an Aurora cluster, an ElastiCache replication group and a Memorystore
    /// instance by its configuration (docs/terraform.md, T5). Each is a role whatever its
    /// configuration, typed when the configuration meets the SLA's condition and a root `Role`
    /// otherwise, which is the default of the group.
    pub const AURORA: &'static [Preset] = &[Preset::AuroraMultiAz];
    pub const ELASTICACHE: &'static [Preset] = &[Preset::ElastiCacheMultiAz];
    pub const MEMORYSTORE: &'static [Preset] = &[Preset::MemorystoreRedisStandardHa];
    /// The same of an AlloyDB instance.
    pub const ALLOYDB: &'static [Preset] = &[Preset::AlloyDbHa, Preset::AlloyDbReadPool];

    pub const fn name(self) -> &'static str {
        match self {
            Preset::Vpc => "Vpc",
            Preset::Subnet => "Subnet",
            Preset::InternetGateway => "InternetGateway",
            Preset::NatGateway => "NatGateway",
            Preset::Ec2Instance => "Ec2Instance",
            Preset::RdsMultiAz => "RdsMultiAz",
            Preset::RdsSingleAz => "RdsSingleAz",
            Preset::AuroraMultiAz => "AuroraMultiAz",
            Preset::AuroraSingleAz => "AuroraSingleAz",
            Preset::ElastiCacheMultiAz => "ElastiCacheMultiAz",
            Preset::ElastiCacheSingleAz => "ElastiCacheSingleAz",
            Preset::SiteToSiteVpn => "SiteToSiteVpn",
            Preset::DirectConnect => "DirectConnect",
            Preset::TransitGateway => "TransitGateway",
            Preset::TransitGatewayMultiAz => "TransitGatewayMultiAz",
            Preset::TransitGatewayNetwork => "TransitGatewayNetwork",
            Preset::TransitGatewayMultiAzNetwork => "TransitGatewayMultiAzNetwork",
            Preset::Lambda => "Lambda",
            Preset::VpcNetwork => "VpcNetwork",
            Preset::Subnetwork => "Subnetwork",
            Preset::CloudNat => "CloudNat",
            Preset::GceInstance => "GceInstance",
            Preset::GceMemoryOptimizedInstance => "GceMemoryOptimizedInstance",
            Preset::CloudLoadBalancing => "CloudLoadBalancing",
            Preset::CloudLoadBalancingStandardTier => "CloudLoadBalancingStandardTier",
            Preset::CloudSqlEnterpriseHa => "CloudSqlEnterpriseHa",
            Preset::CloudSqlEnterprisePlusHa => "CloudSqlEnterprisePlusHa",
            Preset::MemorystoreRedisStandardHa => "MemorystoreRedisStandardHa",
            Preset::AlloyDbHa => "AlloyDbHa",
            Preset::AlloyDbReadPool => "AlloyDbReadPool",
            Preset::CloudRun => "CloudRun",
            Preset::CloudFunctions => "CloudFunctions",
            Preset::BusinessProxy => "BusinessProxy",
            Preset::EnterpriseProxy => "EnterpriseProxy",
            Preset::R2 => "R2",
        }
    }

    /// The built-in module the type is exported from.
    pub const fn module(self) -> &'static str {
        match self {
            Preset::Vpc
            | Preset::Subnet
            | Preset::InternetGateway
            | Preset::NatGateway
            | Preset::Ec2Instance
            | Preset::RdsMultiAz
            | Preset::RdsSingleAz
            | Preset::AuroraMultiAz
            | Preset::AuroraSingleAz
            | Preset::ElastiCacheMultiAz
            | Preset::ElastiCacheSingleAz
            | Preset::SiteToSiteVpn
            | Preset::DirectConnect
            | Preset::TransitGateway
            | Preset::TransitGatewayMultiAz
            | Preset::TransitGatewayNetwork
            | Preset::TransitGatewayMultiAzNetwork
            | Preset::Lambda => "aws",
            Preset::VpcNetwork
            | Preset::Subnetwork
            | Preset::CloudNat
            | Preset::GceInstance
            | Preset::GceMemoryOptimizedInstance
            | Preset::CloudLoadBalancing
            | Preset::CloudLoadBalancingStandardTier
            | Preset::CloudSqlEnterpriseHa
            | Preset::CloudSqlEnterprisePlusHa
            | Preset::MemorystoreRedisStandardHa
            | Preset::AlloyDbHa
            | Preset::AlloyDbReadPool
            | Preset::CloudRun
            | Preset::CloudFunctions => "gcp",
            Preset::BusinessProxy | Preset::EnterpriseProxy | Preset::R2 => "cloudflare",
        }
    }

    /// `module.Name`, as a model's type names it.
    pub fn qualified(self) -> String {
        format!("{}.{}", self.module(), self.name())
    }

    /// For a type the generator chooses among others of the same kind by an attribute of the
    /// resource: the group, with the type chosen by default last. `drift` reads it
    /// (`DriftKind`): a declaration is of the right type when it extends the type the state
    /// calls for and no other of the group. One that extends none of them is right only when
    /// the state calls for the default, as a root `Component` was for a single-AZ Transit
    /// Gateway before the groups. `None` when the kind of the declaration says it all.
    pub const fn group(self) -> Option<&'static [Preset]> {
        match self {
            Preset::TransitGateway | Preset::TransitGatewayMultiAz => {
                Some(&[Preset::TransitGatewayMultiAz, Preset::TransitGateway])
            }
            Preset::TransitGatewayNetwork | Preset::TransitGatewayMultiAzNetwork => Some(&[
                Preset::TransitGatewayMultiAzNetwork,
                Preset::TransitGatewayNetwork,
            ]),
            Preset::GceInstance | Preset::GceMemoryOptimizedInstance => {
                Some(&[Preset::GceMemoryOptimizedInstance, Preset::GceInstance])
            }
            Preset::CloudLoadBalancing | Preset::CloudLoadBalancingStandardTier => Some(&[
                Preset::CloudLoadBalancingStandardTier,
                Preset::CloudLoadBalancing,
            ]),
            Preset::CloudSqlEnterpriseHa | Preset::CloudSqlEnterprisePlusHa => Some(&[
                Preset::CloudSqlEnterprisePlusHa,
                Preset::CloudSqlEnterpriseHa,
            ]),
            _ => None,
        }
    }

    const fn kind(self) -> Kind {
        match self {
            Preset::Vpc
            | Preset::Subnet
            | Preset::VpcNetwork
            | Preset::Subnetwork
            | Preset::TransitGatewayNetwork
            | Preset::TransitGatewayMultiAzNetwork => Kind::Network,
            Preset::InternetGateway
            | Preset::NatGateway
            | Preset::Ec2Instance
            | Preset::RdsSingleAz
            | Preset::AuroraSingleAz
            | Preset::ElastiCacheSingleAz
            | Preset::TransitGateway
            | Preset::TransitGatewayMultiAz
            | Preset::Lambda
            | Preset::CloudNat
            | Preset::GceInstance
            | Preset::GceMemoryOptimizedInstance
            | Preset::CloudLoadBalancing
            | Preset::CloudLoadBalancingStandardTier
            | Preset::CloudRun
            | Preset::CloudFunctions
            | Preset::BusinessProxy
            | Preset::EnterpriseProxy
            | Preset::R2 => Kind::Component,
            Preset::SiteToSiteVpn | Preset::DirectConnect => Kind::Link,
            Preset::RdsMultiAz
            | Preset::AuroraMultiAz
            | Preset::ElastiCacheMultiAz
            | Preset::CloudSqlEnterpriseHa
            | Preset::CloudSqlEnterprisePlusHa
            | Preset::MemorystoreRedisStandardHa
            | Preset::AlloyDbHa
            | Preset::AlloyDbReadPool => Kind::Role,
        }
    }
}

/// The kind of node a declaration makes: the root its type extends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Domain,
    Network,
    Link,
    Component,
    Role,
    Firewall,
    PermissionSet,
    /// A unit of IAM scope (docs/grant-scope.md, Scope).
    Account,
    /// A document attached to one permission set, that holds a deny (docs/grant-scope.md).
    Policy,
    /// An SCP, an RCP, a permissions boundary or a GCP deny rule (docs/guardrail-import.md).
    Guardrail,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::Domain => "domain",
            Kind::Network => "network",
            Kind::Link => "link",
            Kind::Component => "component",
            Kind::Role => "role",
            Kind::Firewall => "firewall",
            Kind::PermissionSet => "permission set",
            Kind::Account => "account",
            Kind::Policy => "policy",
            Kind::Guardrail => "guardrail",
        }
    }
}

/// The type annotation of a declaration: a built-in root, or a preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    Region,
    Zone,
    /// A domain with no level: a Direct Connect location.
    Domain,
    Network,
    Link,
    Component,
    Role,
    /// A security group (docs/compromise.md, S2a).
    Firewall,
    /// An IAM role or user, a service account, or an identity outside the state
    /// (docs/iam-import.md).
    PermissionSet,
    /// An AWS account or a provider of identities, a Google Cloud project, folder, organization
    /// or domain (docs/grant-scope.md, Scope).
    Account,
    /// A document of a set that holds a `Deny`, one per attachment (docs/grant-scope.md,
    /// Decision 2).
    Policy,
    /// An SCP, an RCP, a permissions boundary or a GCP deny rule (docs/guardrail-import.md).
    Guardrail,
    Preset(Preset),
}

impl Ty {
    pub fn name(self) -> &'static str {
        match self {
            Ty::Region => "Region",
            Ty::Zone => "Zone",
            Ty::Domain => "Domain",
            Ty::Network => "Network",
            Ty::Link => "Link",
            Ty::Component => "Component",
            Ty::Role => "Role",
            Ty::Firewall => "Firewall",
            Ty::PermissionSet => "PermissionSet",
            Ty::Account => "Account",
            Ty::Policy => "Policy",
            Ty::Guardrail => "Guardrail",
            Ty::Preset(p) => p.name(),
        }
    }

    pub fn kind(self) -> Kind {
        match self {
            Ty::Region | Ty::Zone | Ty::Domain => Kind::Domain,
            Ty::Network => Kind::Network,
            Ty::Link => Kind::Link,
            Ty::Component => Kind::Component,
            Ty::Role => Kind::Role,
            Ty::Firewall => Kind::Firewall,
            Ty::PermissionSet => Kind::PermissionSet,
            Ty::Account => Kind::Account,
            Ty::Policy => Kind::Policy,
            Ty::Guardrail => Kind::Guardrail,
            Ty::Preset(p) => p.kind(),
        }
    }
}

/// A declaration name in the generated file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeclName(pub(super) String);

impl DeclName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a declaration sits: the region, the availability zone or the Direct Connect location,
/// by the name AWS gives it. None has a Terraform address. A model's `Region` or `Zone` is this
/// place when its label is the name; so is a location's plain `Domain`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    Region(String),
    Zone(String),
    Location(String),
}

impl Place {
    pub fn name(&self) -> &str {
        match self {
            Place::Region(n) | Place::Zone(n) | Place::Location(n) => n,
        }
    }
}

/// What a network or a component attaches to. The Internet is a network of the generated file
/// that no resource backs, so it has no address.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Resource(Address),
    /// A network that the thing may be on, written `uncertain(X)` (docs/network.md, Attachments that may be missing).
    MayBeOn(Address),
    /// `Assumed` is written `uncertain(Internet)`: whether its routes lead there is not in the state
    /// (docs/terraform.md, Routes that the state does not settle).
    Internet(Proof),
    /// The VPC of a peering that the state does not have, by its id.
    Foreign(String),
    /// Such a network that the thing may be on.
    MayBeOnForeign(String),
}

/// The destination a route table entry is for: every destination, or one network. Only
/// `0.0.0.0/0` becomes `Default`; the Internet's table has one entry per public subnet.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RouteKey {
    Default,
    /// What is for the Internet alone, where `default` takes the rest.
    Internet,
    Network(Address),
    /// A destination CIDR behind the far side `far` of a VPN gateway.
    Cidr {
        far: Address,
        cidr: String,
    },
    /// The VPC of a peering that the state does not have, by its id.
    Foreign(String),
    /// Every destination behind the far side `far`: the route table takes routes propagated from
    /// a gateway on that side, which the state does not hold. Never written; it tells `drift`
    /// which hops a hand-written key behind `far` may have.
    Propagated {
        far: Address,
    },
}

impl RouteKey {
    /// What the key names, for the networks that are not `Default`.
    pub fn identity(&self) -> Option<Identity> {
        match self {
            RouteKey::Default => None,
            RouteKey::Internet => Some(Identity::Internet),
            RouteKey::Network(a) => Some(Identity::Resource(a.clone())),
            RouteKey::Cidr { far, cidr } => Some(Identity::Cidr {
                far: far.clone(),
                cidr: cidr.clone(),
            }),
            RouteKey::Foreign(id) => Some(Identity::Foreign(id.clone())),
            RouteKey::Propagated { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub key: RouteKey,
    /// The declarations a packet may go through that the state proves: resources, or the zone
    /// copies of a Transit Gateway attachment. Empty when the state has a route to the key and
    /// proves no hop: the entry is not written, but `drift` still compares it.
    pub hops: Vec<Identity>,
    /// `drop`: the state drops what is bound for the key, a blackhole of a Transit Gateway
    /// route table or a route the import cannot write (docs/tgw-route-tables.md).
    pub drop: bool,
    /// Resources a model may add to `hops` without a difference: the generator cannot tell
    /// whether they carry the route, and says so in a note.
    pub may_add: Vec<Address>,
    /// The state does not show the route: `hops` are those that it may go through, each written `uncertain(...)`
    /// (docs/terraform.md, Routes that the state does not settle).
    pub unread: bool,
}

/// One role a component fulfils: the role of a resource, or the edge of a Cloudflare zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fulfil {
    pub role: Identity,
    pub wrap: Wrap,
}

impl Fulfil {
    /// A plain membership in the role of the resource `role`.
    pub fn of(role: &Address) -> Self {
        Fulfil {
            role: Identity::Resource(role.clone()),
            wrap: Wrap::Plain,
        }
    }
}

/// The word around a role in `fulfils`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrap {
    Plain,
    Primary,
    /// `share(R, slots)`: a shard of a cluster-mode cache that holds `slots` hash slots
    /// (docs/shares.md, P40).
    Share(u32),
}

impl Wrap {
    pub fn primary_if(primary: bool) -> Wrap {
        if primary {
            Wrap::Primary
        } else {
            Wrap::Plain
        }
    }
}

/// A member of a Cloudflare role: the declaration of a resource of the state, or an origin the
/// state does not have, by its address as compared (lower case, no trailing dot).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    Resource(Address),
    External(String),
}

/// A `oneOf` of these places, as `drift` compares and reports it.
pub fn one_of(names: BTreeSet<String>) -> String {
    format!(
        "oneOf({})",
        names.into_iter().collect::<Vec<_>>().join(", ")
    )
}

/// What the state says of the zone of a part, where it does not hold the zone itself. An `override` may write a zone that
/// agrees with it (docs/terraform.md, A zone that the state does not hold).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnreadZone {
    /// The region the zone is in, when the state names it.
    pub region: Option<String>,
    /// The networks the part is on in each zone whose subnets the state shows.
    pub networks: BTreeMap<String, BTreeSet<Address>>,
    /// The state shows every zone the part may be in: those of `networks`.
    pub is_one_of_them: bool,
    /// A zone that it is not in: that of the primary for a standby, and the other way round.
    pub apart_from: Option<String>,
    /// The parts of its role are not all in one zone.
    pub is_apart: bool,
    /// A zone that this part or another of its role is in, and the state does not say which of them.
    pub one_is_in: Option<String>,
}

/// One field of a generated declaration, in the order the declaration writes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    /// The `type` of a component the generator types with the root `Component`.
    Type(&'static str),
    In(Vec<Place>),
    /// `in: oneOf(...)`: in one of these, and the state does not say which (docs/unknown-placement.md).
    InOneOf(Vec<Place>),
    /// `apart: "zone"`: the vendor does not put all the members of the role in one zone.
    Apart,
    /// The state does not hold the zone. Not written; `drift` takes a zone that agrees with it.
    ZoneUnread(UnreadZone),
    PartOf(Address),
    /// It is part of a VPC that the state does not have ([`Identity::Foreign`]).
    PartOfForeign(String),
    Attaches(Vec<Target>),
    /// The two ends of a link.
    Between(Vec<Target>),
    /// Where a packet that crosses a Transit Gateway attachment lands: the route table copies
    /// on the gateway's side, the attachment's subnets on the VPC's.
    EntersAt(Vec<Identity>),
    Routes(Vec<RouteEntry>),
    /// The destination CIDR a network stands for.
    Cidr(String),
    Fulfils(Vec<Fulfil>),
    Needs(u32),
    /// Any `needs` of the members will do (docs/replicas.md).
    Interchangeable,
    /// A figure the model must state for the type to check, not one the state holds.
    Switchover(&'static str),
    Replication(&'static str),
    /// The `mode` of a role whose type does not give one.
    Mode(&'static str),
    /// `quorum: "majority"` on a shards role.
    Quorum(&'static str),
    /// The hash slots a shard of a cluster-mode cache holds. Not written (an uneven split writes
    /// `share`); `drift` compares each shard's share with them.
    Slots(u32),
    /// The `scope` of a component that sits in no domain on purpose.
    Scope(&'static str),
    /// The resources whose declarations fulfil the role. Not written (each member writes its
    /// `fulfils`); `drift` compares the zones of the members.
    Members(Vec<Address>),
    /// The roles a role needs: the edge of a Cloudflare zone.
    Requires(Vec<Identity>),
    /// The host name or IP address an origin outside the state stands for.
    Address(String),
    /// The members of a Cloudflare role. Not written (each member writes its `fulfils`);
    /// `drift` compares them, with `needs`.
    Origins(Vec<Origin>),
    /// The firewalls that guard a component: the security groups in the order of their ids
    /// (docs/compromise.md, S2a), the firewall rules of Google Cloud by name, or the implied
    /// deny of its networks (S2b).
    GuardedBy(Vec<Identity>),
    /// The target groups a load balancer forwards to, as roles, in the order found. A VPC link forwards to the
    /// [entry](Identity::Entry) of each load balancer behind it.
    ForwardsTo(Vec<Identity>),
    /// `keepsSource: true`: a Network Load Balancer that keeps the client's address.
    KeepsSource,
    /// `passthrough: true`: a GCP passthrough Network Load Balancer (docs/compromise.md, S2b).
    Passthrough,
    /// `allowsAll: true`: a group that allows every source.
    AllowsAll,
    /// The sources a group allows. Written by name, each once.
    Allows(Vec<Identity>),
    /// The components and accounts that may put a message in a channel (docs/compromise.md,
    /// S3b). Written by name, each once.
    Senders(Vec<Identity>),
    /// `sendersAll: true`: anyone may put a message in the channel.
    SendersAll,
    /// `sendersUnread: true`: somebody may whom the state does not show (docs/callers.md, Decision 3).
    SendersUnread,
    /// The readers role of a channel: the members it delivers to.
    DeliversTo(Vec<Identity>),
    Compromisable(bool),
    /// What a permission set may do and may not do (docs/iam-import.md). `allow` is always
    /// written; `deny` only when it has a statement.
    Allow(Vec<Statement>),
    Deny(Vec<Statement>),
    /// Who may assume a permission set, and whether the state proves each. Not there: `trusts` is left
    /// out.
    Trusts(Vec<(Identity, Proof)>),
    /// The permission sets a component's code runs as, and whether the state proves each: not so a login
    /// that what the component is given may hold (docs/compute-roles.md, Decision 6).
    RunsAs(Vec<(Identity, Hold)>),
    /// `shareable: true`: a component with a resource policy (docs/data-policies.md, Decision 5).
    Shareable,
    /// Whom a component's own policy lets in (docs/data-policies.md, Decision 6): the targets are
    /// permission sets and accounts.
    Admits(Vec<Statement>),
    /// The keys its data is under, and whether the reader itself needs the key (Decision 7).
    EncryptedWith(Vec<(Identity, KeyNeed)>),
    /// The sets whoever reads it holds, and whether the state proves each (Decision 9).
    Unlocks(Vec<(Identity, bool)>),
    /// The components that hold its code, and whether the state proves each (docs/compute-roles.md, Decision 7).
    CodeFrom(Vec<(Identity, bool)>),
    /// The `Policy` declarations attached to a set (docs/grant-scope.md, Decision 2).
    Policies(Vec<Identity>),
    /// Where a set, a component or a `Policy` lives: an `Account` declaration.
    Account(Identity),
    /// `partOf` of an `Account`: the account, folder or organization above it.
    Within(Identity),
    /// `anyone: true`: every attacker holds the set from the start.
    Anyone,
    /// The sets that may create the set (docs/grant-scope.md, Created principals).
    CreatedBy(Vec<Identity>),
    /// The sets a guardrail binds: sets, accounts, or `"*"` (docs/guardrail-import.md).
    Bounds(Vec<Grantee>),
    /// The accounts whose targets a guardrail applies to.
    Over(Vec<Identity>),
    /// The accounts that administer a guardrail (docs/guardrail-import.md, Decision 4).
    ManagedFrom(Vec<Identity>),
    /// Where the denials lie that a guardrail in no state stands for (docs/permission-questions.md, Decision 12).
    UnseenIn(Vec<Identity>),
}

/// `allow`, `deny` and `trusts` of a permission set (`None` when left out).
pub type Permissions<'a> = (
    &'a [Statement],
    &'a [Statement],
    Option<&'a [(Identity, Proof)]>,
);

/// Whether the state proves a right that the import writes, or a deny (docs/permission-questions.md,
/// Decision 2). A right that is only assumed is written `.uncertain()` or `uncertain(X)`, and an assumed
/// deny is one the import cannot say holds. There is no default: whoever makes an item says which it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[must_use = "a right that is only assumed is written with a mark"]
pub enum Proof {
    /// It holds in every completion of what the state does not say.
    Proven,
    /// It may not hold.
    Assumed,
}

impl Proof {
    pub fn when(holds: bool) -> Proof {
        match holds {
            true => Proof::Proven,
            false => Proof::Assumed,
        }
    }

    pub fn is_proven(self) -> bool {
        self == Proof::Proven
    }

    /// What needs both.
    pub fn and(self, other: Proof) -> Proof {
        self.max(other)
    }

    /// What either gives.
    pub fn or(self, other: Proof) -> Proof {
        self.min(other)
    }
}

/// What the state proves of a set that a component runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hold {
    /// It runs as it, and its code may do what the set may.
    Proven,
    /// It runs as it, so a model has to say so. Something else may keep its code from the rights: no metadata service,
    /// access scopes, a trust policy that does not let the service in. It is written with a mark.
    Barred,
    /// It may not run as it at all, and a model may leave it out.
    Assumed,
}

impl Hold {
    pub fn when(proven: bool) -> Hold {
        match proven {
            true => Hold::Proven,
            false => Hold::Assumed,
        }
    }

    /// The same where something may keep the code from the rights.
    pub(super) fn barred_if(self, barred: bool) -> Hold {
        match self {
            Hold::Proven if barred => Hold::Barred,
            other => other,
        }
    }
}

/// Whether whoever reads a component needs a key of its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyNeed {
    /// `K`: the service uses the key.
    No,
    /// `uncertain(caller(K))`: the state does not say.
    Maybe,
    /// `caller(K)`.
    Caller,
}

/// The deeds of a statement (docs/permissions.md, Statements), in the order a set writes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Deed {
    Read,
    Write,
    Delete,
    Assume,
    Pass,
    Grant,
    Revoke,
    Any,
}

impl Deed {
    /// The seven deeds `any` stands for, in order.
    pub const SEVEN: [Deed; 7] = [
        Deed::Read,
        Deed::Write,
        Deed::Delete,
        Deed::Assume,
        Deed::Pass,
        Deed::Grant,
        Deed::Revoke,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Deed::Read => "read",
            Deed::Write => "write",
            Deed::Delete => "delete",
            Deed::Assume => "assume",
            Deed::Pass => "pass",
            Deed::Grant => "grant",
            Deed::Revoke => "revoke",
            Deed::Any => "any",
        }
    }
}

/// What a statement names: a declaration, or the pattern `"*"`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grantee {
    Decl(Identity),
    Pattern(String),
}

/// `.from(N, ...)` (`negated` false) or `.notFrom(N, ...)` on the networks `networks`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Condition {
    pub negated: bool,
    pub networks: Vec<Identity>,
}

/// `deed(target, ...)` and its conditions, one item of `allow` or `deny`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub deed: Deed,
    pub targets: Vec<Grantee>,
    pub conditions: Vec<Condition>,
    pub proof: Proof,
}

/// What a declaration is, so that a reference to it is written with its name. A declaration of a
/// resource carries the address as `terraform`; the others are things no single resource backs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Identity {
    Resource(Address),
    /// A region or a zone, known by its label.
    Place(Place),
    Internet,
    /// A destination CIDR behind the far side `far`, which has no resource of its own.
    Cidr {
        far: Address,
        cidr: String,
    },
    /// A network that the state does not have, by its id: the VPC of a peering or of a subnet, or the subnet of a NAT
    /// gateway.
    Foreign(String),
    /// A gateway that the state does not have: an internet gateway by the id of its VPC, which has one at most, or
    /// what else a default route goes to by its own.
    Gateway(String),
    /// One member of a role that the role's resource backs (the primary and the standby of a
    /// Multi-AZ database, a node of a cache), by the suffix of its name in lower case, as its
    /// label ends.
    Part(String),
    /// The edge of the Cloudflare zone of this address: the role its component fulfils.
    Edge(Address),
    /// One shard of the cluster-mode cache `group`, by its `node_group_id`: a failover role of
    /// its nodes that is a member of the group's shards role (docs/cluster-mode.md).
    Shard {
        group: Address,
        shard: String,
    },
    /// An origin of a Cloudflare role that is no resource of the state, by its address as
    /// compared.
    Origin(String),
    /// A source outside the model that a security group allows, by the CIDR the rule writes
    /// (docs/compromise.md, S2a).
    External(String),
    /// The firewall that refuses every connection to the instances of the network `network`
    /// that no rule of the state admits: the implied deny of a VPC network (docs/compromise.md,
    /// S2b).
    ImpliedDeny(Address),
    /// A guard that stands for something the state does not say.
    Stand(Stand),
    /// Whom an attribute of a component lets in to it, a public endpoint or the remote access of a node group, by its
    /// label.
    Door(String),
    /// A member of the role `role` that no resource of its own backs, by its part (`primary`,
    /// `standby`, `node2`), as a source a security group allows: the declaration whose identity
    /// is [`Identity::Part`].
    Member {
        role: Address,
        part: String,
    },
    /// The role of the readers of the queue or topic of this address: the functions, queues and
    /// topics its mappings and subscriptions deliver to (docs/compromise.md, S3b); for a Pub/Sub
    /// topic, the services, functions, instances and topics its subscriptions deliver to (S3c).
    Readers(Address),
    /// An AWS account other than the one the channels are in, by its id: the external component
    /// that stands for whoever may act for it.
    Account(String),
    /// A principal of Google Cloud outside the state that may publish to a topic, by the `member`
    /// of its grant (`user:ops@example.com`): the external component an attacker may take over
    /// (docs/compromise.md, S3c).
    Principal(String),
    /// The entry of the load balancer or forwarding rule of this address: the role it fulfils
    /// alone, which a service requires to reach it (docs/terraform.md, Entry and forwarding targets).
    Entry(Address),
    /// One zone copy of a Transit Gateway attachment or route table resource, or the one
    /// declaration of an attachment in appliance mode (`zone` none). It writes the resource's
    /// address as `terraform` (docs/tgw-route-tables.md).
    Copy {
        of: Address,
        zone: Option<String>,
    },
    /// One zone copy of the default route table of the Transit Gateway `gateway`, which the
    /// gateway resource makes: it writes the gateway's address as `terraform`.
    DefaultTable {
        gateway: Address,
        zone: String,
    },
    /// A principal outside the state as a permission set, by its label: another AWS account
    /// (`arn:aws:iam::444455556666:root`), an identity provider, `*`, a Google Cloud member
    /// (`user:ops@example.com`) or a service account with no resource (docs/iam-import.md).
    Credential(String),
    /// An `Account` declaration, by a key of its provider and id: `aws:111111111111`,
    /// `gcp-project:p`, `gcp-folder:123`, `gcp-organization:999`, `domain:example.com`
    /// (docs/grant-scope.md, Scope).
    Scope(String),
    /// A `Policy` declaration: the document, by its owner as notes name it, attached to the set
    /// `holder` (docs/grant-scope.md, Decision 2).
    /// `terraform`: the resource of the state that is this one attachment, written as the
    /// declaration's `terraform` (an inline policy, or the attachment of a managed one).
    Document {
        doc: String,
        holder: Box<Identity>,
        terraform: Option<Address>,
    },
    /// The set a principal of the state may create, by kind and account: `role:111111111111`
    /// (docs/grant-scope.md, Created principals).
    Created(String),
    /// A `Guardrail` declaration, by a key of what it is made from (`boundary:aws_iam_role.atk`,
    /// `org:<attachment>:<account>:<group>`), with its label and the resource it writes as
    /// `terraform` (docs/guardrail-import.md). Copies that share a resource differ by label,
    /// which `drift` keys them by (Decision 15).
    Guardrail {
        key: String,
        label: String,
        terraform: Option<Address>,
    },
}

impl Identity {
    /// The resource a declaration with this identity writes as `terraform`.
    pub fn terraform(&self) -> Option<&Address> {
        self.source().filter(|a| !a.is_made())
    }

    /// The resource it is read from: the one it writes as `terraform`, or one
    /// [made](Address::made) for the import.
    pub(super) fn source(&self) -> Option<&Address> {
        match self {
            Identity::Resource(a) | Identity::Copy { of: a, .. } => Some(a),
            Identity::DefaultTable { gateway, .. } => Some(gateway),
            Identity::Document { terraform, .. } | Identity::Guardrail { terraform, .. } => {
                terraform.as_ref()
            }
            _ => None,
        }
    }
}

/// The label of [`Identity::Entry`].
pub(super) fn entry_label(of: &Address) -> String {
    format!("{of} (entry)")
}

/// A declaration the generator writes. `label` is the text of the `label` field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decl {
    pub name: DeclName,
    pub ty: Ty,
    pub label: String,
    pub identity: Identity,
    pub fields: Vec<Field>,
}

/// How the key of a guardrail that no state shows begins.
pub(super) const UNREAD: &str = "unread:";

impl Decl {
    /// Whether the declaration has fields that take a mark, and so says that its marks are written
    /// (`marked: true`, docs/permission-questions.md, Decision 2).
    pub fn takes_marks(&self) -> bool {
        matches!(
            self.ty.kind(),
            Kind::Component | Kind::PermissionSet | Kind::Policy | Kind::Guardrail
        )
    }

    /// Whether it stands for guardrails that no state shows.
    pub fn is_unread(&self) -> bool {
        matches!(&self.identity, Identity::Guardrail { key, .. } if key.starts_with(UNREAD))
    }

    /// The resource the declaration writes as `terraform`.
    pub fn address(&self) -> Option<&Address> {
        match &self.identity {
            Identity::Resource(a) if !a.is_made() => Some(a),
            _ => None,
        }
    }

    /// The resource the declaration writes as `terraform`: its own, or the one a zone copy is
    /// of.
    pub fn terraform(&self) -> Option<&Address> {
        self.identity.terraform()
    }

    /// Where a Transit Gateway attachment lands.
    pub fn enters_at(&self) -> Vec<&Identity> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::EntersAt(targets) => Some(targets.iter()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// The names of the places in `in`, as [`one_of`] writes those of a `oneOf`.
    pub fn places(&self) -> BTreeSet<String> {
        let names = |places: &[Place]| places.iter().map(|p| p.name().to_string()).collect();
        self.fields
            .iter()
            .flat_map(|f| match f {
                Field::In(places) => names(places),
                Field::InOneOf(places) => BTreeSet::from([one_of(names(places))]),
                _ => BTreeSet::new(),
            })
            .collect()
    }

    pub fn is_apart(&self) -> bool {
        self.fields.contains(&Field::Apart)
    }

    /// What the state says of the zone, where it does not hold it.
    pub fn unread_zone(&self) -> Option<&UnreadZone> {
        self.fields.iter().find_map(|f| match f {
            Field::ZoneUnread(zone) => Some(zone),
            _ => None,
        })
    }

    pub fn part_of(&self) -> Option<&Address> {
        self.fields.iter().find_map(|f| match f {
            Field::PartOf(a) => Some(a),
            _ => None,
        })
    }

    pub fn attaches(&self) -> Vec<&Target> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Attaches(targets) => Some(targets.iter()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    pub fn between(&self) -> Vec<&Target> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Between(targets) => Some(targets.iter()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    pub fn routes(&self) -> Option<&[RouteEntry]> {
        self.fields.iter().find_map(|f| match f {
            Field::Routes(entries) => Some(entries.as_slice()),
            _ => None,
        })
    }

    /// The members of a Cloudflare role.
    pub fn origins(&self) -> Option<&[Origin]> {
        self.fields.iter().find_map(|f| match f {
            Field::Origins(o) => Some(o.as_slice()),
            _ => None,
        })
    }

    /// The zones whose edge the role requires.
    pub fn edges(&self) -> Vec<&Address> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Requires(roles) => Some(roles.iter()),
                _ => None,
            })
            .flatten()
            .filter_map(|i| match i {
                Identity::Edge(zone) => Some(zone),
                _ => None,
            })
            .collect()
    }

    /// The resources that fulfil the role, when the state says which.
    pub fn members(&self) -> Option<&[Address]> {
        self.fields.iter().find_map(|f| match f {
            Field::Members(m) => Some(m.as_slice()),
            _ => None,
        })
    }

    /// The security groups that guard it, when it writes `guardedBy`.
    pub fn guarded_by(&self) -> Vec<&Identity> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::GuardedBy(groups) => Some(groups.iter()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// The roles a load balancer forwards to, whether it keeps the source, and whether it passes
    /// it through.
    pub fn relay(&self) -> (Vec<&Identity>, bool, bool) {
        let roles = self
            .fields
            .iter()
            .filter_map(|f| match f {
                Field::ForwardsTo(roles) => Some(roles.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        (
            roles,
            self.fields.contains(&Field::KeepsSource),
            self.fields.contains(&Field::Passthrough),
        )
    }

    /// For a firewall: whether it allows every source, and the sources it allows.
    pub fn allows(&self) -> (bool, Vec<&Identity>) {
        let sources = self
            .fields
            .iter()
            .filter_map(|f| match f {
                Field::Allows(sources) => Some(sources.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        (self.fields.contains(&Field::AllowsAll), sources)
    }

    /// For a permission set: `allow`, `deny` and `trusts` (`None` when left out). `None` for any
    /// other declaration.
    pub fn permissions(&self) -> Option<Permissions<'_>> {
        matches!(self.ty, Ty::PermissionSet | Ty::Policy).then(|| {
            let mut allow: &[Statement] = &[];
            let mut deny: &[Statement] = &[];
            let mut trusts = None;
            for f in &self.fields {
                match f {
                    Field::Allow(s) => allow = s,
                    Field::Deny(s) => deny = s,
                    Field::Trusts(t) => trusts = Some(t.as_slice()),
                    _ => {}
                }
            }
            (allow, deny, trusts)
        })
    }

    /// The permission sets a component runs as, and what the state proves of each.
    pub fn runs_as(&self) -> Vec<(&Identity, Hold)> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::RunsAs(sets) => Some(sets.iter().map(|(set, sure)| (set, *sure))),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// Whether somebody may send to the channel whom the state does not show.
    pub fn senders_unread(&self) -> bool {
        self.fields.contains(&Field::SendersUnread)
    }

    /// For a channel: whether anyone may send, the senders, and the roles it delivers to. `None`
    /// for a declaration that delivers to nothing.
    pub fn channel(&self) -> Option<(bool, Vec<&Identity>, Vec<&Identity>)> {
        let flat = |pick: fn(&Field) -> Option<&Vec<Identity>>| -> Vec<&Identity> {
            self.fields.iter().filter_map(pick).flatten().collect()
        };
        let delivers = self
            .fields
            .iter()
            .any(|f| matches!(f, Field::DeliversTo(_)));
        delivers.then(|| {
            (
                self.fields.contains(&Field::SendersAll),
                flat(|f| match f {
                    Field::Senders(s) => Some(s),
                    _ => None,
                }),
                flat(|f| match f {
                    Field::DeliversTo(r) => Some(r),
                    _ => None,
                }),
            )
        })
    }

    pub fn fulfils(&self) -> Vec<&Fulfil> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::Fulfils(roles) => Some(roles.iter()),
                _ => None,
            })
            .flatten()
            .collect()
    }
}

/// A resource of the state no mapping covers: listed as `// not modeled`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotModeled {
    pub address: Address,
    pub tf_type: String,
}

/// What a state does not prove of the fields that are written toward reachable, beside those that hold it
/// themselves ([`Field::RunsAs`]). A model may leave it out (docs/compute-roles.md, Implemented (P51f)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Assumed {
    /// By a channel and one of its senders: the sets of the sender's `runsAs` by which it may send. It may go
    /// where the model gives it none of them.
    pub senders: BTreeMap<(Address, Address), BTreeSet<Identity>>,
    /// The networks of a component that it only may be in. It has to be in some.
    pub networks: BTreeMap<Address, BTreeSet<Address>>,
    /// The firewalls that only may guard a component. With [`Stand::Open`] or [`Stand::Within`] among them it may be
    /// behind any other in their place, and always behind some.
    pub guards: BTreeMap<Address, BTreeSet<Identity>>,
}

/// The firewalls that stand for what a state does not say of a component, or for its being behind nothing that lets a
/// connection in (docs/compute-roles.md, Implemented (P51f)). They are shared by the components of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stand {
    /// Rules that the state does not hold, which may let in anybody.
    Open,
    /// The same of what has no public address: anybody but from the Internet.
    Within,
    /// Nothing connects to it.
    Shut,
}

impl Stand {
    pub(super) fn label(self) -> &'static str {
        match self {
            Stand::Open => "rules that the state does not hold",
            Stand::Within => "rules that the state does not hold, but for the Internet",
            Stand::Shut => "no connection is let in",
        }
    }
}

/// Everything a state generates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Skeleton {
    /// In the order of the generated file: regions, zones, the Internet, then the resources.
    pub decls: Vec<Decl>,
    /// What the generator left out of a declaration, and why.
    pub notes: Vec<String>,
    pub not_modeled: Vec<NotModeled>,
    /// The declarations whose attachment to the Internet `drift` compares: those of Google
    /// Cloud, where it is the way out of an instance and the way into a load balancer.
    pub internet_compared: BTreeSet<Address>,
    /// The declarations whose type is chosen among a group of presets and the root type of
    /// their kind, which is the default: a Cloudflare zone ([`Preset::PROXIES`]), an Aurora
    /// cluster, an ElastiCache replication group and a Memorystore instance.
    pub typed: BTreeMap<Address, &'static [Preset]>,
    /// The resources whose `guardedBy` `drift` compares: the instances, the load balancers and
    /// the databases (the parts of a Multi-AZ one, at its role).
    pub guarded: BTreeSet<Address>,
    /// The load balancers and forwarding rules, whose `forwardsTo`, `keepsSource` and
    /// `passthrough` `drift` compares.
    pub relays: BTreeSet<Address>,
    /// The load balancers and forwarding rules, whose `requires` the generator writes from
    /// their forwarding targets, so that none is an answer `drift` compares. Not a Cloudflare
    /// zone: the roles it forwards to require its edge instead.
    pub entries: BTreeSet<Address>,
    /// The components whose `runsAs` the import reads, which `drift` compares for a model with a
    /// `cannot` (docs/iam-import.md): instances, functions and services, and the compute of P51.
    pub runs_as: BTreeSet<Address>,
    pub assumed: Assumed,
    /// The generated tables the import read, with their fetch dates (docs/managed-templates.md,
    /// Decision 4), which the file's first line names.
    pub tables: Vec<String>,
    /// It says what the state does not prove. One of [`State::unmarked`](super::state::State::unmarked) does not.
    pub marked: bool,
}

impl Skeleton {
    /// The declaration written for a resource.
    pub fn decl(&self, address: &Address) -> Option<&Decl> {
        self.decls.iter().find(|d| d.address() == Some(address))
    }

    /// Every declaration that writes `address` as `terraform`: the resource's own, and the zone
    /// copies of a Transit Gateway attachment or route table.
    pub fn decls_of(&self, address: &Address) -> Vec<&Decl> {
        self.decls
            .iter()
            .filter(|d| d.terraform() == Some(address))
            .collect()
    }

    /// The declarations that fulfil `role` and that no single resource backs: the primary and
    /// the standby of a Multi-AZ database.
    pub fn parts_of<'a>(&'a self, role: &'a Address) -> impl Iterator<Item = &'a Decl> {
        self.decls
            .iter()
            .filter(move |d| matches!(d.identity, Identity::Part(_)) && part_of_role(d, role))
    }

    /// The resources whose declarations fulfil the role `role`, which no resource backs: the
    /// readers of a queue or a topic.
    pub fn fulfilling(&self, role: &Identity) -> Vec<&Address> {
        self.decls
            .iter()
            .filter(|d| d.fulfils().iter().any(|f| &f.role == role))
            .filter_map(|d| d.address())
            .collect()
    }

    /// The presets the declarations use, for the `import` line.
    pub fn presets(&self) -> BTreeSet<Preset> {
        self.decls
            .iter()
            .filter_map(|d| match d.ty {
                Ty::Preset(p) => Some(p),
                _ => None,
            })
            .collect()
    }
}

/// Whether the part `d` belongs to the role of the resource `role`: it fulfils the role, or a
/// shard of it (docs/cluster-mode.md).
pub(super) fn part_of_role(d: &Decl, role: &Address) -> bool {
    d.fulfils().iter().any(|f| match &f.role {
        Identity::Resource(r) => r == role,
        Identity::Shard { group, .. } => group == role,
        _ => false,
    })
}
