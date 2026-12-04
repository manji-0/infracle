//! What a state generates, as typed data: the declarations with their fields as references to
//! resource addresses. `import` writes it as text ([`render`](super::render)); `drift` compares
//! it with a model ([`drift`](super::drift)). Neither knows a Terraform resource type.

use super::state::Address;
use std::collections::BTreeSet;

/// The built-in types of the `aws` module the generator uses (docs/presets.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Preset {
    Vpc,
    Subnet,
    InternetGateway,
    NatGateway,
    Ec2Instance,
    RdsMultiAz,
    RdsSingleAz,
    SiteToSiteVpn,
    DirectConnect,
    TransitGateway,
    TransitGatewayMultiAz,
}

impl Preset {
    pub const MODULE: &'static str = "aws";

    pub const ALL: [Preset; 11] = [
        Preset::Vpc,
        Preset::Subnet,
        Preset::InternetGateway,
        Preset::NatGateway,
        Preset::Ec2Instance,
        Preset::RdsMultiAz,
        Preset::RdsSingleAz,
        Preset::SiteToSiteVpn,
        Preset::DirectConnect,
        Preset::TransitGateway,
        Preset::TransitGatewayMultiAz,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Preset::Vpc => "Vpc",
            Preset::Subnet => "Subnet",
            Preset::InternetGateway => "InternetGateway",
            Preset::NatGateway => "NatGateway",
            Preset::Ec2Instance => "Ec2Instance",
            Preset::RdsMultiAz => "RdsMultiAz",
            Preset::RdsSingleAz => "RdsSingleAz",
            Preset::SiteToSiteVpn => "SiteToSiteVpn",
            Preset::DirectConnect => "DirectConnect",
            Preset::TransitGateway => "TransitGateway",
            Preset::TransitGatewayMultiAz => "TransitGatewayMultiAz",
        }
    }

    /// For a type that has a Multi-AZ variant of the same kind: the variant. A declaration is
    /// of the right type only when it extends the variant exactly when the state calls for it,
    /// which `drift` reads (`DriftKind`). `None` when the kind of the declaration says it all.
    pub const fn multi_az_variant(self) -> Option<Preset> {
        match self {
            Preset::TransitGateway | Preset::TransitGatewayMultiAz => {
                Some(Preset::TransitGatewayMultiAz)
            }
            _ => None,
        }
    }

    const fn kind(self) -> Kind {
        match self {
            Preset::Vpc | Preset::Subnet => Kind::Network,
            Preset::InternetGateway
            | Preset::NatGateway
            | Preset::Ec2Instance
            | Preset::RdsSingleAz
            | Preset::TransitGateway
            | Preset::TransitGatewayMultiAz => Kind::Component,
            Preset::SiteToSiteVpn | Preset::DirectConnect => Kind::Link,
            Preset::RdsMultiAz => Kind::Role,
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
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::Domain => "domain",
            Kind::Network => "network",
            Kind::Link => "link",
            Kind::Component => "component",
            Kind::Role => "role",
        }
    }
}

/// The type annotation of a declaration: a built-in root, or a preset of `aws`.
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
    Internet,
    /// The VPC of a peering that the state does not have, by its id.
    Foreign(String),
}

/// The destination a route table entry is for: every destination, or one network. Only
/// `0.0.0.0/0` becomes `Default`; the Internet's table has one entry per public subnet.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RouteKey {
    Default,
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
    /// The resources a packet may go through that the state proves, as addresses. Empty when
    /// the state has a route to the key and proves no hop: the entry is not written, but
    /// `drift` still compares it.
    pub hops: Vec<Address>,
    /// Resources a model may add to `hops` without a difference: the generator cannot tell
    /// whether they carry the route, and says so in a note.
    pub may_add: Vec<Address>,
}

/// One role a component fulfils.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fulfil {
    pub role: Address,
    pub primary: bool,
}

/// One field of a generated declaration, in the order the declaration writes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    /// The `type` of a component the generator types with the root `Component`.
    Type(&'static str),
    In(Vec<Place>),
    PartOf(Address),
    Attaches(Vec<Target>),
    /// The two ends of a link.
    Between(Vec<Target>),
    Routes(Vec<RouteEntry>),
    /// The destination CIDR a network stands for.
    Cidr(String),
    Fulfils(Vec<Fulfil>),
    Needs(u32),
    /// A figure the model must state for the type to check, not one the state holds.
    Switchover(&'static str),
    Replication(&'static str),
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
    /// The VPC of a peering that the state does not have, by its id.
    Foreign(String),
    /// One member of a Multi-AZ role, which the role's resource backs.
    Part,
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

impl Decl {
    /// The resource the declaration writes as `terraform`.
    pub fn address(&self) -> Option<&Address> {
        match &self.identity {
            Identity::Resource(a) => Some(a),
            _ => None,
        }
    }

    pub fn places(&self) -> Vec<&Place> {
        self.fields
            .iter()
            .filter_map(|f| match f {
                Field::In(places) => Some(places.iter()),
                _ => None,
            })
            .flatten()
            .collect()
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

/// Everything a state generates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Skeleton {
    /// In the order of the generated file: regions, zones, the Internet, then the resources.
    pub decls: Vec<Decl>,
    /// What the generator left out of a declaration, and why.
    pub notes: Vec<String>,
    pub not_modeled: Vec<NotModeled>,
}

impl Skeleton {
    /// The declaration written for a resource.
    pub fn decl(&self, address: &Address) -> Option<&Decl> {
        self.decls.iter().find(|d| d.address() == Some(address))
    }

    /// The declarations that fulfil `role` and that no single resource backs: the primary and
    /// the standby of a Multi-AZ database.
    pub fn parts_of<'a>(&'a self, role: &'a Address) -> impl Iterator<Item = &'a Decl> {
        self.decls.iter().filter(move |d| {
            d.identity == Identity::Part && d.fulfils().iter().any(|f| &f.role == role)
        })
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
