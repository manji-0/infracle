//! One pass over a state: every mapping of the [registry](super::registry) that declares
//! something runs over the resources of its type, and the pass collects what they declare.
//! `import` and `drift` both call [`build`], so they read the state by the same rules.

use super::hybrid::Hybrid;
use super::registry::{self, Disposition};
use super::skeleton::{
    Decl, DeclName, Field, Identity, NotModeled, Place, Preset, RouteEntry, RouteKey, Skeleton, Ty,
};
use super::state::{Address, Resource, State};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

/// A state that lacks something a mapping needs to place a resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    MissingAttr {
        address: Address,
        attr: &'static str,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::MissingAttr { address, attr } => {
                write!(f, "{address}: the state has no `{attr}`")
            }
        }
    }
}

impl std::error::Error for BuildError {}

/// The declarations and notes of a state, by the mappings of the registry.
pub fn build(state: &State) -> Result<Skeleton, BuildError> {
    let ids = Ids::new(state);
    let (hybrid, notes) = Hybrid::analyze(&ids);
    let mut pass = Pass::new(&ids, &hybrid, notes);
    for mapping in registry::MAPPINGS {
        if let Disposition::Declares(rule) = mapping.disposition {
            for resource in ids.of_type(mapping.tf_type) {
                rule(resource, &mut pass)?;
            }
        }
    }
    Ok(pass.finish(state))
}

/// The resources of a state found by `id` and by type.
pub struct Ids<'a> {
    by_id: HashMap<&'a str, &'a Resource>,
    by_type: HashMap<&'a str, Vec<&'a Resource>>,
}

impl<'a> Ids<'a> {
    fn new(state: &'a State) -> Self {
        let mut ids = Ids {
            by_id: HashMap::new(),
            by_type: HashMap::new(),
        };
        for r in &state.resources {
            if let Some(id) = r.id() {
                ids.by_id.entry(id).or_insert(r);
            }
            ids.by_type.entry(&r.tf_type).or_default().push(r);
        }
        ids
    }

    /// The resources of a type, in the order of the state.
    pub fn of_type(&self, tf_type: &str) -> &[&'a Resource] {
        self.by_type.get(tf_type).map_or(&[], Vec::as_slice)
    }

    pub fn by_id(&self, id: &str) -> Option<&'a Resource> {
        self.by_id.get(id).copied()
    }
}

/// A piece of a note: its text, or the name of the declaration of a resource. A name is known
/// only when every declaration has been made, so a note that has one is finished last.
#[derive(Clone, Debug)]
pub(super) enum Piece {
    Text(String),
    Name(Address),
}

/// What the mappings write into while they run.
pub struct Pass<'a> {
    pub ids: &'a Ids<'a>,
    pub(super) hybrid: &'a Hybrid<'a>,
    names: Names,
    decls: Vec<Decl>,
    notes: Vec<Vec<Piece>>,
    /// The name of the declaration of each resource.
    named: HashMap<Address, DeclName>,
    /// The destination CIDRs behind each far side that a route names, in the order found.
    cidr_keys: Vec<(Address, String)>,
    /// The ids of the VPCs outside the state that a peering names.
    foreign: BTreeSet<String>,
    locations: BTreeSet<String>,
    regions: BTreeSet<String>,
    /// The region of each availability zone a resource names.
    zones: BTreeMap<String, String>,
    /// A subnet and the internet gateway its default route goes to: the Internet's table has
    /// one entry for it.
    public: Vec<(Address, Address)>,
    internet: bool,
}

impl<'a> Pass<'a> {
    fn new(ids: &'a Ids<'a>, hybrid: &'a Hybrid<'a>, notes: Vec<Vec<Piece>>) -> Self {
        Pass {
            ids,
            hybrid,
            names: Names::new(),
            decls: Vec::new(),
            notes,
            named: HashMap::new(),
            cidr_keys: Vec::new(),
            foreign: BTreeSet::new(),
            locations: BTreeSet::new(),
            regions: BTreeSet::new(),
            zones: BTreeMap::new(),
            public: Vec::new(),
            internet: false,
        }
    }

    /// Writes what the generator left out of the file, and why.
    pub fn note(&mut self, text: impl Into<String>) {
        self.notes.push(vec![Piece::Text(text.into())]);
    }

    /// A note that names declarations.
    pub(super) fn note_pieces(&mut self, pieces: Vec<Piece>) {
        self.notes.push(pieces);
    }

    /// The region a resource is in.
    pub fn region(&mut self, r: &Resource) -> Result<Place, BuildError> {
        let region = require(r, "region")?;
        self.regions.insert(region.to_string());
        Ok(Place::Region(region.to_string()))
    }

    /// The Direct Connect location `name`.
    pub(super) fn location(&mut self, name: &str) -> Place {
        self.locations.insert(name.to_string());
        Place::Location(name.to_string())
    }

    /// Records that a route names the destination `cidr` behind the far side `far`.
    pub(super) fn use_cidr(&mut self, far: &Address, cidr: &str) {
        let key = (far.clone(), cidr.to_string());
        if !self.cidr_keys.contains(&key) {
            self.cidr_keys.push(key);
        }
    }

    /// The destinations behind the far side `far` that a route names, in the order found.
    pub(super) fn cidrs_behind(&self, far: &Address) -> Vec<String> {
        self.cidr_keys
            .iter()
            .filter(|(f, _)| f == far)
            .map(|(_, c)| c.clone())
            .collect()
    }

    /// Whether this is the first time the VPC outside the state `id` is named.
    pub(super) fn first_foreign(&mut self, id: &str) -> bool {
        self.foreign.insert(id.to_string())
    }

    /// The availability zone `zone`, in the region of `r`.
    pub fn zone(&mut self, r: &Resource, zone: &str) -> Result<Place, BuildError> {
        let Place::Region(region) = self.region(r)? else {
            unreachable!("region() gives a region")
        };
        self.zones.entry(zone.to_string()).or_insert(region);
        Ok(Place::Zone(zone.to_string()))
    }

    /// The resource `owner` names by `id` in `attr`, when it is a resource of the type `expect`.
    /// `None` when the attribute is not set; `None` and a note when the state has no such
    /// resource, or one of another type.
    pub fn resolve(&mut self, owner: &Resource, attr: &str, expect: &str) -> Option<&'a Resource> {
        let id = owner.attrs.text(attr)?;
        self.resolve_id(owner, attr, id, expect)
    }

    pub fn resolve_id(
        &mut self,
        owner: &Resource,
        attr: &str,
        id: &str,
        expect: &str,
    ) -> Option<&'a Resource> {
        match self.ids.by_id(id) {
            Some(found) if found.tf_type == expect => Some(found),
            Some(found) => {
                self.note(format!(
                    "{}: {attr} {id} is {}, which is not an {expect}",
                    owner.address, found.address
                ));
                None
            }
            None => {
                self.note(format!(
                    "{}: {attr} {id} is not in the state",
                    owner.address
                ));
                None
            }
        }
    }

    /// Records that the Internet is a network of the file: an internet gateway attaches to it.
    pub fn use_internet(&mut self) {
        self.internet = true;
    }

    /// Records that `subnet` sends its default route to the internet gateway `gateway`.
    pub fn public_subnet(&mut self, subnet: &Address, gateway: &Address) {
        self.public.push((subnet.clone(), gateway.clone()));
    }

    /// Declares what the resource `r` writes and returns the name of the declaration.
    pub fn declare(&mut self, r: &Resource, ty: Ty, fields: Vec<Field>) -> DeclName {
        let name = self.names.claim(base_name(r));
        self.named.insert(r.address.clone(), name.clone());
        self.decls.push(Decl {
            name: name.clone(),
            ty,
            label: r.address.to_string(),
            identity: Identity::Resource(r.address.clone()),
            fields,
        });
        name
    }

    /// Declares something no resource of its own backs: a destination, a VPC outside the state.
    pub(super) fn declare_anon(
        &mut self,
        identity: Identity,
        base: String,
        label: String,
        fields: Vec<Field>,
    ) {
        let name = self.names.claim(base);
        self.decls.push(Decl {
            name,
            ty: Ty::Network,
            label,
            identity,
            fields,
        });
    }

    /// Declares a part of what the resource `r` writes, with no address of its own: the name
    /// is the name of the whole and a suffix.
    pub fn declare_part(
        &mut self,
        whole: &DeclName,
        suffix: &str,
        r: &Resource,
        ty: Ty,
        fields: Vec<Field>,
    ) {
        let name = self.names.claim(format!("{}{suffix}", whole.as_str()));
        self.decls.push(Decl {
            name,
            ty,
            label: format!("{} ({})", r.address, suffix.to_lowercase()),
            identity: Identity::Part,
            fields,
        });
    }

    fn finish(mut self, state: &State) -> Skeleton {
        let mut head = Vec::new();
        for region in &self.regions {
            head.push(Decl {
                name: self.names.claim(camel(region)),
                ty: Ty::Region,
                label: region.clone(),
                identity: Identity::Place(Place::Region(region.clone())),
                fields: Vec::new(),
            });
        }
        for (zone, region) in &self.zones {
            head.push(Decl {
                name: self.names.claim(camel(zone)),
                ty: Ty::Zone,
                label: zone.clone(),
                identity: Identity::Place(Place::Zone(zone.clone())),
                fields: vec![Field::In(vec![Place::Region(region.clone())])],
            });
        }
        for location in &self.locations {
            head.push(Decl {
                name: self.names.claim(camel(&format!("dx location {location}"))),
                ty: Ty::Domain,
                label: location.clone(),
                identity: Identity::Place(Place::Location(location.clone())),
                fields: Vec::new(),
            });
        }
        if self.internet {
            self.public.sort();
            let entries: Vec<RouteEntry> = self
                .public
                .iter()
                .map(|(subnet, gateway)| RouteEntry {
                    key: RouteKey::Network(subnet.clone()),
                    hops: vec![gateway.clone()],
                    may_add: Vec::new(),
                })
                .collect();
            head.push(Decl {
                name: self.names.claim("Internet".to_string()),
                ty: Ty::Network,
                label: "インターネット".to_string(),
                identity: Identity::Internet,
                fields: if entries.is_empty() {
                    Vec::new()
                } else {
                    vec![Field::Routes(entries)]
                },
            });
        }
        head.append(&mut self.decls);
        let not_modeled = state
            .resources
            .iter()
            .filter(|r| registry::mapping_of(&r.tf_type).is_none())
            .map(|r| NotModeled {
                address: r.address.clone(),
                tf_type: r.tf_type.clone(),
            })
            .collect();
        let notes = self
            .notes
            .iter()
            .map(|pieces| {
                pieces
                    .iter()
                    .map(|p| match p {
                        Piece::Text(t) => t.clone(),
                        Piece::Name(a) => self
                            .named
                            .get(a)
                            .map_or_else(|| a.to_string(), |n| n.as_str().to_string()),
                    })
                    .collect::<String>()
            })
            .collect();
        Skeleton {
            decls: head,
            notes,
            not_modeled,
        }
    }
}

/// The attribute a mapping cannot do without.
pub fn require<'r>(r: &'r Resource, attr: &'static str) -> Result<&'r str, BuildError> {
    r.attrs.text(attr).ok_or_else(|| BuildError::MissingAttr {
        address: r.address.clone(),
        attr,
    })
}

/// CamelCase from the words of a name: `ap-northeast-1a` is `ApNortheast1a`.
fn camel(text: &str) -> String {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let (first, rest) = w.split_at(1);
            format!("{}{rest}", first.to_ascii_uppercase())
        })
        .collect()
}

/// The name a resource's declaration starts from: `aws_subnet.private["a"]` is
/// `SubnetPrivateA`, and a resource in modules has the module names in front.
fn base_name(r: &Resource) -> String {
    let mut name: String = r.address.module_names().into_iter().map(camel).collect();
    name.push_str(&camel(r.tf_type.strip_prefix("aws_").unwrap_or(&r.tf_type)));
    name.push_str(&camel(&r.name));
    match &r.index {
        Some(super::state::Index::Key(key)) => name.push_str(&camel(key)),
        Some(super::state::Index::Count(n)) => name.push_str(&n.to_string()),
        None => {}
    }
    name
}

/// The names the file uses, so that no two declarations share one and none takes the name of a
/// built-in type or of a preset.
struct Names {
    taken: BTreeSet<String>,
}

impl Names {
    fn new() -> Self {
        let builtins = [
            "Domain",
            "Region",
            "Zone",
            "Component",
            "Role",
            "Service",
            "Scenario",
            "Property",
            "Network",
            "Link",
            "Flow",
        ];
        let taken = builtins
            .into_iter()
            .chain(Preset::ALL.map(Preset::name))
            .map(String::from)
            .collect();
        Names { taken }
    }

    /// `base`, or `base` with the first number from 2 that makes it new. A name an identifier
    /// cannot start with gets an underscore in front.
    fn claim(&mut self, base: String) -> DeclName {
        let base = match base.chars().next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => base,
            _ => format!("_{base}"),
        };
        let mut name = base.clone();
        let mut n = 2;
        while !self.taken.insert(name.clone()) {
            name = format!("{base}{n}");
            n += 1;
        }
        DeclName(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camel_joins_the_words_of_a_name() {
        assert_eq!(camel("ap-northeast-1a"), "ApNortheast1a");
        assert_eq!(camel("private_default"), "PrivateDefault");
        assert_eq!(camel("注文"), "");
    }

    #[test]
    fn a_name_that_is_taken_gets_the_next_number() {
        let mut names = Names::new();
        assert_eq!(names.claim("SubnetA".into()).as_str(), "SubnetA");
        assert_eq!(names.claim("SubnetA".into()).as_str(), "SubnetA2");
        assert_eq!(names.claim("SubnetA".into()).as_str(), "SubnetA3");
    }

    #[test]
    fn the_name_of_a_type_is_taken_before_any_declaration() {
        let mut names = Names::new();
        assert_eq!(names.claim("Vpc".into()).as_str(), "Vpc2");
        assert_eq!(names.claim("Network".into()).as_str(), "Network2");
    }

    #[test]
    fn a_name_that_cannot_start_an_identifier_gets_an_underscore() {
        let mut names = Names::new();
        assert_eq!(names.claim("9netVpcMain".into()).as_str(), "_9netVpcMain");
    }
}
