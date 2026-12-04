//! Where a model and a state disagree (docs/terraform.md, 食い違いの検査).
//!
//! The state is read by [`build`], the same pass `import` uses. For each declaration of the
//! model that writes a `terraform` address, the declaration the state generates for that
//! address is the expected one. Only what the generator makes from a state is compared: `in`,
//! `partOf`, `attaches`, `between`, the routes it proves and the zones and
//! attachments of the parts of a role; for a Cloudflare role, `needs`, its members and whether
//! it requires the edge of its zone.
//! Numbers, other `requires` and hand-written roles are the model's own.

use super::build::{build, BuildError};
use super::cloudflare::normal;
use super::skeleton::{Decl, Kind, Origin, Preset, RouteKey, Skeleton, Target, Ty};
use super::state::{Address, State};
use crate::diag::Code;
use crate::ids::{ComponentId, LinkId, NetworkId, RoleId};
use crate::model::{Hop, Model, RouteKey as ModelRouteKey, Target as Required};
use infracle_syntax::Span;
use std::collections::{BTreeMap, BTreeSet};

/// One difference between a model and a state. `span` is the declaration of the model, or
/// none for a resource the model does not declare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub code: Code,
    pub span: Option<Span>,
    pub message: String,
}

/// The hops of one route table entry. For the model, the hops it writes. For the state, the
/// hops the state proves, and the ones the model may add.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Hops {
    proven: BTreeSet<Address>,
    may_add: BTreeSet<Address>,
}

/// What is compared of a declaration, whether it is read from the model or from the state.
/// A reference to a declaration with no address is not part of it: the Internet of the
/// generated file has none, and a hand-written network cannot be told from the resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct View {
    /// The regions, zones and locations of `in`, by label.
    places: BTreeSet<String>,
    part_of: Option<Address>,
    attaches: BTreeSet<Address>,
    /// Whether it attaches to the Internet. `None` when that is not compared: the Internet has
    /// no address, and only a Google Cloud declaration's attachment to it is read from the
    /// state (an instance's external IP, a load balancer's scheme).
    internet: Option<bool>,
    /// The two ends of a link.
    between: BTreeSet<Address>,
    /// The entries of the route table, by destination. The route to every destination is always
    /// compared; the others are the ones the state has an entry for.
    routes: BTreeMap<RouteKey, Hops>,
    /// For a role: the zones of the members no resource backs. `None` for a role that has none.
    member_zones: Option<BTreeSet<String>>,
    /// For a role: the networks the members no resource backs attach to, and whether one
    /// attaches to the Internet (`None` when that is not compared). `None` for a role that has
    /// no such member.
    member_attaches: Option<(BTreeSet<Address>, Option<bool>)>,
    /// For a role whose members are resources (a backend service): the zones of each member,
    /// by address. `None` when the state does not say which resources fulfil the role.
    members: Option<BTreeMap<Address, BTreeSet<String>>>,
    /// For a Cloudflare role: `needs`, and the members by address. `None` for any other.
    needs: Option<u32>,
    origins: Option<BTreeSet<Origin>>,
    /// For the model: a member of a Cloudflare role that the state no longer has was left out.
    /// The state then makes an origin outside it from the same address, which is not compared:
    /// the missing declaration is the one finding of that cause.
    lost_member: bool,
    /// For a Cloudflare role: the zones whose edge it requires. For the state, the edge it was
    /// generated with; for the model, the zones of the members of the roles it requires (not
    /// softly). `None` for any other role.
    edges: Option<BTreeSet<Address>>,
}

impl View {
    /// The references to `apart` are not compared. For the model, `apart` is the addresses the
    /// state does not have: the missing declaration is the one finding of their cause. For the
    /// state, it is the resources no declaration writes: the `DriftUnmodeled` warning is.
    fn without(mut self, apart: &BTreeSet<Address>) -> View {
        if self.part_of.as_ref().is_some_and(|a| apart.contains(a)) {
            self.part_of = None;
        }
        self.attaches.retain(|a| !apart.contains(a));
        self.between.retain(|a| !apart.contains(a));
        if let Some(members) = &mut self.members {
            members.retain(|a, _| !apart.contains(a));
        }
        if let Some((attaches, _)) = &mut self.member_attaches {
            attaches.retain(|a| !apart.contains(a));
        }
        if let Some(origins) = &mut self.origins {
            let before = origins.len();
            origins.retain(|o| !matches!(o, Origin::Resource(a) if apart.contains(a)));
            self.lost_member |= origins.len() != before;
        }
        if let Some(edges) = &mut self.edges {
            edges.retain(|a| !apart.contains(a));
        }
        self.routes.retain(|key, _| match key {
            RouteKey::Network(a) => !apart.contains(a),
            RouteKey::Cidr { far, .. } | RouteKey::Propagated { far } => !apart.contains(far),
            RouteKey::Default | RouteKey::Foreign(_) => true,
        });
        for hops in self.routes.values_mut() {
            hops.proven.retain(|a| !apart.contains(a));
            hops.may_add.retain(|a| !apart.contains(a));
        }
        self
    }

    /// The routes in which `self`, read from the model, differs from `state`: a route the state
    /// proves is missing, or one the state does not allow is there. A key only the model has is
    /// compared too, so a route removed from the state is a difference. Hops with no address
    /// are the model's own and never compared; behind a side the table takes propagated routes
    /// from, that side's connections are allowed.
    fn route_differences(&self, state: &View) -> Vec<RouteKey> {
        let mut compared: BTreeSet<&RouteKey> = state
            .routes
            .keys()
            .chain(self.routes.keys())
            .filter(|k| !matches!(k, RouteKey::Propagated { .. }))
            .collect();
        compared.insert(&RouteKey::Default);
        let none = Hops::default();
        compared
            .into_iter()
            .filter(|key| {
                let model = self.routes.get(*key).unwrap_or(&none);
                let propagated = match key {
                    RouteKey::Cidr { far, .. } => {
                        state.routes.get(&RouteKey::Propagated { far: far.clone() })
                    }
                    _ => None,
                };
                let state = state.routes.get(*key).or(propagated).unwrap_or(&none);
                !(state.proven.is_subset(&model.proven)
                    && model.proven.is_subset(&(&state.proven | &state.may_add)))
            })
            .cloned()
            .collect()
    }

    /// The fields in which `self`, read from the model, differs from `state`.
    fn differences(&self, state: &View) -> Vec<String> {
        let mut out = Vec::new();
        if self.places != state.places {
            out.push(format!(
                "in: model {}, state {}",
                list(&self.places),
                list(&state.places)
            ));
        }
        if self.part_of != state.part_of {
            out.push(format!(
                "partOf: model {}, state {}",
                one(&self.part_of),
                one(&state.part_of)
            ));
        }
        // The Internet is compared only where the state says whether a declaration attaches to it.
        let internet = |v: &View| state.internet.is_some() && v.internet == Some(true);
        if self.attaches != state.attaches || internet(self) != internet(state) {
            out.push(format!(
                "attaches: model {}, state {}",
                attached(&self.attaches, internet(self)),
                attached(&state.attaches, internet(state))
            ));
        }
        if self.between != state.between {
            out.push(format!(
                "between: model {}, state {}",
                list(&self.between),
                list(&state.between)
            ));
        }
        let keys = self.route_differences(state);
        if !keys.is_empty() {
            out.push(format!(
                "routes: model {}, state {}",
                route(&self.routes, &keys),
                route(&state.routes, &keys)
            ));
        }
        if let Some(expected) = &state.member_zones {
            let found = self.member_zones.clone().unwrap_or_default();
            if &found != expected {
                out.push(format!(
                    "member zones: model {}, state {}",
                    list(&found),
                    list(expected)
                ));
            }
        }
        if let Some((expected, expected_internet)) = &state.member_attaches {
            let (found, found_internet) = self.member_attaches.clone().unwrap_or_default();
            let internet = |i: Option<bool>| expected_internet.is_some() && i == Some(true);
            if &found != expected || internet(found_internet) != internet(*expected_internet) {
                out.push(format!(
                    "member attaches: model {}, state {}",
                    attached(&found, internet(found_internet)),
                    attached(expected, internet(*expected_internet))
                ));
            }
        }
        if let Some(expected) = &state.members {
            let zones = |m: Option<&BTreeMap<Address, BTreeSet<String>>>| -> BTreeSet<String> {
                m.into_iter()
                    .flat_map(|m| m.values().flatten().cloned())
                    .collect()
            };
            let (found, expected) = (zones(self.members.as_ref()), zones(Some(expected)));
            if found != expected {
                out.push(format!(
                    "member zones: model {}, state {}",
                    list(&found),
                    list(&expected)
                ));
            }
        }
        if let Some(expected) = state.needs {
            if self.needs != Some(expected) {
                out.push(format!(
                    "needs: model {}, state {expected}",
                    self.needs.map_or("none".to_string(), |n| n.to_string())
                ));
            }
        }
        if let Some(expected) = &state.origins {
            let found = self.origins.clone().unwrap_or_default();
            let differ = if self.lost_member {
                !found.is_subset(expected)
                    || expected
                        .difference(&found)
                        .any(|o| matches!(o, Origin::Resource(_)))
            } else {
                &found != expected
            };
            if differ {
                out.push(format!(
                    "members: model {}, state {}",
                    origins(&found),
                    origins(expected)
                ));
            }
        }
        if let Some(expected) = &state.edges {
            let found = self.edges.clone().unwrap_or_default();
            if let Some(zone) = expected.iter().find(|z| !found.contains(*z)) {
                out.push(format!(
                    "requires: model has no edge of {}",
                    quoted(zone.as_str())
                ));
            }
        }
        out
    }
}

/// The addresses a declaration attaches to, and the Internet when it does.
fn attached(addresses: &BTreeSet<Address>, internet: bool) -> String {
    if !internet {
        return list(addresses);
    }
    let mut items: Vec<String> = addresses.iter().map(|a| quoted(a.as_str())).collect();
    items.push("Internet".to_string());
    format!("[{}]", items.join(", "))
}

fn list<T: std::fmt::Display>(items: &BTreeSet<T>) -> String {
    let items: Vec<String> = items.iter().map(|i| quoted(&i.to_string())).collect();
    format!("[{}]", items.join(", "))
}

/// The members of a Cloudflare role: addresses of the state, and the addresses of origins
/// outside it.
fn origins(items: &BTreeSet<Origin>) -> String {
    let items: Vec<String> = items
        .iter()
        .map(|o| match o {
            Origin::Resource(a) => quoted(a.as_str()),
            Origin::External(host) => format!("origin {}", quoted(host)),
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn one(item: &Option<Address>) -> String {
    item.as_ref()
        .map_or("none".to_string(), |a| quoted(a.as_str()))
}

/// The entries of `routes` for `keys`, written as a route table.
fn route(routes: &BTreeMap<RouteKey, Hops>, keys: &[RouteKey]) -> String {
    let text = |key: &RouteKey| -> String {
        let hops: Vec<String> = routes
            .get(key)
            .map(|h| h.proven.iter().map(|a| quoted(a.as_str())).collect())
            .unwrap_or_default();
        let name = match key {
            RouteKey::Default => "default".to_string(),
            RouteKey::Network(a) => quoted(a.as_str()),
            RouteKey::Cidr { far, cidr } => format!("{cidr} behind {}", quoted(far.as_str())),
            RouteKey::Foreign(id) => quoted(id),
            RouteKey::Propagated { far } => format!("everything behind {}", quoted(far.as_str())),
        };
        let hops = if hops.is_empty() {
            "none".to_string()
        } else {
            hops.join(", ")
        };
        format!("{name}: {hops}")
    };
    if matches!(keys, [RouteKey::Default])
        && routes
            .get(&RouteKey::Default)
            .is_none_or(|h| h.proven.is_empty())
    {
        return "no default route".to_string();
    }
    format!(
        "{{ {} }}",
        keys.iter().map(text).collect::<Vec<_>>().join("; ")
    )
}

/// An address or a name in a message. Addresses hold quotes, so backticks mark them.
fn quoted(text: &str) -> String {
    format!("`{text}`")
}

/// The view of what the state generates for a declaration.
fn state_view(skeleton: &Skeleton, decl: &Decl) -> View {
    let routes = decl
        .routes()
        .into_iter()
        .flatten()
        // A VPC outside the state has no address, so a route to it cannot be compared.
        .filter(|e| !matches!(e.key, RouteKey::Foreign(_)))
        .map(|e| {
            (
                e.key.clone(),
                Hops {
                    proven: e.hops.iter().cloned().collect(),
                    may_add: e.may_add.iter().cloned().collect(),
                },
            )
        })
        .collect();
    let member_zones = decl.address().and_then(|role| {
        let parts: Vec<&Decl> = skeleton.parts_of(role).collect();
        (!parts.is_empty()).then(|| {
            parts
                .iter()
                .flat_map(|d| d.places())
                .map(|p| p.name().to_string())
                .collect()
        })
    });
    let addresses = |targets: Vec<&Target>| -> BTreeSet<Address> {
        targets
            .into_iter()
            .filter_map(|t| match t {
                Target::Resource(a) => Some(a.clone()),
                Target::Internet | Target::Foreign(_) => None,
            })
            .collect()
    };
    let member_attaches = decl.address().and_then(|role| {
        let parts: Vec<&Decl> = skeleton.parts_of(role).collect();
        (!parts.is_empty()).then(|| {
            let attaches = parts.iter().flat_map(|d| addresses(d.attaches())).collect();
            let internet = skeleton.internet_compared.contains(role).then(|| {
                parts
                    .iter()
                    .any(|d| d.attaches().contains(&&Target::Internet))
            });
            (attaches, internet)
        })
    });
    let internet = decl
        .address()
        .filter(|a| skeleton.internet_compared.contains(*a))
        .map(|_| decl.attaches().contains(&&Target::Internet));
    let members = decl.members().map(|members| {
        members
            .iter()
            .map(|a| {
                let zones = skeleton
                    .decl(a)
                    .map(|m| m.places().iter().map(|p| p.name().to_string()).collect())
                    .unwrap_or_default();
                (a.clone(), zones)
            })
            .collect()
    });
    let origins = decl.origins();
    View {
        places: decl.places().iter().map(|p| p.name().to_string()).collect(),
        part_of: decl.part_of().cloned(),
        attaches: addresses(decl.attaches()),
        internet,
        between: addresses(decl.between()),
        routes,
        member_zones,
        member_attaches,
        members,
        needs: origins.and_then(|_| {
            decl.fields.iter().find_map(|f| match f {
                super::skeleton::Field::Needs(n) => Some(*n),
                _ => None,
            })
        }),
        origins: origins.map(|o| o.iter().cloned().collect()),
        lost_member: false,
        edges: origins.map(|_| decl.edges().into_iter().cloned().collect()),
    }
}

/// What a declaration of the model says, with the same fields.
struct ModelView<'m> {
    model: &'m Model,
    /// The network the generated file declares as `Internet`, which has no address: the
    /// network of that name without a `terraform`.
    internet: Option<NetworkId>,
}

impl ModelView<'_> {
    fn address_of_network(&self, id: NetworkId) -> Option<Address> {
        let t = self.model.network(id).terraform.as_ref()?;
        Some(Address::new(&t.address))
    }

    fn address_of_component(&self, id: ComponentId) -> Option<Address> {
        let t = self.model.component(id).terraform.as_ref()?;
        Some(Address::new(&t.address))
    }

    fn address_of_link(&self, id: LinkId) -> Option<Address> {
        let t = self.model.link(id).terraform.as_ref()?;
        Some(Address::new(&t.address))
    }

    /// The regions and zones a declaration sits in, by label. A domain of another level (a
    /// rack, say) is the model's own. A link may also sit in a domain with no level: the
    /// location of a dedicated line.
    fn places(&self, placed: &[crate::ids::DomainId], locations: bool) -> BTreeSet<String> {
        placed
            .iter()
            .map(|d| self.model.domain(*d))
            .filter(|d| match d.level.as_deref() {
                Some("zone" | "region") => true,
                None => locations,
                Some(_) => false,
            })
            .map(|d| d.label.clone())
            .collect()
    }

    /// The key of a route table entry as the state writes it: the network by its address, or a
    /// destination network by its CIDR and the far side it is part of. `None` for a network
    /// that is neither: the model's own.
    fn route_key(&self, key: ModelRouteKey) -> Option<RouteKey> {
        match key {
            ModelRouteKey::Default => Some(RouteKey::Default),
            ModelRouteKey::Network(id) => {
                if let Some(address) = self.address_of_network(id) {
                    return Some(RouteKey::Network(address));
                }
                let n = self.model.network(id);
                Some(RouteKey::Cidr {
                    far: self.address_of_network(n.part_of?)?,
                    cidr: n.cidr.clone()?,
                })
            }
        }
    }

    fn network(&self, id: NetworkId) -> View {
        let n = self.model.network(id);
        let mut routes: BTreeMap<RouteKey, Hops> = BTreeMap::new();
        for r in &n.routes {
            let Some(key) = self.route_key(r.key) else {
                continue;
            };
            let hops = r.hops.iter().filter_map(|h| match h.hop {
                Hop::Component(c) => self.address_of_component(c),
                Hop::Link(l) => self.address_of_link(l),
            });
            routes.entry(key).or_default().proven.extend(hops);
        }
        View {
            places: self.places(&n.placed, false),
            part_of: n.part_of.and_then(|p| self.address_of_network(p)),
            routes,
            ..View::default()
        }
    }

    fn link(&self, id: LinkId) -> View {
        let l = self.model.link(id);
        View {
            places: self.places(&l.placed, true),
            between: l
                .between
                .into_iter()
                .flat_map(|(a, b)| [a, b])
                .filter_map(|n| self.address_of_network(n))
                .collect(),
            ..View::default()
        }
    }

    fn component(&self, id: ComponentId) -> View {
        let c = self.model.component(id);
        View {
            places: self.places(&c.placed, false),
            attaches: c
                .attaches
                .iter()
                .filter_map(|n| self.address_of_network(*n))
                .collect(),
            internet: Some(self.internet.is_some_and(|i| c.attaches.contains(&i))),
            ..View::default()
        }
    }

    fn role(&self, id: RoleId) -> View {
        let members = &self.model.role(id).members;
        let zones = members
            .iter()
            .filter(|m| self.model.component(**m).terraform.is_none())
            .flat_map(|m| self.places(&self.model.component(*m).placed, false))
            .collect();
        let parts = members
            .iter()
            .filter(|m| self.model.component(**m).terraform.is_none());
        let member_attaches = parts
            .clone()
            .flat_map(|m| self.model.component(*m).attaches.iter())
            .filter_map(|n| self.address_of_network(*n))
            .collect();
        let member_internet = parts.clone().any(|m| {
            self.internet
                .is_some_and(|i| self.model.component(*m).attaches.contains(&i))
        });
        // The members that are resources; a hand-written one is the model's own.
        let addressed = members
            .iter()
            .filter_map(|m| {
                let address = self.address_of_component(*m)?;
                Some((
                    address,
                    self.places(&self.model.component(*m).placed, false),
                ))
            })
            .collect();
        let role = self.model.role(id);
        // A member is a resource by its `terraform`, or an origin outside the state by its
        // `address`; one with neither is the model's own.
        let origins = members
            .iter()
            .filter_map(|m| {
                let c = self.model.component(*m);
                match (&c.terraform, &c.address) {
                    (Some(t), _) => Some(Origin::Resource(Address::new(&t.address))),
                    (None, Some(host)) => Some(Origin::External(normal(host))),
                    (None, None) => None,
                }
            })
            .collect();
        let edges = role
            .requires
            .iter()
            .filter(|d| !d.soft)
            .filter_map(|d| match d.target {
                Required::Role(r) => Some(r),
                Required::Flow(_) => None,
            })
            .flat_map(|r| self.model.role(r).members.iter())
            .filter_map(|m| self.address_of_component(*m))
            .collect();
        View {
            member_zones: Some(zones),
            member_attaches: Some((member_attaches, Some(member_internet))),
            members: Some(addressed),
            needs: Some(role.needs),
            origins: Some(origins),
            edges: Some(edges),
            ..View::default()
        }
    }
}

/// One declaration of the model that writes a `terraform` address.
struct Tracked {
    kind: Kind,
    name: String,
    span: Span,
    address: Address,
    /// The type of the declaration and the types it extends.
    types: Vec<String>,
    view: View,
}

fn tracked(model: &Model) -> Vec<Tracked> {
    let internet = model
        .networks
        .iter()
        .position(|n| n.name == "Internet" && n.terraform.is_none())
        .map(|i| NetworkId(i as u32));
    let views = ModelView { model, internet };
    let mut out = Vec::new();
    let mut add = |kind, name: &str, span, terraform: &Option<crate::model::TerraformRef>, view| {
        if let Some(t) = terraform {
            out.push(Tracked {
                kind,
                name: name.to_string(),
                span,
                address: Address::new(&t.address),
                types: t.types.clone(),
                view,
            });
        }
    };
    for (i, n) in model.networks.iter().enumerate() {
        let view = views.network(NetworkId(i as u32));
        add(Kind::Network, &n.name, n.span, &n.terraform, view);
    }
    for (i, l) in model.links.iter().enumerate() {
        let view = views.link(LinkId(i as u32));
        add(Kind::Link, &l.name, l.span, &l.terraform, view);
    }
    for (i, c) in model.components.iter().enumerate() {
        let view = views.component(ComponentId(i as u32));
        add(Kind::Component, &c.name, c.span, &c.terraform, view);
    }
    for (i, r) in model.roles.iter().enumerate() {
        let view = views.role(RoleId(i as u32));
        add(Kind::Role, &r.name, r.span, &r.terraform, view);
    }
    out.sort_by_key(|t| (t.span.file, t.span.start));
    out
}

/// A declaration of the kind the state makes but not of the type the state calls for, among
/// the types the generator chooses between ([`Preset::group`](super::skeleton::Preset::group)):
/// a Transit Gateway whose attachments are in one zone only, written as the Multi-AZ type, or a
/// memory-optimized instance written as `GceInstance`. The finding names the first type of the
/// group the declaration extends without the state calling for it, or does not extend while
/// the state does.
///
/// A Cloudflare zone is chosen among [`Preset::PROXIES`], whose default is a root `Component`:
/// a plan with no SLA.
fn group_finding(t: &Tracked, skeleton: &Skeleton, decl: &Decl, at: &str) -> Option<Finding> {
    let chosen = match decl.ty {
        Ty::Preset(p) => Some(p),
        _ => None,
    };
    let (group, default) = match decl.address() {
        Some(a) if skeleton.proxies.contains(a) => (Preset::PROXIES, None),
        _ => {
            let group = chosen?.group()?;
            (group, Some(*group.last()?))
        }
    };
    let extends = |p: &Preset| t.types.iter().any(|n| *n == p.qualified());
    // A type outside the group says nothing of what the group tells apart: right when the
    // state calls for the default.
    if chosen == default && !group.iter().any(extends) {
        return None;
    }
    let wrong = group.iter().find(|p| extends(p) != (Some(**p) == chosen))?;
    Some(Finding {
        code: Code::DriftKind,
        span: Some(t.span),
        message: format!(
            "`{}` {} `{}`, but the state's {at} is a `{}`",
            t.name,
            if extends(wrong) {
                "extends"
            } else {
                "does not extend"
            },
            wrong.name(),
            decl.ty.name()
        ),
    })
}

/// The differences between `model` and `state`, in the order of the declarations of the model,
/// then the resources of the state the model does not declare.
pub fn drift(model: &Model, state: &State) -> Result<Vec<Finding>, BuildError> {
    let skeleton = build(state)?;
    let in_state: BTreeSet<&Address> = state.resources.iter().map(|r| &r.address).collect();
    let tracked = tracked(model);
    let missing: BTreeSet<Address> = tracked
        .iter()
        .filter(|t| !in_state.contains(&t.address))
        .map(|t| t.address.clone())
        .collect();

    let written: BTreeSet<&Address> = tracked.iter().map(|t| &t.address).collect();
    // The resources of a declaring type that no declaration writes. The model cannot name
    // them, so a reference to one from a resource that is written is not a difference.
    let unwritten: BTreeSet<Address> = state
        .resources
        .iter()
        .filter(|r| skeleton.decl(&r.address).is_some() && !written.contains(&r.address))
        .map(|r| r.address.clone())
        .collect();

    let mut findings = Vec::new();
    for t in &tracked {
        let at = quoted(t.address.as_str());
        if missing.contains(&t.address) {
            findings.push(Finding {
                code: Code::DriftMissing,
                span: Some(t.span),
                message: format!(
                    "`{}` writes terraform {at}, which the state does not have",
                    t.name
                ),
            });
            continue;
        }
        // A resource of a type no mapping declares is in the state, but there is nothing to
        // compare it with. A DNS record and a load balancer are the exceptions: the role of one
        // the state makes none for says traffic goes through Cloudflare when it no longer does.
        let Some(decl) = skeleton.decl(&t.address) else {
            let why = match state.get(&t.address).map(|r| r.tf_type.as_str()) {
                Some("cloudflare_dns_record") => Some(
                    "a record is a role when Cloudflare proxies it (type A, AAAA or CNAME), it \
                     is the first of its host name, and no load balancer has the name",
                ),
                Some("cloudflare_load_balancer") => {
                    Some("a load balancer is a role when it is enabled")
                }
                _ => None,
            };
            if let Some(why) = why.filter(|_| t.kind == Kind::Role) {
                findings.push(Finding {
                    code: Code::DriftKind,
                    span: Some(t.span),
                    message: format!(
                        "`{}` is a role, but the state's {at} makes none: {why}",
                        t.name
                    ),
                });
            }
            continue;
        };
        if decl.ty.kind() != t.kind {
            findings.push(Finding {
                code: Code::DriftKind,
                span: Some(t.span),
                message: format!(
                    "`{}` is a {}, but the state's {at} is a {} (`{}`)",
                    t.name,
                    t.kind.word(),
                    decl.ty.kind().word(),
                    decl.ty.name()
                ),
            });
            continue;
        }
        if let Some(finding) = group_finding(t, &skeleton, decl, &at) {
            findings.push(finding);
            continue;
        }
        let differences = t
            .view
            .clone()
            .without(&missing)
            .differences(&state_view(&skeleton, decl).without(&unwritten));
        if !differences.is_empty() {
            findings.push(Finding {
                code: Code::DriftMismatch,
                span: Some(t.span),
                message: format!(
                    "`{}` differs from the state's {at}: {}",
                    t.name,
                    differences.join("; ")
                ),
            });
        }
    }

    for r in &state.resources {
        if unwritten.contains(&r.address) {
            findings.push(Finding {
                code: Code::DriftUnmodeled,
                span: None,
                message: format!(
                    "{} ({}) is in the state, and no declaration writes it as `terraform`",
                    quoted(r.address.as_str()),
                    r.tf_type
                ),
            });
        }
    }
    Ok(findings)
}
