//! Where a model and a state disagree (docs/terraform.md, 食い違いの検査).
//!
//! The state is read by [`build`], the same pass `import` uses. For each declaration of the
//! model that writes a `terraform` address, the declaration the state generates for that
//! address is the expected one. Only what the generator makes from a state is compared: `in`,
//! `partOf`, `attaches`, the default route and the zones of the parts of a role. Numbers,
//! `requires` and hand-written roles are the model's own.

use super::build::{build, BuildError};
use super::registry::declares_type;
use super::skeleton::{Decl, Kind, RouteKey, Skeleton, Target};
use super::state::{Address, State};
use crate::diag::Code;
use crate::ids::{ComponentId, LinkId, NetworkId, RoleId};
use crate::model::{Hop, Model, RouteKey as ModelRouteKey};
use infracle_syntax::Span;
use std::collections::BTreeSet;

/// One difference between a model and a state. `span` is the declaration of the model, or
/// none for a resource the model does not declare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub code: Code,
    pub span: Option<Span>,
    pub message: String,
}

/// What is compared of a declaration, whether it is read from the model or from the state.
/// A reference to a declaration with no address is not part of it: the Internet of the
/// generated file has none, and a hand-written network cannot be told from the resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct View {
    /// The regions and zones of `in`, by label.
    places: BTreeSet<String>,
    part_of: Option<Address>,
    attaches: BTreeSet<Address>,
    /// The hops of the route to every destination.
    default_hops: BTreeSet<Address>,
    /// For a role: the zones of the members no resource backs. `None` for a role that has none.
    member_zones: Option<BTreeSet<String>>,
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
        self.default_hops.retain(|a| !apart.contains(a));
        self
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
        if self.attaches != state.attaches {
            out.push(format!(
                "attaches: model {}, state {}",
                list(&self.attaches),
                list(&state.attaches)
            ));
        }
        if self.default_hops != state.default_hops {
            out.push(format!(
                "routes: model {}, state {}",
                route(&self.default_hops),
                route(&state.default_hops)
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
        out
    }
}

fn list<T: std::fmt::Display>(items: &BTreeSet<T>) -> String {
    let items: Vec<String> = items.iter().map(|i| quoted(&i.to_string())).collect();
    format!("[{}]", items.join(", "))
}

fn one(item: &Option<Address>) -> String {
    item.as_ref()
        .map_or("none".to_string(), |a| quoted(a.as_str()))
}

fn route(hops: &BTreeSet<Address>) -> String {
    if hops.is_empty() {
        return "no default route".to_string();
    }
    let hops: Vec<String> = hops.iter().map(|h| quoted(h.as_str())).collect();
    format!("{{ default: {} }}", hops.join(", "))
}

/// An address or a name in a message. Addresses hold quotes, so backticks mark them.
fn quoted(text: &str) -> String {
    format!("`{text}`")
}

/// The view of what the state generates for a declaration.
fn state_view(skeleton: &Skeleton, decl: &Decl) -> View {
    let default_hops = decl
        .routes()
        .into_iter()
        .flatten()
        .filter(|e| e.key == RouteKey::Default)
        .flat_map(|e| e.hops.iter().cloned())
        .collect();
    let member_zones = decl.address.as_ref().and_then(|role| {
        let parts: Vec<&Decl> = skeleton.parts_of(role).collect();
        (!parts.is_empty()).then(|| {
            parts
                .iter()
                .flat_map(|d| d.places())
                .map(|p| p.name().to_string())
                .collect()
        })
    });
    View {
        places: decl.places().iter().map(|p| p.name().to_string()).collect(),
        part_of: decl.part_of().cloned(),
        attaches: decl
            .attaches()
            .into_iter()
            .filter_map(|t| match t {
                Target::Resource(a) => Some(a.clone()),
                Target::Internet => None,
            })
            .collect(),
        default_hops,
        member_zones,
    }
}

/// What a declaration of the model says, with the same fields.
struct ModelView<'m> {
    model: &'m Model,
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
    /// rack, say) is the model's own.
    fn places(&self, placed: &[crate::ids::DomainId]) -> BTreeSet<String> {
        placed
            .iter()
            .map(|d| self.model.domain(*d))
            .filter(|d| matches!(d.level.as_deref(), Some("zone" | "region")))
            .map(|d| d.label.clone())
            .collect()
    }

    fn network(&self, id: NetworkId) -> View {
        let n = self.model.network(id);
        let default_hops = n
            .routes
            .iter()
            .filter(|r| r.key == ModelRouteKey::Default)
            .flat_map(|r| r.hops.iter())
            .filter_map(|h| match h.hop {
                Hop::Component(c) => self.address_of_component(c),
                Hop::Link(l) => self.address_of_link(l),
            })
            .collect();
        View {
            places: self.places(&n.placed),
            part_of: n.part_of.and_then(|p| self.address_of_network(p)),
            default_hops,
            ..View::default()
        }
    }

    fn link(&self, id: LinkId) -> View {
        View {
            places: self.places(&self.model.link(id).placed),
            ..View::default()
        }
    }

    fn component(&self, id: ComponentId) -> View {
        let c = self.model.component(id);
        View {
            places: self.places(&c.placed),
            attaches: c
                .attaches
                .iter()
                .filter_map(|n| self.address_of_network(*n))
                .collect(),
            ..View::default()
        }
    }

    fn role(&self, id: RoleId) -> View {
        let zones = self
            .model
            .role(id)
            .members
            .iter()
            .filter(|m| self.model.component(**m).terraform.is_none())
            .flat_map(|m| self.places(&self.model.component(*m).placed))
            .collect();
        View {
            member_zones: Some(zones),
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
    view: View,
}

fn tracked(model: &Model) -> Vec<Tracked> {
    let views = ModelView { model };
    let mut out = Vec::new();
    let mut add = |kind, name: &str, span, terraform: &Option<crate::model::TerraformRef>, view| {
        if let Some(t) = terraform {
            out.push(Tracked {
                kind,
                name: name.to_string(),
                span,
                address: Address::new(&t.address),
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
        .filter(|r| declares_type(&r.tf_type) && !written.contains(&r.address))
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
        // compare it with.
        let Some(decl) = skeleton.decl(&t.address) else {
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
