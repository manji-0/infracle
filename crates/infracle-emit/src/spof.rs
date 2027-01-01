//! The single points of failure a diagram marks: the size-1 minimal cut sets of `cuts`.

use crate::View;
use infracle_core::ids::{ComponentId, FlowId, RoleId};
use infracle_core::model::{Dep, Node, Target};
use infracle_core::placements::{open_below, Cut as CutSet};
use infracle_core::{Analysis, Basis, Bounds, Checked, Model, NotDecided};
use std::collections::{BTreeMap, BTreeSet};

/// What a set of single points of failure is cut from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// The services: the placement view's marks.
    Services,
    /// The flows: the network view's marks.
    Flows,
}

/// Each basic event that alone stops a service or a flow, with what it stops. Both are in name
/// order, which is the order `cuts` lists them in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Spofs(BTreeMap<String, BTreeSet<String>>);

impl Spofs {
    /// The size-1 cut sets, from the same computation as `infracle cuts --max-cut 1`. The
    /// structure function does not read figures, so the basis does not matter. None for a service
    /// or flow that reaches a component with `oneOf`, which the caller says ([`unmarked`]).
    pub fn of(checked: &Checked, cut: Cut) -> Result<Self, NotDecided> {
        let bounds = Bounds {
            max_cut: 1,
            ..Bounds::default()
        };
        let analysis = Analysis::new(checked, Basis::Estimate, bounds);
        let model = checked.model;
        let mut found = Spofs::default();
        let mut add = |cuts: Vec<CutSet>, subject: &str| {
            for cut in cuts.into_iter().filter(|c| c.events.len() == 1) {
                found
                    .0
                    .entry(model.basic_name(cut.events[0]).to_string())
                    .or_default()
                    .insert(subject.to_string());
            }
        };
        match cut {
            Cut::Services => {
                for s in model.service_ids() {
                    if !open_below(model, Node::Service(s)).is_empty() {
                        continue;
                    }
                    add(analysis.cuts(s)?.sure, &model.service(s).name);
                }
            }
            Cut::Flows => {
                for f in model.flow_ids() {
                    if !open_below(model, Node::Flow(f)).is_empty() {
                        continue;
                    }
                    add(analysis.flow_cuts(f)?.sure, &model.flow(f).name);
                }
            }
        }
        Ok(found)
    }

    /// The architecture view's two sets (docs/diagram.md, "Two strengths of single point of failure"): the strong
    /// events, which stop a service or a flow no service depends on, and the weak ones, which
    /// stop only flows some service depends on. A service that depends on a flow a weak event
    /// stops still runs, so a redundant path covers it. Each event is in one set, with
    /// everything it stops.
    pub fn split(checked: &Checked) -> Result<(Self, Self), NotDecided> {
        let model = checked.model;
        let services = Spofs::of(checked, Cut::Services)?;
        let flows = Spofs::of(checked, Cut::Flows)?;
        let served: BTreeSet<&str> = served_flows(model)
            .into_iter()
            .map(|f| model.flow(f).name.as_str())
            .collect();
        let mut strong = services;
        let mut weak = Spofs::default();
        for (event, stops) in flows.0 {
            if strong.contains(&event) || !stops.iter().all(|f| served.contains(f.as_str())) {
                strong.0.entry(event).or_default().extend(stops);
            } else {
                weak.0.insert(event, stops);
            }
        }
        Ok((strong, weak))
    }

    /// What `event` stops, by name, or `None` when it is not in the set.
    pub fn stops(&self, event: &str) -> Option<Vec<&str>> {
        self.0
            .get(event)
            .map(|s| s.iter().map(String::as_str).collect())
    }

    pub fn contains(&self, event: &str) -> bool {
        self.0.contains_key(event)
    }

    /// Event and what it stops, by event name, each list by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, impl Iterator<Item = &str>)> {
        self.0
            .iter()
            .map(|(e, stops)| (e.as_str(), stops.iter().map(String::as_str)))
    }
}

/// The services and flows whose single points of failure `view` does not mark, since they depend
/// on where a component with `oneOf` is, each with those components (docs/unknown-placement.md).
pub fn unmarked(model: &Model, view: View) -> Vec<(String, Vec<String>)> {
    let services = model.service_ids().map(Node::Service);
    let flows = model.flow_ids().map(Node::Flow);
    let subjects: Vec<Node> = match view {
        View::Placement => services.collect(),
        View::Network => flows.collect(),
        View::Architecture => services.chain(flows).collect(),
    };
    subjects
        .into_iter()
        .filter_map(|n| {
            let open = open_below(model, n);
            let names = open.iter().map(|&c| model.component(c).name.clone());
            (!open.is_empty()).then(|| (model.node_name(n).to_string(), names.collect()))
        })
        .collect()
}

/// The flows some component, role or service requires.
pub(crate) fn required_flows(model: &Model) -> BTreeSet<FlowId> {
    model
        .components
        .iter()
        .flat_map(|c| &c.requires)
        .chain(model.roles.iter().flat_map(|r| &r.requires))
        .chain(model.services.iter().flat_map(|s| &s.requires))
        .filter_map(|dep| match dep {
            Dep {
                target: Target::Flow(f),
                ..
            } => Some(*f),
            _ => None,
        })
        .collect()
}

/// The flows some service depends on, through any chain of `requires` and role membership.
fn served_flows(model: &Model) -> BTreeSet<FlowId> {
    let mut flows = BTreeSet::new();
    let mut roles: BTreeSet<RoleId> = BTreeSet::new();
    let mut components: BTreeSet<ComponentId> = BTreeSet::new();
    let mut todo: Vec<&Dep> = model.services.iter().flat_map(|s| &s.requires).collect();
    while let Some(dep) = todo.pop() {
        match dep.target {
            Target::Flow(f) => {
                flows.insert(f);
            }
            Target::Component(c) => {
                if components.insert(c) {
                    todo.extend(&model.component(c).requires);
                }
            }
            Target::Role(r) => {
                if !roles.insert(r) {
                    continue;
                }
                let role = model.role(r);
                todo.extend(&role.requires);
                for &c in &role.members {
                    if components.insert(c) {
                        todo.extend(&model.component(c).requires);
                    }
                }
            }
        }
    }
    flows
}
