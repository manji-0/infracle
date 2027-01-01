//! The single points of failure a diagram marks: the size-1 minimal cut sets of `cuts`.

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
pub struct Spofs {
    marked: BTreeMap<String, BTreeSet<String>>,
    /// The services and flows that may have more: it depends on where these components with `oneOf` are.
    more: BTreeMap<String, Vec<String>>,
}

impl Spofs {
    /// The size-1 cut sets, from the same computation as `infracle cuts --max-cut 1`. The
    /// structure function does not read figures, so the basis does not matter. With a `oneOf`, those
    /// that stop it wherever the component is (docs/unknown-placement.md).
    pub fn of(checked: &Checked, cut: Cut) -> Result<Self, NotDecided> {
        let bounds = Bounds {
            max_cut: 1,
            ..Bounds::default()
        };
        let analysis = Analysis::new(checked, Basis::Estimate, bounds);
        let model = checked.model;
        let nodes: Vec<Node> = match cut {
            Cut::Services => model.service_ids().map(Node::Service).collect(),
            Cut::Flows => model.flow_ids().map(Node::Flow).collect(),
        };
        let mut found = Spofs::default();
        for node in nodes {
            let cuts = match node {
                Node::Flow(f) => analysis.flow_cuts(f),
                Node::Service(s) => analysis.cuts(s),
                _ => unreachable!("a service or a flow"),
            };
            let (sure, may_have_more) = match cuts {
                Ok(cuts) => {
                    let one = |c: &CutSet| c.events.len() == 1;
                    let more = cuts.possible.iter().any(one) || !cuts.nowhere.is_empty();
                    (cuts.sure, more)
                }
                Err(NotDecided::TooManyPlacements { .. }) => (Vec::new(), true),
                Err(why) => return Err(why),
            };
            let subject = model.node_name(node).to_string();
            if may_have_more {
                let open = open_below(model, node).into_iter();
                let open = open.map(|c| model.component(c).name.clone());
                found.more.insert(subject.clone(), open.collect());
            }
            for cut in sure {
                if let [event] = cut.events[..] {
                    let stops = found.marked.entry(model.basic_name(event).to_string());
                    stops.or_default().insert(subject.clone());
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
        strong.more.extend(flows.more);
        for (event, stops) in flows.marked {
            if strong.contains(&event) || !stops.iter().all(|f| served.contains(f.as_str())) {
                strong.marked.entry(event).or_default().extend(stops);
            } else {
                weak.marked.insert(event, stops);
            }
        }
        Ok((strong, weak))
    }

    /// What `event` stops, by name, or `None` when it is not in the set.
    pub fn stops(&self, event: &str) -> Option<Vec<&str>> {
        self.marked
            .get(event)
            .map(|s| s.iter().map(String::as_str).collect())
    }

    /// The services and flows that may have more, each with the components it depends on the place of.
    pub fn more(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.more.iter().map(|(s, open)| (s.as_str(), &open[..]))
    }

    pub fn contains(&self, event: &str) -> bool {
        self.marked.contains_key(event)
    }

    /// Event and what it stops, by event name, each list by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, impl Iterator<Item = &str>)> {
        self.marked
            .iter()
            .map(|(e, stops)| (e.as_str(), stops.iter().map(String::as_str)))
    }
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
