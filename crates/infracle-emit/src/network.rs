//! The network diagram: networks as nested subgraphs, what is attached to them, and the links,
//! routes and flows between them.

use crate::{Arrow, Diagram, Edge, Group, Item, Node, Shape, Spofs, View};
use infracle_core::ids::*;
use infracle_core::model::{Endpoint, Hop, RouteKey};
use infracle_core::Model;
use infracle_syntax::Span;
use std::collections::HashSet;

enum Entry {
    Network(NetworkId),
    Component(ComponentId),
}

struct Placed {
    home: Option<NetworkId>,
    span: Span,
    entry: Entry,
}

/// `n`, the network it is part of, and so on up.
fn chain(model: &Model, n: NetworkId) -> Vec<NetworkId> {
    let mut out = vec![n];
    while let Some(p) = model.network(*out.last().unwrap()).part_of {
        if out.contains(&p) {
            break;
        }
        out.push(p);
    }
    out
}

/// The deepest network that is, or contains, every one of `attaches`.
fn common(model: &Model, attaches: &[NetworkId]) -> Option<NetworkId> {
    let chains: Vec<Vec<NetworkId>> = attaches.iter().map(|&n| chain(model, n)).collect();
    chains[0]
        .iter()
        .copied()
        .find(|n| chains[1..].iter().all(|c| c.contains(n)))
}

fn edge(from: &str, to: &str, arrow: Arrow, label: Option<String>) -> Edge {
    Edge {
        from: from.to_string(),
        to: to.to_string(),
        arrow,
        label,
        spof: false,
    }
}

pub(crate) fn build(model: &Model, spofs: Spofs) -> Diagram {
    // a component with no network is drawn when a route or a flow uses it
    let mut used: HashSet<ComponentId> = HashSet::new();
    for n in &model.networks {
        for r in &n.routes {
            for h in &r.hops {
                match h.hop {
                    Hop::Component(c) => {
                        used.insert(c);
                    }
                    Hop::Role(role) => used.extend(model.role(role).members.iter().copied()),
                    Hop::Link(_) => {}
                }
            }
        }
    }
    for f in &model.flows {
        for e in [f.from, f.to].into_iter().flatten() {
            if let Endpoint::Component(c) = e {
                used.insert(c);
            }
        }
    }

    let mut placed: Vec<Placed> = Vec::new();
    for (i, n) in model.networks.iter().enumerate() {
        placed.push(Placed {
            home: n.part_of,
            span: n.span,
            entry: Entry::Network(NetworkId(i as u32)),
        });
    }
    let mut edges: Vec<Edge> = Vec::new();
    for (i, c) in model.components.iter().enumerate() {
        let id = ComponentId(i as u32);
        let mut attaches: Vec<NetworkId> = Vec::new();
        for &a in &c.attaches {
            if !attaches.contains(&a) {
                attaches.push(a);
            }
        }
        if attaches.is_empty() && !used.contains(&id) {
            continue;
        }
        let home = match attaches.len() {
            0 => None,
            1 => Some(attaches[0]),
            _ => common(model, &attaches),
        };
        if attaches.len() > 1 {
            for a in &attaches {
                edges.push(edge(&c.name, &model.network(*a).name, Arrow::Line, None));
            }
        }
        placed.push(Placed {
            home,
            span: c.span,
            entry: Entry::Component(id),
        });
    }
    placed.sort_by_key(|p| model.declared_at(p.span));

    for l in &model.links {
        let Some((a, b)) = l.between else { continue };
        let mut label = l.name.clone();
        if !l.placed.is_empty() {
            let at: Vec<&str> = l
                .placed
                .iter()
                .map(|d| model.domain(*d).name.as_str())
                .collect();
            label = format!("{label} ({})", at.join(", "));
        }
        edges.push(Edge {
            spof: spofs.contains(&l.name),
            ..edge(
                &model.network(a).name,
                &model.network(b).name,
                Arrow::Both,
                Some(label),
            )
        });
    }

    for n in &model.networks {
        // one edge per hop, with every key that goes there
        let mut by_hop: Vec<(ComponentId, Vec<String>)> = Vec::new();
        for r in &n.routes {
            let key = match r.key {
                RouteKey::Default => "default".to_string(),
                RouteKey::Network(d) => model.network(d).name.clone(),
            };
            // A role hop is an edge to each member: whichever serves carries the packet.
            for h in &r.hops {
                let members = match h.hop {
                    Hop::Component(c) => vec![c],
                    Hop::Role(role) => model.role(role).members.clone(),
                    Hop::Link(_) => continue,
                };
                for c in members {
                    match by_hop.iter_mut().find(|(hop, _)| *hop == c) {
                        Some((_, keys)) => keys.push(key.clone()),
                        None => by_hop.push((c, vec![key.clone()])),
                    }
                }
            }
        }
        for (hop, keys) in by_hop {
            edges.push(edge(
                &n.name,
                &model.component(hop).name,
                Arrow::DottedArrow,
                Some(keys.join(", ")),
            ));
        }
    }

    let end = |e: Endpoint| match e {
        Endpoint::Component(c) => model.component(c).name.clone(),
        Endpoint::Network(n) => model.network(n).name.clone(),
    };
    for f in &model.flows {
        if let (Some(from), Some(to)) = (f.from, f.to) {
            edges.push(edge(
                &end(from),
                &end(to),
                Arrow::Thick,
                Some(f.name.clone()),
            ));
        }
    }

    fn items_in(model: &Model, placed: &[Placed], home: Option<NetworkId>) -> Vec<Item> {
        placed
            .iter()
            .filter(|p| p.home == home)
            .map(|p| match p.entry {
                Entry::Component(c) => {
                    let c = model.component(c);
                    Item::Node(Node {
                        name: c.name.clone(),
                        details: vec![c.label.clone()],
                        shape: Shape::Rect,
                    })
                }
                Entry::Network(n) => {
                    let net = model.network(n);
                    Item::Group(Group {
                        name: net.name.clone(),
                        details: vec![net.label.clone()],
                        items: items_in(model, placed, Some(n)),
                    })
                }
            })
            .collect()
    }

    let mut marked_nodes = Vec::new();
    let mut marked_groups = Vec::new();
    for p in &placed {
        match p.entry {
            Entry::Component(c) if spofs.contains(&model.component(c).name) => {
                marked_nodes.push(model.component(c).name.clone())
            }
            Entry::Network(n) if spofs.contains(&model.network(n).name) => {
                marked_groups.push(model.network(n).name.clone())
            }
            _ => {}
        }
    }

    Diagram {
        view: View::Network,
        items: items_in(model, &placed, None),
        spofs,
        edges,
        marked_nodes,
        marked_groups,
        weak: None,
        weak_nodes: Vec::new(),
        service_nodes: Vec::new(),
    }
}
