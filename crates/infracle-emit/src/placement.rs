//! The placement diagram: fault domains as nested subgraphs, and what is placed in them.

use crate::{Arrow, Diagram, Edge, Group, Item, Node, Shape, Spofs, View};
use infracle_core::ids::*;
use infracle_core::model::{Dep, Target};
use infracle_core::Model;
use infracle_syntax::Span;
use std::collections::HashSet;

/// What is drawn, before it is put in its subgraph.
enum Entry {
    Domain(DomainId),
    Leaf(Node),
}

struct Placed {
    home: Option<DomainId>,
    span: Span,
    entry: Entry,
}

/// Every domain `d` is in, through any chain of `in`.
fn ancestors(model: &Model, d: DomainId) -> HashSet<DomainId> {
    let mut seen = HashSet::new();
    let mut todo = model.domain(d).parents.clone();
    while let Some(p) = todo.pop() {
        if seen.insert(p) {
            todo.extend(model.domain(p).parents.iter().copied());
        }
    }
    seen
}

/// The domain a thing placed in `placed` is drawn in, and the other domains it is joined to
/// by a dotted line. A domain that is an ancestor of another of them is left out: the innermost
/// domain is the narrowest thing that takes the placed thing down.
fn home(model: &Model, placed: &[DomainId]) -> (Option<DomainId>, Vec<DomainId>) {
    let mut unique: Vec<DomainId> = Vec::new();
    for &p in placed {
        if !unique.contains(&p) {
            unique.push(p);
        }
    }
    let kept: Vec<DomainId> = unique
        .iter()
        .copied()
        .filter(|&p| {
            !unique
                .iter()
                .any(|&q| q != p && ancestors(model, q).contains(&p))
        })
        .collect();
    // a cycle of `in` can leave nothing; the check reports it
    let kept = if kept.is_empty() { unique } else { kept };
    match kept.split_first() {
        Some((first, rest)) => (Some(*first), rest.to_vec()),
        None => (None, Vec::new()),
    }
}

fn node(name: &str, details: Vec<String>, shape: Shape) -> Node {
    Node {
        name: name.to_string(),
        details,
        shape,
    }
}

fn dep_edges(model: &Model, from: &str, deps: &[Dep], out: &mut Vec<Edge>) {
    for dep in deps {
        let to = match dep.target {
            Target::Role(r) => &model.role(r).name,
            Target::Flow(f) => &model.flow(f).name,
        };
        out.push(Edge {
            from: from.to_string(),
            to: to.clone(),
            arrow: if dep.soft {
                Arrow::DottedArrow
            } else {
                Arrow::Arrow
            },
            label: dep.soft.then(|| "soft".to_string()),
            spof: false,
        });
    }
}

pub(crate) fn build(model: &Model, spofs: Spofs) -> Diagram {
    let mut placed: Vec<Placed> = Vec::new();
    let mut dotted: Vec<Edge> = Vec::new();
    for (i, d) in model.domains.iter().enumerate() {
        let id = DomainId(i as u32);
        let (parent, others) = match d.parents.split_first() {
            Some((p, rest)) => (Some(*p), rest),
            None => (None, &[][..]),
        };
        for o in others {
            dotted.push(Edge {
                from: d.name.clone(),
                to: model.domain(*o).name.clone(),
                arrow: Arrow::DottedLine,
                label: None,
                spof: false,
            });
        }
        placed.push(Placed {
            home: parent,
            span: d.span,
            entry: Entry::Domain(id),
        });
    }
    let mut put =
        |name: &str, span: Span, entry: Entry, at: &[DomainId], dotted: &mut Vec<Edge>| {
            let (home, others) = home(model, at);
            for o in others {
                dotted.push(Edge {
                    from: name.to_string(),
                    to: model.domain(o).name.clone(),
                    arrow: Arrow::DottedLine,
                    label: None,
                    spof: false,
                });
            }
            placed.push(Placed { home, span, entry });
        };

    for c in &model.components {
        let n = node(&c.name, vec![c.label.clone()], Shape::Rect);
        put(&c.name, c.span, Entry::Leaf(n), &c.placed, &mut dotted);
    }
    for n in &model.networks {
        let leaf = node(&n.name, vec![n.label.clone()], Shape::Hexagon);
        put(&n.name, n.span, Entry::Leaf(leaf), &n.placed, &mut dotted);
    }
    for l in &model.links {
        let leaf = node(&l.name, vec![l.label.clone()], Shape::Parallelogram);
        put(&l.name, l.span, Entry::Leaf(leaf), &l.placed, &mut dotted);
    }
    for r in &model.roles {
        let mode = if r.failover { "failover, " } else { "" };
        let third = format!("{mode}{} of {}", r.needs, r.members.len());
        let leaf = node(&r.name, vec![r.label.clone(), third], Shape::Stadium);
        put(&r.name, r.span, Entry::Leaf(leaf), &[], &mut dotted);
    }
    for s in &model.services {
        let leaf = node(&s.name, vec![s.label.clone()], Shape::Subroutine);
        put(&s.name, s.span, Entry::Leaf(leaf), &[], &mut dotted);
    }
    for f in &model.flows {
        let leaf = node(&f.name, vec![f.label.clone()], Shape::Asymmetric);
        put(&f.name, f.span, Entry::Leaf(leaf), &[], &mut dotted);
    }
    placed.sort_by_key(|p| model.declared_at(p.span));

    fn items_in(model: &Model, placed: &[Placed], home: Option<DomainId>) -> Vec<Item> {
        placed
            .iter()
            .filter(|p| p.home == home)
            .map(|p| match &p.entry {
                Entry::Leaf(n) => Item::Node(n.clone()),
                Entry::Domain(d) => {
                    let domain = model.domain(*d);
                    Item::Group(Group {
                        name: domain.name.clone(),
                        details: vec![domain.label.clone()],
                        items: items_in(model, placed, Some(*d)),
                    })
                }
            })
            .collect()
    }

    let mut marked_nodes = Vec::new();
    let mut marked_groups = Vec::new();
    for p in &placed {
        match &p.entry {
            Entry::Leaf(n) if spofs.contains(&n.name) => marked_nodes.push(n.name.clone()),
            Entry::Domain(d) if spofs.contains(&model.domain(*d).name) => {
                marked_groups.push(model.domain(*d).name.clone())
            }
            _ => {}
        }
    }

    let mut edges = dotted;
    for r in &model.roles {
        for &m in &r.members {
            edges.push(Edge {
                from: model.component(m).name.clone(),
                to: r.name.clone(),
                arrow: Arrow::Arrow,
                label: r.primaries.contains(&m).then(|| "primary".to_string()),
                spof: false,
            });
        }
    }
    // dependents in declaration order: components, roles and services, as written
    let mut dependents: Vec<(Span, &str, &[Dep])> = Vec::new();
    dependents.extend(
        model
            .components
            .iter()
            .map(|c| (c.span, c.name.as_str(), c.requires.as_slice())),
    );
    dependents.extend(
        model
            .roles
            .iter()
            .map(|r| (r.span, r.name.as_str(), r.requires.as_slice())),
    );
    dependents.extend(
        model
            .services
            .iter()
            .map(|s| (s.span, s.name.as_str(), s.requires.as_slice())),
    );
    dependents.sort_by_key(|(span, ..)| model.declared_at(*span));
    for (_, name, deps) in dependents {
        dep_edges(model, name, deps, &mut edges);
    }

    Diagram {
        view: View::Placement,
        items: items_in(model, &placed, None),
        spofs,
        edges,
        marked_nodes,
        marked_groups,
    }
}
