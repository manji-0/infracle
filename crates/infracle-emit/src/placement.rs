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

fn dotted(from: &str, to: &str) -> Edge {
    Edge {
        from: from.to_string(),
        to: to.to_string(),
        arrow: Arrow::DottedLine,
        label: None,
        spof: false,
    }
}

/// The fault domains as nested subgraphs, with the nodes put in them. A domain with a second
/// parent, and a node in two domains neither of which holds the other, is drawn in the first
/// and joined to the others by a dotted line.
pub(crate) struct Tree<'m> {
    model: &'m Model,
    placed: Vec<Placed>,
    dotted: Vec<Edge>,
}

/// A finished [`Tree`]: the top-level items, the dotted lines, and every node and domain
/// name in declaration order.
pub(crate) struct Laid {
    pub items: Vec<Item>,
    pub dotted: Vec<Edge>,
    pub nodes: Vec<String>,
    pub groups: Vec<String>,
}

impl<'m> Tree<'m> {
    /// Every domain of the model, in its first parent.
    pub fn new(model: &'m Model) -> Self {
        let mut tree = Tree {
            model,
            placed: Vec::new(),
            dotted: Vec::new(),
        };
        for (i, d) in model.domains.iter().enumerate() {
            let (parent, others) = match d.parents.split_first() {
                Some((p, rest)) => (Some(*p), rest),
                None => (None, &[][..]),
            };
            for o in others {
                tree.dotted.push(dotted(&d.name, &model.domain(*o).name));
            }
            tree.placed.push(Placed {
                home: parent,
                span: d.span,
                entry: Entry::Domain(DomainId(i as u32)),
            });
        }
        tree
    }

    /// `node`, declared at `span`, in the innermost of the domains `at`; at the top with none.
    pub fn put(&mut self, node: Node, span: Span, at: &[DomainId]) {
        let (home, others) = home(self.model, at);
        for o in others {
            self.dotted
                .push(dotted(&node.name, &self.model.domain(o).name));
        }
        self.placed.push(Placed {
            home,
            span,
            entry: Entry::Leaf(node),
        });
    }

    /// The items in declaration order; `details` gives the lines under a domain's name.
    pub fn finish(mut self, details: impl Fn(&str, &str) -> Vec<String>) -> Laid {
        let model = self.model;
        self.placed.sort_by_key(|p| model.declared_at(p.span));
        fn items_in(
            model: &Model,
            placed: &[Placed],
            home: Option<DomainId>,
            details: &dyn Fn(&str, &str) -> Vec<String>,
        ) -> Vec<Item> {
            placed
                .iter()
                .filter(|p| p.home == home)
                .map(|p| match &p.entry {
                    Entry::Leaf(n) => Item::Node(n.clone()),
                    Entry::Domain(d) => {
                        let domain = model.domain(*d);
                        Item::Group(Group {
                            name: domain.name.clone(),
                            details: details(&domain.name, &domain.label),
                            items: items_in(model, placed, Some(*d), details),
                        })
                    }
                })
                .collect()
        }
        let mut nodes = Vec::new();
        let mut groups = Vec::new();
        for p in &self.placed {
            match &p.entry {
                Entry::Leaf(n) => nodes.push(n.name.clone()),
                Entry::Domain(d) => groups.push(model.domain(*d).name.clone()),
            }
        }
        Laid {
            items: items_in(model, &self.placed, None, &details),
            dotted: self.dotted,
            nodes,
            groups,
        }
    }
}

pub(crate) fn node(name: &str, details: Vec<String>, shape: Shape) -> Node {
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
    let mut tree = Tree::new(model);
    for c in &model.components {
        let n = node(&c.name, vec![c.label.clone()], Shape::Rect);
        tree.put(n, c.span, &c.placed);
    }
    for n in &model.networks {
        let leaf = node(&n.name, vec![n.label.clone()], Shape::Hexagon);
        tree.put(leaf, n.span, &n.placed);
    }
    for l in &model.links {
        let leaf = node(&l.name, vec![l.label.clone()], Shape::Parallelogram);
        tree.put(leaf, l.span, &l.placed);
    }
    for r in &model.roles {
        let mode = if r.failover { "failover, " } else { "" };
        let third = match &r.replicas {
            None => format!("{mode}{} of {}", r.needs, r.members.len()),
            Some(rep) => match &rep.spread {
                None => format!("{} of {} replicas", r.needs, rep.count),
                Some(level) => format!("{} of {} replicas, one per {level}", r.needs, rep.count),
            },
        };
        let leaf = node(&r.name, vec![r.label.clone(), third], Shape::Stadium);
        tree.put(leaf, r.span, &[]);
    }
    for s in &model.services {
        let leaf = node(&s.name, vec![s.label.clone()], Shape::Subroutine);
        tree.put(leaf, s.span, &[]);
    }
    for f in &model.flows {
        let leaf = node(&f.name, vec![f.label.clone()], Shape::Asymmetric);
        tree.put(leaf, f.span, &[]);
    }
    let laid = tree.finish(|_, label| vec![label.to_string()]);
    let marked_nodes = laid
        .nodes
        .into_iter()
        .filter(|n| spofs.contains(n))
        .collect();
    let marked_groups = laid
        .groups
        .into_iter()
        .filter(|g| spofs.contains(g))
        .collect();

    let mut edges = laid.dotted;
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
        items: laid.items,
        spofs,
        edges,
        marked_nodes,
        marked_groups,
        weak: None,
        weak_nodes: Vec::new(),
        service_nodes: Vec::new(),
    }
}
