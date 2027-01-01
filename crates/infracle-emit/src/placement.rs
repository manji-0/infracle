//! The placement diagram: fault domains as nested subgraphs, and what is placed in them.

use crate::{Arrow, Diagram, Edge, Group, Item, Node, Shape, Spofs, View};
use infracle_core::ids::*;
use infracle_core::model::Role;
use infracle_core::placements::sure_domains;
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
pub(crate) fn ancestors(model: &Model, d: DomainId) -> HashSet<DomainId> {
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

/// How many in one column when [`stack`] piles up what one `subgraph` holds.
const COLUMN: usize = 6;

/// Joins what each `subgraph` holds directly, and what is in none, by `~~~` in columns of
/// [`COLUMN`]: with no lines, Mermaid would lay them out in one row.
fn stack(items: &[Item], out: &mut Vec<Edge>) {
    let mut column: Vec<&str> = Vec::new();
    for item in items {
        match item {
            Item::Node(n) => column.push(&n.name),
            Item::Group(g) => stack(&g.items, out),
        }
    }
    for pair in column.chunks(COLUMN).flat_map(|c| c.windows(2)) {
        out.push(Edge {
            from: pair[0].to_string(),
            to: pair[1].to_string(),
            arrow: Arrow::Invisible,
            label: None,
            spof: false,
        });
    }
}

/// Where a component with `oneOf` may be, `in one of ZoneA, ZoneB`: it is drawn in the domains
/// that hold every one of those places (docs/unknown-placement.md).
pub(crate) fn one_of_line(model: &Model, c: ComponentId) -> Option<String> {
    let one_of = model.component(c).one_of.as_ref()?;
    let names: Vec<String> = one_of
        .written
        .iter()
        .map(|&d| {
            let domain = model.domain(d);
            match domain.level.as_deref() {
                Some("region") => format!("a zone of {}", domain.name),
                _ => domain.name.clone(),
            }
        })
        .collect();
    Some(match names.as_slice() {
        [one] => format!("in {one}"),
        many => format!("in one of {}", many.join(", ")),
    })
}

/// The last line of a component: the roles it fulfils, `fulfils Database (primary), Cache`.
fn fulfils_line(model: &Model, c: ComponentId) -> Option<String> {
    let roles: Vec<String> = model
        .roles
        .iter()
        .filter(|r| r.members.contains(&c))
        .map(|r| {
            if r.primaries.contains(&c) {
                format!("{} (primary)", r.name)
            } else {
                r.name.clone()
            }
        })
        .collect();
    (!roles.is_empty()).then(|| format!("fulfils {}", roles.join(", ")))
}

/// How many of a role's members it needs: `2 of 3`, `2 of 3 replicas, one per zone`, or
/// `shards, 4 members` for a role whose members each serve their own users. Only a
/// role that is not failover is drawn as a node.
pub(crate) fn role_line(r: &Role) -> String {
    if r.shards {
        return format!("shards, {} members", r.members.len() + r.shard_roles.len());
    }
    match &r.replicas {
        None => format!("{} of {}", r.needs, r.members.len()),
        Some(rep) => match &rep.spread {
            None => format!("{} of {} replicas", r.needs, rep.count),
            Some(level) => format!("{} of {} replicas, one per {level}", r.needs, rep.count),
        },
    }
}

pub(crate) fn build(model: &Model, spofs: Spofs) -> Diagram {
    let mut tree = Tree::new(model);
    for (i, c) in model.components.iter().enumerate() {
        let mut lines = vec![c.label.clone()];
        let id = ComponentId(i as u32);
        lines.extend(one_of_line(model, id));
        lines.extend(fulfils_line(model, id));
        let at = sure_domains(model, id);
        tree.put(node(&c.name, lines, Shape::Rect), c.span, &at);
    }
    for n in &model.networks {
        let leaf = node(&n.name, vec![n.label.clone()], Shape::Hexagon);
        tree.put(leaf, n.span, &n.placed);
    }
    for l in &model.links {
        let leaf = node(&l.name, vec![l.label.clone()], Shape::Parallelogram);
        tree.put(leaf, l.span, &l.placed);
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
    stack(&laid.items, &mut edges);

    Diagram {
        view: View::Placement,
        items: laid.items,
        spofs,
        unmarked: Vec::new(),
        edges,
        marked_nodes,
        marked_groups,
        weak: None,
        weak_nodes: Vec::new(),
        service_nodes: Vec::new(),
    }
}
