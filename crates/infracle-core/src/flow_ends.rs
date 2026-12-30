//! What requires a flow requires what stands at both ends of it (docs/network.md, "What requires
//! a flow"). A flow is the pipe alone, so without this a service that requires only the flow to
//! a load balancer would stay up with the load balancer down, and one that requires only the
//! flow from a server with the server down.
//!
//! The dependency is added once, to the model, and every check reads it as any other.

use crate::check::edges;
use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::model::{Dep, Endpoint, Model, Node, Scope, Target};
use std::collections::{HashMap, HashSet};

/// What stands at the ends of flow `f`: at its destination, then at its start.
///
/// An external component at the start is a user of what the flow leads to (a browser, the
/// senders of metrics). That a user is down is no outage of the service.
fn ends_of(model: &Model, f: FlowId) -> Vec<Target> {
    let flow = model.flow(f);
    let ours = flow.from.filter(|e| match e {
        Endpoint::Component(c) => model.component(*c).scope != Some(Scope::External),
        Endpoint::Network(_) => true,
    });
    let mut out: Vec<Target> = Vec::new();
    for end in [flow.to, ours].into_iter().flatten() {
        for t in stands_for(model, end) {
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// What the end of a flow stands for. A component that fulfils roles stands for them, since
/// what the other members serve does not stop with it; a role that is one shard of a shards
/// role stands for that. A network is on every path already.
fn stands_for(model: &Model, end: Endpoint) -> Vec<Target> {
    let Endpoint::Component(c) = end else {
        return Vec::new();
    };
    let mut out: Vec<Target> = Vec::new();
    for r in model.role_ids() {
        if !model.role(r).members.contains(&c) {
            continue;
        }
        let whole: Vec<RoleId> = model
            .role_ids()
            .filter(|&s| model.role(s).shard_roles.contains(&r))
            .collect();
        let of = if whole.is_empty() { vec![r] } else { whole };
        for r in of {
            if !out.contains(&Target::Role(r)) {
                out.push(Target::Role(r));
            }
        }
    }
    if out.is_empty() {
        out.push(Target::Component(c));
    }
    out
}

/// Adds to everything that requires a flow a dependency on each of its ends, held the same way.
///
/// An end that itself needs the dependant would close a cycle and is left out, whatever the
/// order of the declarations: all are added first, and those on a cycle are taken out. That
/// is silent where the dependant is an end of the flow (a server that requires the flow from
/// itself, as most do), and a warning elsewhere.
pub(crate) fn add(model: &mut Model, diags: &mut Vec<Diagnostic>) {
    let ends: Vec<Vec<Target>> = model.flow_ids().map(|f| ends_of(model, f)).collect();
    let derive = |requires: &mut Vec<Dep>| {
        let derived: Vec<Dep> = requires
            .iter()
            .filter_map(|d| match d.target {
                Target::Flow(f) => Some((d, f)),
                _ => None,
            })
            .flat_map(|(d, f)| {
                ends[f.index()].iter().map(move |&target| Dep {
                    target,
                    hold: d.hold.clone(),
                    span: d.span,
                    end_of: Some(f),
                })
            })
            .collect();
        let found = !derived.is_empty();
        requires.extend(derived);
        found
    };
    let mut dependants: Vec<Node> = Vec::new();
    for (i, c) in model.components.iter_mut().enumerate() {
        if derive(&mut c.requires) {
            dependants.push(Node::Component(ComponentId(i as u32)));
        }
    }
    for (i, r) in model.roles.iter_mut().enumerate() {
        if derive(&mut r.requires) {
            dependants.push(Node::Role(RoleId(i as u32)));
        }
    }
    // Nothing requires a service or a permission set, so neither closes a cycle.
    for s in &mut model.services {
        derive(&mut s.requires);
    }
    for all in model
        .permission_sets
        .iter_mut()
        .filter_map(|p| p.requires.as_mut())
    {
        let more: Vec<Target> = all
            .iter()
            .filter_map(|t| match t {
                Target::Flow(f) => Some(ends[f.index()].clone()),
                _ => None,
            })
            .flatten()
            .collect();
        all.extend(more);
    }

    let mut reached: HashMap<Target, HashSet<Node>> = HashMap::new();
    let mut closing: Vec<(Node, Vec<Target>)> = Vec::new();
    for &n in &dependants {
        let deps = requires_of(model, n);
        let mut out = Vec::new();
        for d in deps.iter().filter(|d| d.end_of.is_some()) {
            let below = reached
                .entry(d.target)
                .or_insert_with(|| reach(model, d.target.node()));
            if below.contains(&n) && !out.contains(&d.target) {
                out.push(d.target);
            }
        }
        if !out.is_empty() {
            closing.push((n, out));
        }
    }
    for (n, out) in closing {
        let left: Vec<Dep> = requires_of(model, n)
            .iter()
            .filter(|d| d.end_of.is_some() && out.contains(&d.target))
            .cloned()
            .collect();
        for d in &left {
            let f = d.end_of.expect("filtered on it");
            if !stands_at(model, n, f) {
                diags.push(Diagnostic::new(
                    Code::FlowEndNotCounted,
                    d.span,
                    format!(
                        "`{}` requires flow `{}`, whose end `{}` needs `{}` itself: only the flow is counted, so `{}` stays up while `{}` is down",
                        model.node_name(n),
                        model.flow(f).name,
                        model.node_name(d.target.node()),
                        model.node_name(n),
                        model.node_name(n),
                        model.node_name(d.target.node()),
                    ),
                ));
            }
        }
        let keep = |d: &Dep| d.end_of.is_none() || !out.contains(&d.target);
        match n {
            Node::Component(c) => model.components[c.index()].requires.retain(keep),
            Node::Role(r) => model.roles[r.index()].requires.retain(keep),
            _ => unreachable!("only components and roles are dependants on a cycle"),
        }
    }
}

fn requires_of(model: &Model, n: Node) -> &[Dep] {
    match n {
        Node::Component(c) => &model.component(c).requires,
        Node::Role(r) => &model.role(r).requires,
        _ => &[],
    }
}

/// Whether `n` is at an end of flow `f`: its start or its destination, or a role that either
/// fulfils.
fn stands_at(model: &Model, n: Node, f: FlowId) -> bool {
    let flow = model.flow(f);
    [flow.from, flow.to].into_iter().flatten().any(|end| {
        let Endpoint::Component(c) = end else {
            return false;
        };
        match n {
            Node::Component(x) => x == c,
            Node::Role(r) => model.role(r).members.contains(&c),
            _ => false,
        }
    })
}

/// Every node that `n` stops with, itself included.
fn reach(model: &Model, n: Node) -> HashSet<Node> {
    let mut seen = HashSet::new();
    let mut todo = vec![n];
    while let Some(n) = todo.pop() {
        if seen.insert(n) {
            todo.extend(edges(model, n));
        }
    }
    seen
}
