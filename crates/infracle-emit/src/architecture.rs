//! The architecture diagram: the placement of the parts that can fail, joined in the order a
//! request goes, with the single points of failure marked where they are drawn.

use crate::placement::{node, Tree};
use crate::spof::required_flows;
use crate::{Arrow, Diagram, Edge, Shape, Spofs, View};
use infracle_core::ids::*;
use infracle_core::model::{Dep, Endpoint, Hop, Step, Target};
use infracle_core::Model;
use infracle_syntax::Span;
use std::collections::{HashMap, HashSet};

/// The text under a marked node or domain: `SPOF` when it stops a service, `SPOF of PayA` when
/// it stops only flows something requires.
fn mark(strong: &Spofs, weak: &Spofs, name: &str) -> Option<String> {
    if strong.contains(name) {
        Some("SPOF".to_string())
    } else {
        weak.stops(name)
            .map(|stops| format!("SPOF of {}", stops.join(", ")))
    }
}

/// A network is drawn when it can fail by itself; one with no figure stops only with its
/// domains, which are drawn.
fn drawn_network(model: &Model, n: NetworkId) -> bool {
    model.network(n).has_event()
}

/// The names a dependency on role `r` points to: the primaries of a failover role, else every
/// member.
fn targets(model: &Model, r: RoleId) -> Vec<String> {
    let role = model.role(r);
    let ids = if role.failover && !role.primaries.is_empty() {
        &role.primaries
    } else {
        &role.members
    };
    ids.iter()
        .map(|&c| model.component(c).name.clone())
        .collect()
}

/// The names a role's own dependencies start from: every member, since a standby needs them
/// once it is promoted.
fn sources(model: &Model, r: RoleId) -> Vec<String> {
    model
        .role(r)
        .members
        .iter()
        .map(|&c| model.component(c).name.clone())
        .collect()
}

fn endpoint(model: &Model, e: Option<Endpoint>) -> Option<String> {
    match e? {
        Endpoint::Component(c) => Some(model.component(c).name.clone()),
        Endpoint::Network(n) => drawn_network(model, n).then(|| model.network(n).name.clone()),
    }
}

/// For each path of flow `f`, what a packet crosses that is drawn: the source, the hops and the
/// networks that can fail, then the destination. A fabric step (`local`) has nothing to draw.
fn chains(model: &Model, f: FlowId) -> Vec<Vec<String>> {
    let flow = model.flow(f);
    let from = endpoint(model, flow.from);
    let to = endpoint(model, flow.to);
    let mut out = Vec::new();
    for path in &flow.paths {
        let mut chain: Vec<String> = from.iter().cloned().collect();
        let mut push = |name: String| {
            if chain.last() != Some(&name) {
                chain.push(name);
            }
        };
        for (i, &n) in path.networks.iter().enumerate() {
            if drawn_network(model, n) {
                push(model.network(n).name.clone());
            }
            match path.steps.get(i) {
                Some(Step::Hop(Hop::Component(c))) => push(model.component(*c).name.clone()),
                Some(Step::Hop(Hop::Link(l))) => push(model.link(*l).name.clone()),
                Some(Step::Local(_)) | None => {}
            }
        }
        if let Some(to) = &to {
            push(to.clone());
        }
        out.push(chain);
    }
    // an unreachable flow is an error, so a checked model has a path; draw the ends anyway
    if out.is_empty() {
        out.push(from.into_iter().chain(to).collect());
    }
    out
}

fn arrow(from: &str, to: &str, arrow: Arrow, label: Option<&str>) -> Edge {
    Edge {
        from: from.to_string(),
        to: to.to_string(),
        arrow,
        label: label.map(String::from),
        spof: false,
    }
}

/// The edges of one dependency of each of `from`.
fn dep_edges(model: &Model, from: &[String], dep: &Dep, out: &mut Vec<Edge>) {
    let (kind, label) = if dep.soft {
        (Arrow::DottedArrow, Some("soft"))
    } else {
        (Arrow::Arrow, None)
    };
    for f in from {
        match dep.target {
            Target::Role(r) => {
                for t in targets(model, r) {
                    out.push(arrow(f, &t, kind, label));
                }
            }
            Target::Flow(flow) => {
                for chain in chains(model, flow) {
                    // the dependent is the source of its own flow: start after it
                    let rest = match chain.first() {
                        Some(first) if first == f => &chain[1..],
                        _ => &chain[..],
                    };
                    let Some(first) = rest.first() else { continue };
                    out.push(arrow(f, first, kind, label));
                    for pair in rest.windows(2) {
                        out.push(arrow(&pair[0], &pair[1], Arrow::Arrow, None));
                    }
                }
            }
        }
    }
}

/// Drops each solid arrow whose head the tail still reaches along other solid arrows, one at a
/// time, so what reaches what is unchanged. A service that requires the load balancer and the
/// servers behind it is drawn in front of the load balancer only.
fn reduce(edges: Vec<Edge>) -> Vec<Edge> {
    let solid = |e: &Edge| e.arrow == Arrow::Arrow;
    let mut keep = vec![true; edges.len()];
    for i in 0..edges.len() {
        if !solid(&edges[i]) {
            continue;
        }
        keep[i] = false;
        let mut next: HashMap<&str, Vec<&str>> = HashMap::new();
        for (j, e) in edges.iter().enumerate() {
            if keep[j] && solid(e) {
                next.entry(&e.from).or_default().push(&e.to);
            }
        }
        let mut seen = HashSet::new();
        let mut todo = vec![edges[i].from.as_str()];
        let mut reached = false;
        while let Some(at) = todo.pop() {
            if at == edges[i].to {
                reached = true;
                break;
            }
            if seen.insert(at) {
                todo.extend(next.get(at).into_iter().flatten());
            }
        }
        keep[i] = !reached;
    }
    edges
        .into_iter()
        .zip(keep)
        .filter_map(|(e, k)| k.then_some(e))
        .collect()
}

pub(crate) fn build(model: &Model, strong: Spofs, weak: Spofs) -> Diagram {
    let marked = |name: &str, label: &str| -> Vec<String> {
        let mut lines = vec![label.to_string()];
        lines.extend(mark(&strong, &weak, name));
        lines
    };
    let mut tree = Tree::new(model);
    for c in &model.components {
        let n = node(&c.name, marked(&c.name, &c.label), Shape::Rect);
        tree.put(n, c.span, &c.placed);
    }
    for (i, n) in model.networks.iter().enumerate() {
        if drawn_network(model, NetworkId(i as u32)) {
            let leaf = node(&n.name, marked(&n.name, &n.label), Shape::Hexagon);
            tree.put(leaf, n.span, &n.placed);
        }
    }
    for l in &model.links {
        let leaf = node(&l.name, marked(&l.name, &l.label), Shape::Parallelogram);
        tree.put(leaf, l.span, &l.placed);
    }
    for s in &model.services {
        let leaf = node(&s.name, vec![s.label.clone()], Shape::Subroutine);
        tree.put(leaf, s.span, &[]);
    }
    // a domain is marked only when it stops a service: one that stops a flow stops the flow's
    // end or hop drawn inside it, which says it already
    let laid = tree.finish(|name, label| {
        let mut lines = vec![label.to_string()];
        if strong.contains(name) {
            lines.push("SPOF".to_string());
        }
        lines
    });

    let mut edges = Vec::new();
    let mut dependents: Vec<(Span, Vec<String>, &[Dep])> = Vec::new();
    for c in &model.components {
        dependents.push((c.span, vec![c.name.clone()], &c.requires));
    }
    for (i, r) in model.roles.iter().enumerate() {
        dependents.push((r.span, sources(model, RoleId(i as u32)), &r.requires));
    }
    for s in &model.services {
        dependents.push((s.span, vec![s.name.clone()], &s.requires));
    }
    dependents.sort_by_key(|(span, ..)| model.declared_at(*span));
    for (_, from, deps) in &dependents {
        for dep in deps.iter() {
            dep_edges(model, from, dep, &mut edges);
        }
    }
    // a flow nothing requires is itself what the model protects: draw it from its source
    let required = required_flows(model);
    for f in model.flow_ids().filter(|f| !required.contains(f)) {
        for chain in chains(model, f) {
            for pair in chain.windows(2) {
                edges.push(arrow(&pair[0], &pair[1], Arrow::Arrow, None));
            }
        }
    }
    for (i, r) in model.roles.iter().enumerate() {
        let id = RoleId(i as u32);
        if r.failover {
            for p in &r.primaries {
                for m in r.members.iter().filter(|m| !r.primaries.contains(m)) {
                    let (p, m) = (&model.component(*p).name, &model.component(*m).name);
                    edges.push(arrow(p, m, Arrow::DottedArrow, Some("replica")));
                }
            }
        }
        for b in &r.backups {
            for t in targets(model, id) {
                edges.push(arrow(
                    &t,
                    &model.component(*b).name,
                    Arrow::DottedArrow,
                    Some("backup"),
                ));
            }
        }
    }
    let mut seen = HashSet::new();
    edges.retain(|e| seen.insert((e.from.clone(), e.to.clone(), e.arrow, e.label.clone())));
    let mut all = laid.dotted;
    all.extend(reduce(edges));

    let marked_nodes = laid
        .nodes
        .iter()
        .filter(|n| strong.contains(n))
        .cloned()
        .collect();
    let weak_nodes = laid
        .nodes
        .iter()
        .filter(|n| !strong.contains(n) && weak.contains(n))
        .cloned()
        .collect();
    let marked_groups = laid
        .groups
        .into_iter()
        .filter(|g| strong.contains(g))
        .collect();
    Diagram {
        view: View::Architecture,
        items: laid.items,
        spofs: strong,
        edges: all,
        marked_nodes,
        marked_groups,
        weak: Some(weak),
        weak_nodes,
        service_nodes: model.services.iter().map(|s| s.name.clone()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use crate::{diagram, View};
    use infracle_core::{load, Checked};

    fn edges(model: &str) -> Vec<String> {
        let (m, diags) = load(vec![("m.infra".to_string(), model.to_string())]);
        let checked = Checked::new(&m, diags).unwrap_or_else(|d| panic!("{d:?}"));
        let text = diagram(&checked, View::Architecture).unwrap();
        text.lines()
            .filter(|l| !l.trim().starts_with("%%") && (l.contains("--") || l.contains("-.-")))
            .map(|l| l.trim().to_string())
            .collect()
    }

    const CHAIN: &str = r#"const Z1: Zone = { label: "z1", estimate: 99 }
const Z2: Zone = { label: "z2", estimate: 99 }
const Lb: Component = { label: "lb", type: "lb", estimate: 99, in: Z1, fulfils: Front }
const A1: Component = { label: "a1", type: "vm", estimate: 99, in: Z1, fulfils: App }
const A2: Component = { label: "a2", type: "vm", estimate: 99, in: Z2, fulfils: App }
const D1: Component = { label: "d1", type: "rdbms", estimate: 99, in: Z1, fulfils: primary(Db) }
const D2: Component = { label: "d2", type: "rdbms", estimate: 99, in: Z2, fulfils: Db }
const Bk: Component = { label: "bk", type: "storage", estimate: 99, in: Z2, backsUp: Db,
  backupInterval: 1h, maxRestore: 30m }
const Front: Role = { label: "f", needs: 1, requires: [App] }
const App: Role = { label: "a", needs: 1, requires: [Db] }
const Db: Role = { label: "d", needs: 1, mode: "failover", switchover: 60s,
  replication: "sync" }
const S: Service = { label: "s", slo: 99, requires: [Front, App, Db] }
"#;

    #[test]
    fn a_dependency_on_a_role_goes_to_its_members_and_a_failover_role_to_its_primary() {
        let got = edges(CHAIN);
        for want in [
            "Lb --> A1",
            "Lb --> A2",
            "A1 --> D1",
            "A2 --> D1",
            "D1 -.->|replica| D2",
            "D1 -.->|backup| Bk",
        ] {
            assert!(got.iter().any(|e| e == want), "{want} not in {got:?}");
        }
        assert!(!got.iter().any(|e| e.contains("--> D2")), "{got:?}");
    }

    #[test]
    fn an_arrow_that_another_way_already_draws_is_left_out() {
        // S requires App and Db directly, but reaches them through Lb
        let got = edges(CHAIN);
        assert!(got.iter().any(|e| e == "S --> Lb"), "{got:?}");
        assert!(!got.iter().any(|e| e.starts_with("S --> A")), "{got:?}");
        assert!(!got.iter().any(|e| e.starts_with("S --> D")), "{got:?}");
    }

    #[test]
    fn a_soft_dependency_is_dotted_and_never_left_out() {
        let model = CHAIN.replace("requires: [Front, App, Db]", "requires: [Front, soft(Db)]");
        let got = edges(&model);
        assert!(got.iter().any(|e| e == "S -.->|soft| D1"), "{got:?}");
    }

    fn text(model: &str) -> String {
        let (m, diags) = load(vec![("m.infra".to_string(), model.to_string())]);
        let checked = Checked::new(&m, diags).unwrap_or_else(|d| panic!("{d:?}"));
        diagram(&checked, View::Architecture).unwrap()
    }

    const EGRESS: &str = r#"const Z: Zone = { label: "z", estimate: 99 }
const Net: Network = { label: "internet", estimate: 99, routes: { Pub: Gw } }
const Pub: Network = { label: "public", in: Z, routes: { default: Gw } }
const Priv: Network = { label: "private", in: Z, routes: { default: Nat } }
const App: Component = { label: "app", type: "vm", estimate: 99, in: Z, attaches: [Priv],
  fulfils: R, requires: [Out] }
const Nat: Component = { label: "nat", type: "nat", estimate: 99, in: Z, attaches: [Pub] }
const Gw: Component = { label: "gw", type: "gateway", estimate: 99, in: Z, attaches: [Pub, Net] }
const Ext: Component = { label: "ext", type: "external", scope: "external", estimate: 99,
  attaches: [Net] }
const Out: Flow = { label: "out", from: App, to: Ext }
const R: Role = { label: "r", needs: 1 }
"#;

    #[test]
    fn a_flow_only_a_component_with_no_service_above_requires_is_not_covered() {
        // with no service, nothing says another path keeps anything up: Nat is strong
        let t = text(EGRESS);
        assert!(t.contains("Nat[\"Nat<br/>nat<br/>SPOF\"]"), "{t}");
        assert!(t.contains("required flows only: none"), "{t}");
    }

    #[test]
    fn a_flow_is_drawn_through_its_hops_and_the_networks_that_can_fail() {
        let model =
            format!("{EGRESS}const S: Service = {{ label: \"s\", slo: 99, requires: [R] }}\n");
        let got = edges(&model);
        assert_eq!(
            got,
            [
                "App --> Nat",
                "Nat --> Gw",
                "Gw --> Net",
                "Net --> Ext",
                "S --> App"
            ],
            "Pub and Priv have no figure and are not drawn"
        );
    }
}
