//! The architecture diagram: the placement of the parts that can fail, joined in the order a
//! request goes, with the single points of failure marked where they are drawn.

use crate::placement::{ancestors, node, one_of_line, role_line, Tree};
use crate::spof::required_flows;
use crate::{Arrow, Diagram, Edge, Group, Item, Shape, Spofs, View};
use infracle_core::ids::*;
use infracle_core::model::{Dep, Endpoint, Hop, Step, Target};
use infracle_core::placements::sure_domains;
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
    let mut names: Vec<String> = ids
        .iter()
        .map(|&c| model.component(c).name.clone())
        .collect();
    // A shards role whose members are roles: each of them (docs/cluster-mode.md).
    for &s in &role.shard_roles {
        names.extend(targets(model, s));
    }
    names
}

/// The names a role's own dependencies start from: every member, since a standby needs them
/// once it is promoted.
fn sources(model: &Model, r: RoleId) -> Vec<String> {
    // A shards role's own dependencies start from its member roles' members too.
    model
        .flat_members(r)
        .into_iter()
        .map(|c| model.component(c).name.clone())
        .collect()
}

/// Whether role `r` is drawn as one node with its members folded in: two members or more, not
/// failover (there, the zone the primary sits in decides what a zone outage does), and no
/// member in another role (it would have two nodes to be drawn as).
fn folded(model: &Model, r: RoleId) -> bool {
    let role = model.role(r);
    role.members.len() >= 2
        && !role.failover
        && role.members.iter().all(|&m| {
            model
                .roles
                .iter()
                .enumerate()
                .all(|(i, o)| i as u32 == r.0 || !o.members.contains(&m))
        })
}

/// Each member of a folded role, by name, and its role: it is in no other.
fn folding(model: &Model) -> HashMap<String, RoleId> {
    let mut into = HashMap::new();
    for r in (0..model.roles.len() as u32).map(RoleId) {
        if folded(model, r) {
            for &m in &model.role(r).members {
                into.insert(model.component(m).name.clone(), r);
            }
        }
    }
    into
}

/// The innermost domains every member of `r` is in, the first one to draw it in; none when
/// they share none.
fn common_domain(model: &Model, r: RoleId) -> Vec<DomainId> {
    let within = |c: ComponentId| -> HashSet<DomainId> {
        let mut all = HashSet::new();
        for d in sure_domains(model, c) {
            all.insert(d);
            all.extend(ancestors(model, d));
        }
        all
    };
    let mut members = model.role(r).members.iter();
    let Some(&first) = members.next() else {
        return Vec::new();
    };
    let mut common = within(first);
    for &m in members {
        let other = within(m);
        common.retain(|d| other.contains(d));
    }
    let mut inner: Vec<DomainId> = common
        .iter()
        .copied()
        .filter(|&d| {
            !common
                .iter()
                .any(|&o| o != d && ancestors(model, o).contains(&d))
        })
        .collect();
    inner.sort();
    inner
}

/// The lines a folded role adds for its members that are single points of failure:
/// `SPOF: IngA0, IngB0` for the strong ones, then `SPOF of PayA: NatA` for each weak one.
fn folded_marks(strong: &Spofs, weak: &Spofs, members: &[String]) -> Vec<String> {
    let hard: Vec<&str> = members
        .iter()
        .filter(|m| strong.contains(m))
        .map(String::as_str)
        .collect();
    let mut lines: Vec<String> = Vec::new();
    if !hard.is_empty() {
        lines.push(format!("SPOF: {}", hard.join(", ")));
    }
    lines.extend(
        members
            .iter()
            .filter(|m| !strong.contains(m))
            .filter_map(|m| {
                weak.stops(m)
                    .map(|stops| format!("SPOF of {}: {m}", stops.join(", ")))
            }),
    );
    lines
}

/// `items` without the domains that hold nothing drawn, unless `keep` says to draw one empty.
fn prune(items: Vec<Item>, keep: &dyn Fn(&str) -> bool) -> Vec<Item> {
    items
        .into_iter()
        .filter_map(|item| match item {
            Item::Node(n) => Some(Item::Node(n)),
            Item::Group(g) => {
                let items = prune(g.items, keep);
                (!items.is_empty() || keep(&g.name)).then_some(Item::Group(Group { items, ..g }))
            }
        })
        .collect()
}

/// Marks each domain in `items` that holds nothing and stops only flows: nothing drawn in it
/// says so, so it says it itself, `SPOF of PayA`.
fn mark_empty_weak(items: &mut [Item], strong: &Spofs, weak: &Spofs) {
    for item in items {
        if let Item::Group(g) = item {
            if g.items.is_empty() && !strong.contains(&g.name) {
                if let Some(stops) = weak.stops(&g.name) {
                    g.details.push(format!("SPOF of {}", stops.join(", ")));
                }
            }
            mark_empty_weak(&mut g.items, strong, weak);
        }
    }
}

/// Every domain name drawn in `items`.
fn drawn_groups(items: &[Item], out: &mut HashSet<String>) {
    for item in items {
        if let Item::Group(g) = item {
            out.insert(g.name.clone());
            drawn_groups(&g.items, out);
        }
    }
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
                Some(Step::Hop(Hop::Role(r))) => push(model.role(*r).name.clone()),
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
    let (kind, label) = crate::dep_arrow(dep);
    let label = label.as_deref();
    for f in from {
        match dep.target {
            Target::Role(r) => {
                for t in targets(model, r) {
                    out.push(arrow(f, &t, kind, label));
                }
            }
            Target::Component(c) => out.push(arrow(f, &model.component(c).name, kind, label)),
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
    let into = folding(model);
    let mut tree = Tree::new(model);
    for (i, c) in model
        .components
        .iter()
        .enumerate()
        .filter(|(_, c)| !into.contains_key(&c.name))
    {
        let id = ComponentId(i as u32);
        let mut lines = marked(&c.name, &c.label);
        lines.extend(one_of_line(model, id));
        tree.put(
            node(&c.name, lines, Shape::Rect),
            c.span,
            &sure_domains(model, id),
        );
    }
    let mut folded_strong = Vec::new();
    let mut folded_weak = Vec::new();
    for (i, r) in model.roles.iter().enumerate() {
        let id = RoleId(i as u32);
        if !folded(model, id) {
            continue;
        }
        let members: Vec<String> = r
            .members
            .iter()
            .map(|&m| model.component(m).name.clone())
            .filter(|m| into.get(m) == Some(&id))
            .collect();
        if members.iter().any(|m| strong.contains(m)) {
            folded_strong.push(r.name.clone());
        } else if members.iter().any(|m| weak.contains(m)) {
            folded_weak.push(r.name.clone());
        }
        let mut lines = vec![r.label.clone(), role_line(r)];
        lines.extend(folded_marks(&strong, &weak, &members));
        tree.put(
            node(&r.name, lines, Shape::Stadium),
            r.span,
            &common_domain(model, id),
        );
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
    // an empty domain is still drawn when it is listed as a single point of failure, or a
    // drawn part is also placed in it
    let domain_names: HashSet<&str> = model.domains.iter().map(|d| d.name.as_str()).collect();
    let placed_in: HashSet<&str> = laid
        .dotted
        .iter()
        .filter(|e| !domain_names.contains(e.from.as_str()))
        .map(|e| e.to.as_str())
        .collect();
    let mut items = prune(laid.items, &|name| {
        strong.contains(name) || weak.contains(name) || placed_in.contains(name)
    });
    mark_empty_weak(&mut items, &strong, &weak);
    let mut groups = HashSet::new();
    drawn_groups(&items, &mut groups);
    let dotted: Vec<Edge> = laid
        .dotted
        .into_iter()
        .filter(|e| {
            [&e.from, &e.to]
                .iter()
                .all(|n| !domain_names.contains(n.as_str()) || groups.contains(*n))
        })
        .collect();

    let mut edges = Vec::new();
    let mut dependents: Vec<(Span, Vec<String>, Vec<&Dep>)> = Vec::new();
    for c in &model.components {
        dependents.push((c.span, vec![c.name.clone()], c.requires.iter().collect()));
    }
    for (i, r) in model.roles.iter().enumerate() {
        // A shards role's member roles are drawn as its targets, not as what its members need.
        let own = r
            .requires
            .iter()
            .filter(|d| !matches!(d.target, infracle_core::model::Target::Role(s) if r.shard_roles.contains(&s)))
            .collect();
        dependents.push((r.span, sources(model, RoleId(i as u32)), own));
    }
    for s in &model.services {
        dependents.push((s.span, vec![s.name.clone()], s.requires.iter().collect()));
    }
    dependents.sort_by_key(|(span, ..)| model.declared_at(*span));
    for (_, from, deps) in &dependents {
        // The end of a flow is drawn with the flow.
        for dep in deps.iter().filter(|d| d.end_of.is_none()) {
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
    // a folded member is drawn as its role
    for e in &mut edges {
        for end in [&mut e.from, &mut e.to] {
            if let Some(&r) = into.get(end.as_str()) {
                *end = model.role(r).name.clone();
            }
        }
    }
    edges.retain(|e| e.from != e.to);
    let mut seen = HashSet::new();
    edges.retain(|e| seen.insert((e.from.clone(), e.to.clone(), e.arrow, e.label.clone())));
    let mut all = dotted;
    all.extend(reduce(edges));

    let marked_nodes = laid
        .nodes
        .iter()
        .filter(|n| strong.contains(n) || folded_strong.contains(n))
        .cloned()
        .collect();
    let weak_nodes = laid
        .nodes
        .iter()
        .filter(|n| !strong.contains(n) && (weak.contains(n) || folded_weak.contains(n)))
        .cloned()
        .collect();
    let marked_groups = laid
        .groups
        .into_iter()
        .filter(|g| strong.contains(g) && groups.contains(g))
        .collect();
    Diagram {
        view: View::Architecture,
        items,
        spofs: strong,
        unmarked: Vec::new(),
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
    fn a_role_is_drawn_as_one_node_and_a_failover_role_as_its_primary() {
        let got = edges(CHAIN);
        for want in [
            "Lb --> App",
            "App --> D1",
            "D1 -.->|replica| D2",
            "D1 -.->|backup| Bk",
        ] {
            assert!(got.iter().any(|e| e == want), "{want} not in {got:?}");
        }
        assert!(!got.iter().any(|e| e.contains("--> D2")), "{got:?}");
        assert!(
            !got.iter().any(|e| e.contains("A1") || e.contains("A2")),
            "{got:?}"
        );
        let t = text(CHAIN);
        assert!(t.contains("App([\"App<br/>a<br/>1 of 2\"])"), "{t}");
    }

    #[test]
    fn a_folded_role_sits_in_the_innermost_domain_all_its_members_share() {
        let model = format!(
            "const R: Region = {{ label: \"r\", estimate: 99 }}\n{}",
            CHAIN
        )
        .replace(
            "label: \"z1\", estimate: 99",
            "label: \"z1\", estimate: 99, in: R",
        )
        .replace(
            "label: \"z2\", estimate: 99",
            "label: \"z2\", estimate: 99, in: R",
        );
        let t = text(&model);
        let lines: Vec<&str> = t.lines().map(str::trim).collect();
        let at = |needle: &str| lines.iter().position(|l| l.starts_with(needle)).unwrap();
        // App is in R, after the zones close, not in either zone
        let (region, app) = (at("subgraph R["), at("App(["));
        let closes: Vec<usize> = (region..app).filter(|&i| lines[i] == "end").collect();
        assert_eq!(closes.len(), 2, "both zones close before App\n{t}");
    }

    #[test]
    fn a_domain_left_empty_by_folding_is_not_drawn() {
        // Z3 holds only A3, folded into App
        let model = format!("const Z3: Zone = {{ label: \"z3\", estimate: 99 }}\n{CHAIN}").replace(
            "const D1:",
            "const A3: Component = { label: \"a3\", type: \"vm\", estimate: 99, in: Z3, fulfils: App }\nconst D1:",
        );
        let t = text(&model);
        assert!(!t.contains("subgraph Z3"), "{t}");
        assert!(t.contains("subgraph Z1"), "{t}");
    }

    #[test]
    fn a_folded_member_that_is_a_single_point_of_failure_marks_its_role() {
        // App needs all three: each member alone stops S, and Z3 holds only A3
        let model = format!("const Z3: Zone = {{ label: \"z3\", estimate: 99 }}\n{CHAIN}")
            .replace(
                "const D1:",
                "const A3: Component = { label: \"a3\", type: \"vm\", estimate: 99, in: Z3, fulfils: App }\nconst D1:",
            )
            .replace("const App: Role = { label: \"a\", needs: 1,", "const App: Role = { label: \"a\", needs: 3,");
        let t = text(&model);
        assert!(
            t.contains("App([\"App<br/>a<br/>3 of 3<br/>SPOF: A1, A2, A3\"])"),
            "{t}"
        );
        let class = t
            .lines()
            .find(|l| l.trim().starts_with("class ") && l.ends_with(" spof"));
        assert!(class.is_some_and(|l| l.contains("App")), "{t}");
        // folding empties Z3, but Z3 alone stops S: drawn, empty, with its mark
        assert!(t.contains("subgraph Z3[\"Z3<br/>z3<br/>SPOF\"]"), "{t}");
    }

    #[test]
    fn a_role_that_shares_a_member_with_another_is_not_folded() {
        let model = r#"const Z1: Zone = { label: "z1", estimate: 99 }
const Z2: Zone = { label: "z2", estimate: 99 }
const A1: Component = { label: "a1", type: "vm", estimate: 99, in: Z1, fulfils: [Web, Api, primary(Db)] }
const A2: Component = { label: "a2", type: "vm", estimate: 99, in: Z2, fulfils: [Web, Api, Db] }
const Web: Role = { label: "web", needs: 1 }
const Api: Role = { label: "api", needs: 2 }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, replication: "sync" }
const S: Service = { label: "s", slo: 99, requires: [Api, Db] }
"#;
        let got = edges(model);
        // Api is drawn as its members, the failover role keeps its primary and replica
        for want in ["S --> A1", "S --> A2", "A1 -.->|replica| A2"] {
            assert!(got.iter().any(|e| e == want), "{want} not in {got:?}");
        }
        let t = text(model);
        assert!(!t.contains("Web(["), "{t}");
        assert!(!t.contains("Api(["), "{t}");
    }

    #[test]
    fn an_emptied_domain_a_drawn_part_is_also_placed_in_is_drawn() {
        let model = r#"const Z1: Zone = { label: "z1", estimate: 99 }
const Z2: Zone = { label: "z2", estimate: 99 }
const N: Network = { label: "n", estimate: 99, in: [Z1, Z2] }
const A1: Component = { label: "a1", type: "vm", estimate: 99, in: Z1, attaches: [N], fulfils: App }
const A2: Component = { label: "a2", type: "vm", estimate: 99, in: Z2, attaches: [N], fulfils: App }
const App: Role = { label: "app", needs: 1 }
const S: Service = { label: "s", slo: 99, requires: [App] }
"#;
        let t = text(model);
        assert!(t.contains("subgraph Z2"), "{t}");
        assert!(t.lines().any(|l| l.trim() == "N -.- Z2"), "{t}");
    }

    #[test]
    fn an_emptied_domain_that_stops_only_a_flow_is_drawn_with_its_mark() {
        // the NATs move to zones of their own and fold into Egress
        let model = include_str!("../../../samples/metrics/shop-routed.infra")
            .replace(
                "const NatA: NatGateway = { label: \"NAT gateway (1a)\", mtbf: 4000h, mttr: 30m, in: Az1,",
                "const AzN1: Zone = { label: \"nat 1\", in: Tokyo, mtbf: 8760h, mttr: 2h }\nconst NatA: NatGateway = { label: \"NAT gateway (1a)\", mtbf: 4000h, mttr: 30m, in: AzN1,",
            )
            .replace("attaches: [PublicA] }", "attaches: [PublicA], fulfils: Egress }")
            .replace("attaches: [PublicB] }", "attaches: [PublicB], fulfils: Egress }")
            + "const Egress: Role = { label: \"egress\", needs: 1 }\n";
        let t = text(&model);
        assert!(
            t.contains("subgraph AzN1[\"AzN1<br/>nat 1<br/>SPOF of PayA\"]"),
            "{t}"
        );
    }

    #[test]
    fn a_folded_role_names_its_strong_and_its_weak_members() {
        let model = include_str!("../../../samples/metrics/shop-routed.infra")
            .replace(
                "attaches: [PublicA] }",
                "attaches: [PublicA], fulfils: Egress }",
            )
            .replace(
                "attaches: [PublicB] }",
                "attaches: [PublicB], fulfils: Egress }",
            )
            .replace(
                "attaches: [ShopVpc, Internet] }",
                "attaches: [ShopVpc, Internet], fulfils: Egress }",
            )
            + "const Egress: Role = { label: \"egress\", needs: 1 }\n";
        let t = text(&model);
        assert!(
            t.contains("<br/>SPOF: Igw<br/>SPOF of PayA: NatA<br/>SPOF of PayB: NatB\"])"),
            "{t}"
        );
    }

    #[test]
    fn a_folded_member_that_stops_only_a_flow_marks_its_role_weak() {
        let model = include_str!("../../../samples/metrics/shop-routed.infra")
            .replace(
                "attaches: [PublicA] }",
                "attaches: [PublicA], fulfils: Egress }",
            )
            .replace(
                "attaches: [PublicB] }",
                "attaches: [PublicB], fulfils: Egress }",
            )
            + "const Egress: Role = { label: \"egress\", needs: 1 }\n";
        let t = text(&model);
        assert!(
            t.contains("Egress([\"Egress<br/>egress<br/>1 of 2<br/>SPOF of PayA: NatA<br/>SPOF of PayB: NatB\"])"),
            "{t}"
        );
        assert!(
            t.lines().any(|l| l.trim() == "class Egress flowspof"),
            "{t}"
        );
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
