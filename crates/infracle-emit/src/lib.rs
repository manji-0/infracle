//! Text output of a checked model: the Mermaid diagrams of docs/diagram.md.
//!
//! A diagram is built in two steps. `placement::build` and `network::build` read the model into
//! a [`Diagram`], a small typed tree of nodes, groups and edges. `mermaid::render` writes that
//! tree as text. The ID and escaping rules live in `mermaid` alone.

mod architecture;
mod mermaid;
mod network;
mod placement;
mod spof;

pub use spof::{unmarked, Cut, Spofs};

use infracle_core::{Checked, NotDecided};

/// Which diagram to draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Placement,
    Network,
    Architecture,
}

impl View {
    pub fn name(self) -> &'static str {
        match self {
            View::Placement => "placement",
            View::Network => "network",
            View::Architecture => "architecture",
        }
    }
}

/// The shape of a node (docs/diagram.md, "Shared drawing rules").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Rect,
    Stadium,
    Subroutine,
    Asymmetric,
    Hexagon,
    Parallelogram,
}

/// A node: the declared `name`, then `details`, one display line each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub details: Vec<String>,
    pub shape: Shape,
}

/// A `subgraph` and what is drawn in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub details: Vec<String>,
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Node(Node),
    Group(Group),
}

/// How a dependency is drawn: hard as a plain arrow, soft dotted, a soft one with a grace
/// dotted with the grace (`soft 1h`, docs/delayed.md), and one needed only to start dotted with
/// `start` (docs/transitions.md).
pub(crate) fn dep_arrow(dep: &infracle_core::model::Dep) -> (Arrow, Option<String>) {
    use infracle_core::model::Hold;
    match &dep.hold {
        Hold::Hard => (Arrow::Arrow, None),
        Hold::Soft => (Arrow::DottedArrow, Some("soft".into())),
        Hold::SoftFor(g) => (
            Arrow::DottedArrow,
            Some(format!("soft {}", infracle_core::num::duration(g))),
        ),
        Hold::Start => (Arrow::DottedArrow, Some("start".into())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arrow {
    /// `-->`
    Arrow,
    /// `-.->`
    DottedArrow,
    /// `---`
    Line,
    /// `-.-`
    DottedLine,
    /// `<-->`
    Both,
    /// `==>`
    Thick,
    /// `~~~`: not drawn, only lays out (docs/diagram.md#placement-view)
    Invisible,
}

/// An edge between two declared names, each a node or a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub arrow: Arrow,
    /// The text as it reads; the renderer escapes and quotes it.
    pub label: Option<String>,
    /// Drawn in red: the edge is a basic event that is a single point of failure.
    pub spof: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagram {
    pub view: View,
    pub spofs: Spofs,
    /// The services and flows that `spofs` says nothing of ([`unmarked`]).
    pub unmarked: Vec<String>,
    pub items: Vec<Item>,
    pub edges: Vec<Edge>,
    /// Nodes drawn in red, in declaration order.
    pub marked_nodes: Vec<String>,
    /// Groups drawn in red, in declaration order.
    pub marked_groups: Vec<String>,
    /// The architecture view's events that stop only flows something requires, listed on the
    /// second comment line; `None` in the other views, which have no such line.
    pub weak: Option<Spofs>,
    /// Nodes drawn in orange and dashed, in declaration order: the nodes of `weak`.
    pub weak_nodes: Vec<String>,
    /// Services, drawn dark.
    pub service_nodes: Vec<String>,
}

/// The diagram of a checked model as Mermaid text.
pub fn diagram(checked: &Checked, view: View) -> Result<String, NotDecided> {
    let mut diagram = match view {
        View::Placement => placement::build(checked.model, Spofs::of(checked, Cut::Services)?),
        View::Network => network::build(checked.model, Spofs::of(checked, Cut::Flows)?),
        View::Architecture => {
            let (strong, weak) = Spofs::split(checked)?;
            architecture::build(checked.model, strong, weak)
        }
    };
    diagram.unmarked = unmarked(checked.model, view)
        .into_iter()
        .map(|(subject, _)| subject)
        .collect();
    Ok(mermaid::render(&diagram))
}

#[cfg(test)]
mod tests {
    use super::*;
    use infracle_core::load;

    fn build(sources: &[(&str, &str)], view: View) -> String {
        let sources = sources
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect();
        let (model, diags) = load(sources);
        let checked = Checked::new(&model, diags).unwrap_or_else(|d| panic!("{d:?}"));
        diagram(&checked, view).unwrap()
    }

    fn body(text: &str) -> Vec<&str> {
        text.lines().skip(3).collect()
    }

    const A: &str = r#"const Ext: Component = { label: "e", type: "api", scope: "external", estimate: 99 }
const Z2: Zone = { label: "z2", estimate: 99 }
const M2: Component = { label: "m2", type: "vm", estimate: 99, in: Z2, fulfils: Rl }
"#;
    const B: &str = r#"const Z1: Zone = { label: "z1", estimate: 99 }
const M1: Component = { label: "m1", type: "vm", estimate: 99, in: Z1, fulfils: Rl }
const Late: Component = { label: "l", type: "api", scope: "external", estimate: 99 }
const Rl: Role = { label: "r", needs: 1 }
const Svc: Service = { label: "s", requires: [Rl] }
"#;

    #[test]
    fn drawing_follows_the_declaration_order_across_kinds_and_files() {
        let text = build(&[("a.infra", A), ("b.infra", B)], View::Placement);
        let lines = body(&text);
        let at = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap();
        assert!(at("Ext[") < at("subgraph Z2"), "{text}");
        assert!(at("subgraph Z2") < at("subgraph Z1"), "{text}");
        assert!(at("subgraph Z1") < at("Late["), "{text}");
        // the other order of the files gives the other order of the drawing
        let text = build(&[("b.infra", B), ("a.infra", A)], View::Placement);
        let lines = body(&text);
        let at = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap();
        assert!(at("subgraph Z1") < at("Ext["), "{text}");
    }

    #[test]
    fn the_placement_names_the_roles_a_part_fulfils_and_draws_no_role_service_or_dependency() {
        let model = r#"const Z1: Zone = { label: "z1", estimate: 99 }
const D1: Component = { label: "d1", type: "rdbms", estimate: 99, in: Z1, fulfils: [primary(Db), Other] }
const D2: Component = { label: "d2", type: "rdbms", estimate: 99, in: Z1, fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s }
const Other: Role = { label: "o", needs: 1, requires: [Db] }
const Svc: Service = { label: "s", requires: [Other] }
"#;
        let text = build(&[("m.infra", model)], View::Placement);
        assert!(
            text.contains("D1[\"D1<br/>d1<br/>fulfils Db (primary), Other\"]"),
            "{text}"
        );
        assert!(text.contains("D2[\"D2<br/>d2<br/>fulfils Db\"]"), "{text}");
        for absent in ["Db([", "Other([", "Svc[[", "-->"] {
            assert!(!text.contains(absent), "{absent} in\n{text}");
        }
    }

    #[test]
    fn the_placement_stacks_what_one_subgraph_holds_in_columns_of_six() {
        let parts: String = (1..=8)
            .map(|i| format!("const P{i}: Component = {{ label: \"p{i}\", type: \"vm\", estimate: 99, in: Z }}\n"))
            .collect();
        let model = format!("const Z: Zone = {{ label: \"z\", estimate: 99 }}\n{parts}");
        let text = build(&[("m.infra", &model)], View::Placement);
        let links: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| l.contains("~~~"))
            .collect();
        assert_eq!(
            links,
            [
                "P1 ~~~ P2",
                "P2 ~~~ P3",
                "P3 ~~~ P4",
                "P4 ~~~ P5",
                "P5 ~~~ P6",
                "P7 ~~~ P8"
            ],
            "{text}"
        );
    }

    #[test]
    fn the_same_model_gives_the_same_text() {
        let once = build(&[("a.infra", A), ("b.infra", B)], View::Placement);
        let again = build(&[("a.infra", A), ("b.infra", B)], View::Placement);
        assert_eq!(once, again);
    }

    #[test]
    fn a_domain_with_two_parents_is_drawn_in_the_first_and_dotted_to_the_other() {
        let model = r#"const R1: Region = { label: "r1", estimate: 99 }
const R2: Region = { label: "r2", estimate: 99 }
const Z: Zone = { label: "z", estimate: 99, in: [R1, R2] }
const C: Component = { label: "c", type: "vm", estimate: 99, in: [R1, R2] }
"#;
        let text = build(&[("m.infra", model)], View::Placement);
        for line in [
            "  subgraph R1[\"R1<br/>r1\"]",
            "    subgraph Z[\"Z<br/>z\"]",
            "    C[\"C<br/>c\"]",
            "  Z -.- R2",
            "  C -.- R2",
        ] {
            assert!(text.lines().any(|l| l == line), "{line:?} not in\n{text}");
        }
    }

    #[test]
    fn a_thing_in_a_domain_and_one_of_its_ancestors_is_drawn_in_the_inner_domain() {
        let model = r#"const R: Region = { label: "r", estimate: 99 }
const Z: Zone = { label: "z", estimate: 99, in: R }
const C: Component = { label: "c", type: "vm", estimate: 99, in: [Z, R] }
"#;
        let text = build(&[("m.infra", model)], View::Placement);
        let lines = body(&text);
        let pos = |n: &str| lines.iter().position(|l| l.contains(n)).unwrap();
        // C is inside Z's subgraph: the zone is the narrowest thing that takes it down
        assert!(pos("subgraph Z[") < pos("C[\""), "{text}");
        assert!(pos("C[\"") < pos("end"), "{text}");
        assert!(!text.contains("-.-"), "{text}");
    }
}
