//! A [`Diagram`] as Mermaid text. The rules for IDs, escapes and arrows are here and nowhere
//! else.

use crate::{Arrow, Diagram, Edge, Item, Node, Shape, Spofs, View};
use std::fmt::Write;

const SPOF_STYLE: &str = "stroke:#c00,stroke-width:3px";

/// The architecture view's styles (docs/diagram.md, "Architecture view"). It fills what it marks
/// and dashes the weaker mark, so the two read apart without colour. `color:#000` keeps the text
/// legible on the pale fills under a dark theme. Mermaid splits a `classDef` at commas, so the
/// dash pattern is written with a space.
const ARCH_SPOF: &str = "fill:#ffe5e5,stroke:#d1242f,stroke-width:3px,color:#000";
const ARCH_WEAK: &str =
    "fill:#fff1db,stroke:#bc6c00,stroke-width:2px,stroke-dasharray:6 4,color:#000";
const ARCH_SERVICE: &str = "fill:#1f2328,stroke:#1f2328,color:#fff";
const ARCH_GROUP_SPOF: &str = "stroke:#d1242f,stroke-width:3px";

/// Words Mermaid reads as syntax, not as an ID, compared without regard to case.
const RESERVED: [&str; 10] = [
    "end",
    "graph",
    "subgraph",
    "style",
    "class",
    "classdef",
    "click",
    "linkstyle",
    "default",
    "direction",
];

/// The ID of a declared name: the name, or `n_` and the name when Mermaid would read it as
/// syntax.
pub(crate) fn id(name: &str) -> String {
    if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name)) {
        format!("n_{name}")
    } else {
        name.to_string()
    }
}

/// Text inside a quoted label. Mermaid has no backslash escape, so `"`, `<` and `>` are written
/// as entity codes.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("#quot;"),
            '<' => out.push_str("#lt;"),
            '>' => out.push_str("#gt;"),
            c => out.push(c),
        }
    }
    out
}

/// A quoted, escaped label.
fn quoted(text: &str) -> String {
    format!("\"{}\"", escape(text))
}

/// The text of a node or a subgraph: the name, then each detail, on its own line.
fn lines(name: &str, details: &[String]) -> String {
    let mut parts = vec![escape(name)];
    parts.extend(details.iter().map(|d| escape(d)));
    format!("\"{}\"", parts.join("<br/>"))
}

/// The label of an edge: bare when it is a plain word, quoted otherwise.
fn edge_label(text: &str) -> String {
    let plain = !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if plain {
        text.to_string()
    } else {
        quoted(text)
    }
}

fn node_text(n: &Node) -> String {
    let (id, text) = (id(&n.name), lines(&n.name, &n.details));
    match n.shape {
        Shape::Rect => format!("{id}[{text}]"),
        Shape::Stadium => format!("{id}([{text}])"),
        Shape::Subroutine => format!("{id}[[{text}]]"),
        Shape::Asymmetric => format!("{id}>{text}]"),
        Shape::Hexagon => format!("{id}{{{{{text}}}}}"),
        Shape::Parallelogram => format!("{id}[/{text}/]"),
    }
}

/// One edge, with a space on each side of the arrow: an ID that starts with `o` or `x` would
/// otherwise be read as part of it (`--o`, `--x`).
fn edge_text(e: &Edge) -> String {
    let arrow = match e.arrow {
        Arrow::Arrow => "-->",
        Arrow::DottedArrow => "-.->",
        Arrow::Line => "---",
        Arrow::DottedLine => "-.-",
        Arrow::Both => "<-->",
        Arrow::Thick => "==>",
        Arrow::Invisible => "~~~",
    };
    let label = e
        .label
        .as_deref()
        .map(|l| format!("|{}|", edge_label(l)))
        .unwrap_or_default();
    format!("{} {arrow}{label} {}", id(&e.from), id(&e.to))
}

fn write_items(items: &[Item], depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth);
    for item in items {
        match item {
            Item::Node(n) => writeln!(out, "{pad}{}", node_text(n)).unwrap(),
            Item::Group(g) => {
                writeln!(
                    out,
                    "{pad}subgraph {}[{}]",
                    id(&g.name),
                    lines(&g.name, &g.details)
                )
                .unwrap();
                write_items(&g.items, depth + 1, out);
                writeln!(out, "{pad}end").unwrap();
            }
        }
    }
}

fn ids(names: &[String]) -> String {
    names.iter().map(|n| id(n)).collect::<Vec<_>>().join(",")
}

/// `Event (what it stops), ...`, or `none`.
fn listed(spofs: &Spofs) -> String {
    let all: Vec<String> = spofs
        .iter()
        .map(|(event, stops)| format!("{event} ({})", stops.collect::<Vec<_>>().join(", ")))
        .collect();
    if all.is_empty() {
        "none".to_string()
    } else {
        all.join(", ")
    }
}

pub(crate) fn render(d: &Diagram) -> String {
    let mut out = String::new();
    let direction = match d.view {
        View::Placement => "TB",
        View::Network | View::Architecture => "LR",
    };
    writeln!(out, "flowchart {direction}").unwrap();
    writeln!(out, "  %% infracle diagram --view {}", d.view.name()).unwrap();
    writeln!(out, "  %% single points of failure: {}", listed(&d.spofs)).unwrap();
    if let Some(weak) = &d.weak {
        writeln!(
            out,
            "  %% single points of failure of required flows only: {}",
            listed(weak)
        )
        .unwrap();
    }
    let more: Vec<&str> = d.spofs.more().map(|(subject, _)| subject).collect();
    if !more.is_empty() {
        writeln!(
            out,
            "  %% there may be more single points of failure: {}",
            more.join(", ")
        )
        .unwrap();
    }
    write_items(&d.items, 1, &mut out);
    for e in &d.edges {
        writeln!(out, "  {}", edge_text(e)).unwrap();
    }
    if d.view == View::Architecture {
        writeln!(out, "  classDef service {ARCH_SERVICE}").unwrap();
        writeln!(out, "  classDef spof {ARCH_SPOF}").unwrap();
        writeln!(out, "  classDef flowspof {ARCH_WEAK}").unwrap();
        for (names, class) in [
            (&d.service_nodes, "service"),
            (&d.marked_nodes, "spof"),
            (&d.weak_nodes, "flowspof"),
        ] {
            if !names.is_empty() {
                writeln!(out, "  class {} {class}", ids(names)).unwrap();
            }
        }
        for g in &d.marked_groups {
            writeln!(out, "  style {} {ARCH_GROUP_SPOF}", id(g)).unwrap();
        }
        return out;
    }
    writeln!(out, "  classDef spof {SPOF_STYLE}").unwrap();
    if !d.marked_nodes.is_empty() {
        writeln!(out, "  class {} spof", ids(&d.marked_nodes)).unwrap();
    }
    for g in &d.marked_groups {
        writeln!(out, "  style {} {SPOF_STYLE}", id(g)).unwrap();
    }
    let red: Vec<String> = d
        .edges
        .iter()
        .enumerate()
        .filter(|(_, e)| e.spof)
        .map(|(i, _)| i.to_string())
        .collect();
    if !red.is_empty() {
        writeln!(out, "  linkStyle {} {SPOF_STYLE}", red.join(",")).unwrap();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Group;

    fn node(name: &str, details: &[&str], shape: Shape) -> Node {
        Node {
            name: name.to_string(),
            details: details.iter().map(|d| d.to_string()).collect(),
            shape,
        }
    }

    fn edge(from: &str, to: &str, arrow: Arrow, label: Option<&str>) -> Edge {
        Edge {
            from: from.to_string(),
            to: to.to_string(),
            arrow,
            label: label.map(String::from),
            spof: false,
        }
    }

    fn diagram(items: Vec<Item>, edges: Vec<Edge>) -> Diagram {
        Diagram {
            view: View::Placement,
            spofs: Spofs::default(),
            items,
            edges,
            marked_nodes: Vec::new(),
            marked_groups: Vec::new(),
            weak: None,
            weak_nodes: Vec::new(),
            service_nodes: Vec::new(),
        }
    }

    #[test]
    fn a_name_mermaid_reads_as_syntax_gets_n_underscore_in_any_case() {
        for word in [
            "end",
            "graph",
            "subgraph",
            "style",
            "class",
            "classDef",
            "click",
            "linkStyle",
            "default",
            "direction",
        ] {
            for name in [word.to_string(), word.to_uppercase(), word.to_lowercase()] {
                assert_eq!(id(&name), format!("n_{name}"), "{name}");
            }
        }
        for name in ["Endpoint", "ends", "o", "x", "Style1", "n_end"] {
            assert_eq!(id(name), name);
        }
    }

    #[test]
    fn the_prefix_is_in_every_place_an_id_is_written_and_not_in_the_text() {
        let mut d = diagram(
            vec![
                Item::Group(Group {
                    name: "end".into(),
                    details: vec!["zone".into()],
                    items: vec![Item::Node(node("Default", &["db"], Shape::Rect))],
                }),
                Item::Node(node("graph", &["x"], Shape::Rect)),
            ],
            vec![edge("graph", "Default", Arrow::Arrow, Some("default"))],
        );
        d.marked_nodes = vec!["graph".into()];
        d.marked_groups = vec!["end".into()];
        let text = render(&d);
        for line in [
            "  subgraph n_end[\"end<br/>zone\"]",
            "    n_Default[\"Default<br/>db\"]",
            "  n_graph[\"graph<br/>x\"]",
            "  n_graph -->|default| n_Default",
            "  class n_graph spof",
            "  style n_end stroke:#c00,stroke-width:3px",
        ] {
            assert!(text.lines().any(|l| l == line), "{line:?} not in\n{text}");
        }
    }

    #[test]
    fn quote_less_than_and_greater_than_are_entity_codes() {
        assert_eq!(escape(r#"a "b" <c> d"#), "a #quot;b#quot; #lt;c#gt; d");
        let d = diagram(
            vec![Item::Node(node("A", &[r#"say "hi" <b>"#], Shape::Rect))],
            vec![edge("A", "A", Arrow::Arrow, Some("a \"b\""))],
        );
        let text = render(&d);
        assert!(
            text.contains("A[\"A<br/>say #quot;hi#quot; #lt;b#gt;\"]"),
            "{text}"
        );
        assert!(text.contains("|\"a #quot;b#quot;\"|"), "{text}");
        assert!(!text.contains("\"hi\""), "{text}");
    }

    #[test]
    fn every_arrow_has_a_space_before_and_after() {
        for (arrow, text) in [
            (Arrow::Arrow, "-->"),
            (Arrow::DottedArrow, "-.->"),
            (Arrow::Line, "---"),
            (Arrow::DottedLine, "-.-"),
            (Arrow::Both, "<-->"),
            (Arrow::Thick, "==>"),
        ] {
            // `oB` and `xB` would read as `--o` and `--x` without the space
            assert_eq!(
                edge_text(&edge("A", "oB", arrow, None)),
                format!("A {text} oB")
            );
            assert_eq!(
                edge_text(&edge("oA", "xB", arrow, None)),
                format!("oA {text} xB")
            );
            assert_eq!(
                edge_text(&edge("A", "xB", arrow, Some("l"))),
                format!("A {text}|l| xB")
            );
        }
    }

    #[test]
    fn an_edge_label_is_bare_only_when_it_is_a_plain_word() {
        assert_eq!(edge_label("primary"), "primary");
        assert_eq!(edge_label("PayA"), "PayA");
        assert_eq!(edge_label("Dx1 (TY2)"), "\"Dx1 (TY2)\"");
        assert_eq!(edge_label("PublicA, PublicB"), "\"PublicA, PublicB\"");
        assert_eq!(edge_label("決済"), "\"決済\"");
        assert_eq!(edge_label(""), "\"\"");
    }

    #[test]
    fn each_shape_has_its_brackets() {
        let at = |shape| node_text(&node("N", &["l"], shape));
        assert_eq!(at(Shape::Rect), "N[\"N<br/>l\"]");
        assert_eq!(at(Shape::Stadium), "N([\"N<br/>l\"])");
        assert_eq!(at(Shape::Subroutine), "N[[\"N<br/>l\"]]");
        assert_eq!(at(Shape::Asymmetric), "N>\"N<br/>l\"]");
        assert_eq!(at(Shape::Hexagon), "N{{\"N<br/>l\"}}");
        assert_eq!(at(Shape::Parallelogram), "N[/\"N<br/>l\"/]");
    }

    #[test]
    fn the_style_lines_are_written_only_for_what_is_marked() {
        let text = render(&diagram(Vec::new(), Vec::new()));
        assert_eq!(
            text,
            "flowchart TB\n  %% infracle diagram --view placement\n  \
             %% single points of failure: none\n  classDef spof stroke:#c00,stroke-width:3px\n"
        );
        let mut red = edge("A", "B", Arrow::Both, None);
        red.spof = true;
        let d = diagram(
            Vec::new(),
            vec![edge("A", "B", Arrow::Line, None), red.clone(), red],
        );
        assert!(render(&d).ends_with("  linkStyle 1,2 stroke:#c00,stroke-width:3px\n"));
    }
}
