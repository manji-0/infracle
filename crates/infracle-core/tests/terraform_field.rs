//! The `terraform` field (docs/terraform.md): the address of the Terraform resource a
//! declaration writes. Four types take it, a duplicate address is an `InvalidClause`, and the
//! string holds `\"` and `\\` so an address with an index is written as it is.

use infracle_core::check::check;
use infracle_core::model::Node;
use infracle_core::{load, Model};

/// The model of `text`, and `Code@line:col` of each of its diagnostics. A role with no member
/// and a component with no role are the models of these tests, so those are left out.
fn load_text(text: &str) -> (Model, Vec<String>) {
    let (model, mut diags) = load(vec![("t.infra".into(), text.to_string())]);
    diags.extend(check(&model));
    let out = diags
        .iter()
        .filter(|d| {
            !matches!(
                d.code.to_string().as_str(),
                "RoleUnderfilled" | "OrphanComponent"
            )
        })
        .map(|d| {
            let at = model.sources.location(d.span);
            format!("{}@{}:{}", d.code, at.line, at.col)
        })
        .collect();
    (model, out)
}

fn address_of(model: &Model, name: &str) -> Option<String> {
    let found = match model.lookup(name).unwrap_or_else(|| panic!("no {name}")) {
        Node::Network(n) => &model.network(n).terraform,
        Node::Link(l) => &model.link(l).terraform,
        Node::Component(c) => &model.component(c).terraform,
        Node::Role(r) => &model.role(r).terraform,
        other => panic!("{name} is a {other:?}, which has no terraform field"),
    };
    found.as_ref().map(|t| t.address.clone())
}

#[test]
fn network_link_component_and_role_hold_the_address_as_written() {
    let text = r#"const Z: Zone = { label: "z" }
const N: Network = { label: "n", in: Z, terraform: "aws_subnet.private[\"a\"]" }
const M: Network = { label: "m", estimate: 99 }
const L: Link = { label: "l", estimate: 99, between: [N, M], terraform: "aws_vpn_connection.x" }
const C: Component = { label: "c", scope: "global", terraform: "module.net.aws_nat_gateway.n[0]" }
const R: Role = { label: "r", terraform: "aws_db_instance.orders" }
"#;
    let (model, out) = load_text(text);
    assert_eq!(out, Vec::<String>::new());
    assert_eq!(
        address_of(&model, "N").as_deref(),
        Some("aws_subnet.private[\"a\"]")
    );
    assert_eq!(address_of(&model, "M"), None);
    assert_eq!(
        address_of(&model, "L").as_deref(),
        Some("aws_vpn_connection.x")
    );
    assert_eq!(
        address_of(&model, "C").as_deref(),
        Some("module.net.aws_nat_gateway.n[0]")
    );
    assert_eq!(
        address_of(&model, "R").as_deref(),
        Some("aws_db_instance.orders")
    );
}

#[test]
fn the_other_types_do_not_take_it() {
    for (decl, name) in [
        ("Zone", r#"{ label: "z", terraform: "a.b" }"#),
        ("Service", r#"{ label: "s", terraform: "a.b" }"#),
        ("Scenario", r#"{ label: "s", terraform: "a.b" }"#),
        (
            "Flow",
            r#"{ label: "f", from: N, to: N, terraform: "a.b" }"#,
        ),
    ] {
        let text = format!(
            "const N: Network = {{ label: \"n\", estimate: 99 }}\nconst X: {decl} = {name}\n"
        );
        let (_, out) = load_text(&text);
        assert!(
            out.iter().any(|d| d.starts_with("UnknownClause@2:")),
            "{decl}: {out:?}"
        );
    }
}

#[test]
fn a_second_declaration_with_the_same_address_is_an_invalid_clause_at_its_value() {
    let text = r#"const Z: Zone = { label: "z" }
const A: Network = { label: "a", in: Z, terraform: "aws_subnet.x" }
const B: Component = { label: "b", scope: "global", terraform: "aws_subnet.x" }
const R: Role = { label: "r", terraform: "aws_subnet.x" }
"#;
    let (model, out) = load_text(text);
    let at = |line: usize| {
        let l = text.lines().nth(line - 1).unwrap();
        l.find("\"aws_subnet.x\"").unwrap() + 1
    };
    assert_eq!(
        out,
        [
            format!("InvalidClause@3:{}", at(3)),
            format!("InvalidClause@4:{}", at(4)),
        ]
    );
    assert_eq!(address_of(&model, "A").as_deref(), Some("aws_subnet.x"));
    assert_eq!(address_of(&model, "B"), None, "the second one is not read");
    assert_eq!(address_of(&model, "R"), None);
}

#[test]
fn two_escaped_spellings_of_one_address_are_the_same_address() {
    let text = r#"const A: Role = { label: "a", terraform: "aws_subnet.p[\"a\"]" }
const B: Role = { label: "b", terraform: "aws_subnet.p[\"a\"]" }
"#;
    let (_, out) = load_text(text);
    let col = text.lines().nth(1).unwrap().find("\"aws").unwrap() + 1;
    assert_eq!(out, [format!("InvalidClause@2:{col}")]);
}

#[test]
fn the_value_is_a_quoted_string() {
    let text = r#"const A: Role = { label: "a", terraform: 3 }
const B: Role = { label: "b", terraform: Other }
const C: Role = { label: "c", terraform: ["x"] }
"#;
    let (_, out) = load_text(text);
    let invalid: Vec<_> = out
        .iter()
        .filter(|d| d.starts_with("InvalidClause"))
        .collect();
    assert_eq!(invalid.len(), 3, "{out:?}");
}

// ---- cidr (docs/terraform.md, T2) ---------------------------------------------------------

fn cidr_of(model: &Model, name: &str) -> Option<String> {
    match model.lookup(name).unwrap_or_else(|| panic!("no {name}")) {
        Node::Network(n) => model.network(n).cidr.clone(),
        other => panic!("{name} is a {other:?}, which has no cidr field"),
    }
}

#[test]
fn a_network_holds_its_cidr_as_written() {
    let text = r#"const A: Network = { label: "a", cidr: "192.168.0.0/16" }
const B: Network = { label: "b" }
"#;
    let (model, out) = load_text(text);
    assert_eq!(out, Vec::<String>::new());
    assert_eq!(cidr_of(&model, "A").as_deref(), Some("192.168.0.0/16"));
    assert_eq!(cidr_of(&model, "B"), None);
}

#[test]
fn only_a_network_takes_a_cidr() {
    for (decl, body) in [
        (
            "Component",
            r#"{ label: "x", scope: "global", cidr: "10.0.0.0/8" }"#,
        ),
        ("Role", r#"{ label: "x", cidr: "10.0.0.0/8" }"#),
        (
            "Link",
            r#"{ label: "x", estimate: 99, between: [N, N], cidr: "10.0.0.0/8" }"#,
        ),
        ("Zone", r#"{ label: "x", cidr: "10.0.0.0/8" }"#),
    ] {
        let text = format!(
            "const N: Network = {{ label: \"n\", estimate: 99 }}\nconst X: {decl} = {body}\n"
        );
        let (_, out) = load_text(&text);
        assert!(
            out.iter().any(|d| d.starts_with("UnknownClause@2:")),
            "{decl}: {out:?}"
        );
    }
}

#[test]
fn the_cidr_is_a_quoted_string() {
    let (_, out) = load_text("const A: Network = { label: \"a\", cidr: 3 }\n");
    assert!(
        out.iter().any(|d| d.starts_with("InvalidClause@1:")),
        "{out:?}"
    );
}

// ---- address (docs/cloudflare.md, C2) -------------------------------------------------------

fn host_of(model: &Model, name: &str) -> Option<String> {
    match model.lookup(name).unwrap_or_else(|| panic!("no {name}")) {
        Node::Component(c) => model.component(c).address.clone(),
        other => panic!("{name} is a {other:?}, which has no address field"),
    }
}

#[test]
fn a_component_holds_its_address_as_written() {
    let text = r#"const A: Component = { label: "a", scope: "external", address: "Origin.Example." }
const B: Component = { label: "b", scope: "external" }
"#;
    let (model, out) = load_text(text);
    assert_eq!(out, Vec::<String>::new());
    assert_eq!(host_of(&model, "A").as_deref(), Some("Origin.Example."));
    assert_eq!(host_of(&model, "B"), None);
}

#[test]
fn only_a_component_takes_an_address() {
    for (decl, body) in [
        ("Network", r#"{ label: "x", address: "198.51.100.7" }"#),
        ("Role", r#"{ label: "x", address: "198.51.100.7" }"#),
        (
            "Link",
            r#"{ label: "x", estimate: 99, between: [N, N], address: "198.51.100.7" }"#,
        ),
        ("Zone", r#"{ label: "x", address: "198.51.100.7" }"#),
    ] {
        let text = format!(
            "const N: Network = {{ label: \"n\", estimate: 99 }}\nconst X: {decl} = {body}\n"
        );
        let (_, out) = load_text(&text);
        assert!(
            out.iter().any(|d| d.starts_with("UnknownClause@2:")),
            "{decl}: {out:?}"
        );
    }
}

#[test]
fn the_address_is_a_quoted_string() {
    let (_, out) =
        load_text("const A: Component = { label: \"a\", scope: \"global\", address: 3 }\n");
    assert!(
        out.iter().any(|d| d.starts_with("InvalidClause@1:")),
        "{out:?}"
    );
}
