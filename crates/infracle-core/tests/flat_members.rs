//! The components that stand for a shards role whose members are roles (docs/cluster-mode.md).

use infracle_core::load;

fn model(text: &str) -> infracle_core::Model {
    load(vec![("t.infra".to_string(), text.to_string())]).0
}

fn names(m: &infracle_core::Model, role: &str) -> Vec<String> {
    let r = m
        .role_ids()
        .find(|&r| m.role(r).name == role)
        .expect("the role exists");
    m.flat_members(r)
        .into_iter()
        .map(|c| m.component(c).name.clone())
        .collect()
}

#[test]
fn a_shards_role_stands_for_its_members_and_its_member_roles_members_in_order() {
    let m = model(
        r#"const G: Role = { label: "g", mode: "shards" }
const S1: Role = { label: "s1", needs: 1, fulfils: G }
const S2: Role = { label: "s2", needs: 1, fulfils: G }
const A: Component = { label: "a", fulfils: S1 }
const B: Component = { label: "b", fulfils: S2 }
const C: Component = { label: "c", fulfils: G }
"#,
    );
    assert_eq!(names(&m, "G"), ["C", "A", "B"]);
    assert_eq!(names(&m, "S2"), ["B"]);
}

/// `check` reports the cycle (`RequiresCycle`); reading the members must still end.
#[test]
fn shards_roles_that_are_members_of_each_other_are_read_once() {
    let m = model(
        r#"const G: Role = { label: "g", mode: "shards", fulfils: H }
const H: Role = { label: "h", mode: "shards", fulfils: G }
const A: Component = { label: "a", fulfils: G }
const B: Component = { label: "b", fulfils: H }
"#,
    );
    assert_eq!(names(&m, "G"), ["A", "B"]);
    assert_eq!(names(&m, "H"), ["B", "A"]);
}
